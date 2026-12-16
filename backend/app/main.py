from pathlib import Path
import os, json, hashlib, hmac, ipaddress, secrets, time, re
from datetime import datetime, timedelta, timezone
from typing import Optional
from io import BytesIO
from PIL import Image, UnidentifiedImageError
from fastapi import FastAPI, Depends, HTTPException, Header, UploadFile, File, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy import desc, func
from sqlalchemy.exc import IntegrityError
from .database import Base, engine, get_db
from .models import User, Device, Event, Incident, Challenge, Firmware, Audit, AppSetting
from .security import hash_password, verify_password, create_token, decode_token, new_device_keypair, sign_payload, verify_signature
from .ml_service import infer, evaluate, FEATURES
from . import device_catalog, device_data, login_throttle
from .login_throttle import throttle

Base.metadata.create_all(bind=engine)
app=FastAPI(title='MedSecure Sentinel API', version='1.0.0', description='Synthetic healthcare IoT cybersecurity research prototype. All generated activity is simulated.')
# Single CORS configuration. FRONTEND_ORIGINS (comma-separated) overrides the defaults,
# which cover the Vite dev ports used by the team (5173-5175) on localhost and 127.0.0.1.
DEFAULT_FRONTEND_ORIGINS=','.join(f'http://{host}:{port}' for host in ('localhost','127.0.0.1') for port in (5173,5174,5175))
origins=[o.strip() for o in os.getenv('FRONTEND_ORIGINS',DEFAULT_FRONTEND_ORIGINS).split(',') if o.strip()]
app.add_middleware(CORSMiddleware, allow_origins=origins, allow_credentials=True, allow_methods=['*'], allow_headers=['*'])
# DEVICE_KEY_DIR lets a deployment keep private device keys on a persistent volume outside the code directory.
KEY_DIR=os.getenv('DEVICE_KEY_DIR') or os.path.join(os.path.dirname(__file__),'..','device_keys'); os.makedirs(KEY_DIR,exist_ok=True)

# Deployment configuration. DEPLOYMENT_MODE=production (set in Dockerfile.backend) refuses to start without a strong
# JWT secret and closes public sign-up unless SIGNUP_MODE says otherwise. Local development is unaffected.
PRODUCTION=os.getenv('DEPLOYMENT_MODE','development').strip().lower()=='production'
if PRODUCTION:
    from .security import require_production_jwt_secret, require_production_frontend_key
    require_production_jwt_secret(os.getenv('JWT_SECRET'))
    require_production_frontend_key(os.getenv('FRONTEND_PROXY_KEY'), os.getenv('JWT_SECRET'))
def signup_mode():
    """'open': anyone may create an analyst account and the very first account may be an administrator (local development).
    'admin': only a signed-in administrator can create accounts. Unknown values fail closed to 'admin'."""
    mode=os.getenv('SIGNUP_MODE','admin' if PRODUCTION else 'open').strip().lower()
    return mode if mode in ('open','admin') else 'admin'
def key_path(device_id):
    # Dataset IDs are MAC addresses; ':' is not valid in Windows file names. Existing IDs (e.g. SIM-006) map unchanged.
    return os.path.join(KEY_DIR,device_id.replace(':','-')+'.pem')
DEFAULT_SETTINGS={
    'risk_weights':{'authentication':25,'behavior':20,'communication':20,'credentials':15,'firmware':20},
    'communication':{'latency_ms':120,'jitter_ms':35,'packet_loss_pct':5,'reconnects':8},
    'credentials':{'failed_attempts':5,'window_minutes':10},
    'minimum_firmware_version':'1.0.0',
    'low_coverage_alert_pct':40,
    'ml':{'contamination':0.05,'seed':42},
}

class RegisterIn(BaseModel): username:str=Field(min_length=3,max_length=80); password:str=Field(min_length=10,max_length=128); role:str='analyst'
class LoginIn(BaseModel): username:str; password:str
class DeviceIn(BaseModel): device_id:str=Field(min_length=3,max_length=80); name:str; device_type:str; manufacturer:str='Synthetic Vendor'; firmware_version:str='1.0.0'; ip_address:str='192.0.2.10'; location:str='Simulated Ward A'
class VerifyIn(BaseModel): signature:str
class InferIn(BaseModel): sample:dict[str,float]; device_id:Optional[str]=None
class IncidentUpdate(BaseModel): status:Optional[str]=None; assigned_to:Optional[str]=None; resolution_notes:Optional[str]=None
class SettingIn(BaseModel): value:dict
class ScenarioIn(BaseModel): device_id:Optional[str]=None; seed:int=42


def audit(db, actor, action, resource='', outcome='success', metadata=None):
    db.add(Audit(actor=actor,action=action,resource=resource,outcome=outcome,metadata_json=metadata or {}))
def event(db, device_id, category, severity, title, description='', evidence=None, simulated=True):
    # evidence['source'] separates scenario simulations, in-app operations and dataset-derived records.
    evidence=dict(evidence or {}); evidence.setdefault('source','simulation' if simulated else 'application')
    e=Event(device_id=device_id,category=category,severity=severity,title=title,description=description,evidence=evidence,simulated=simulated); db.add(e); db.flush(); return e
def get_setting(db, key):
    row=db.query(AppSetting).filter_by(key=key).first(); value=row.value if row and row.value else DEFAULT_SETTINGS[key]
    return json.loads(value) if isinstance(value,str) else value
def create_incident(db, title, category, severity, device_id, description, evidence):
    inc=Incident(title=title,category=category,severity=severity,device_id=device_id,description=description,evidence=evidence or {}); db.add(inc); db.flush(); return inc

# Public read-only demonstration (PUBLIC_DEMO=true): visitors use the 'viewer' role, which may only read.
VIEWER_ROLE='viewer'; PUBLIC_VIEWER_USERNAME='public_viewer'
VIEWER_ALLOWED_WRITES={('POST','/api/v1/analysis/behavior/evaluate')}  # synthetic benchmark: computes only, stores nothing
# Demonstrations a visitor may run as a *preview*: the real endpoint code runs and returns its real result, but the request's
# database session never commits (commit becomes flush) and is rolled back when the request ends, so nothing is saved.
# None of these endpoints writes outside the database. Every other change (devices, accounts, incidents, settings) stays refused.
VIEWER_PREVIEW_ROUTES=[(m,re.compile(p)) for m,p in [
    ('POST',r'/api/v1/simulations/[a-z-]+'), ('POST',r'/api/v1/analysis/behavior'), ('POST',r'/api/v1/analysis/network-traffic'),
    ('POST',r'/api/v1/image-detection/predict'), ('POST',r'/api/v1/devices/[^/]+/traffic-prediction'),
    ('POST',r'/api/v1/devices/[^/]+/communication-analysis'), ('POST',r'/api/v1/risk/[^/]+/recalculate'),
    ('POST',r'/api/v1/authentication/[^/]+/demonstration'), ('GET',r'/api/v1/research/dataset-predict/\d+')]]
PREVIEW_HEADER='X-MedSecure-Preview'
def _start_preview(db, request):
    db.commit=db.flush  # this request's session only: changes stay in an uncommitted transaction
    db.info['preview']=True; request.state.preview=True
def public_demo(): return os.getenv('PUBLIC_DEMO','').strip().lower() in ('1','true','yes')
def current_user(authorization: str|None=Header(default=None), db:Session=Depends(get_db), request:Request=None):
    if not authorization or not authorization.lower().startswith('bearer '): raise HTTPException(401,'Authentication required')
    claims=decode_token(authorization.split(' ',1)[1]);
    if not claims: raise HTTPException(401,'Invalid or expired access token')
    user=db.query(User).filter_by(username=claims.get('sub'),active=True).first()
    if not user: raise HTTPException(401,'User not available')
    if user.role==VIEWER_ROLE:
        # Enforced here, for every endpoint, so a frontend bug cannot let a public visitor change anything.
        path=request.url.path if request else ''
        if not public_demo(): raise HTTPException(401,'User not available')
        if request is None: raise HTTPException(403,'The public demonstration is read-only')
        if any(request.method==m and p.fullmatch(path) for m,p in VIEWER_PREVIEW_ROUTES): _start_preview(db,request)
        elif request.method!='GET' and (request.method,path) not in VIEWER_ALLOWED_WRITES:
            raise HTTPException(403,'The public demonstration is read-only')
    return user
def admin_user(user:User=Depends(current_user)):
    if user.role!='administrator': raise HTTPException(403,'Administrator role required')
    return user

def dataset_entry(device_id):
    try: return device_catalog.lookup(device_id)
    except (FileNotFoundError, KeyError, ValueError): return None
def device_dict(d):
    entry=dataset_entry(d.device_id)
    return {'device_id':d.device_id,'mac_address':entry['mac_address'] if entry else None,'dataset_linked':bool(entry),'dataset_roles':entry['roles'] if entry else [],'name':d.name,'device_type':d.device_type,'manufacturer':d.manufacturer,'firmware_version':d.firmware_version,'ip_address':d.ip_address,'location':d.location,'enabled':d.enabled,'quarantined':d.quarantined,'key_fingerprint':d.key_fingerprint,'risk_score':round(d.risk_score,2) if d.risk_score is not None else None,'trust_score':round(d.trust_score,2) if d.trust_score is not None else None,'risk_category':d.risk_category,'created_at':d.created_at,'last_seen':d.last_seen}
def event_dict(e): return {'id':e.id,'device_id':e.device_id,'category':e.category,'severity':e.severity,'title':e.title,'description':e.description,'evidence':e.evidence,'simulated':e.simulated,'created_at':e.created_at}
def incident_dict(i): return {'id':i.id,'title':i.title,'description':i.description,'category':i.category,'severity':i.severity,'device_id':i.device_id,'status':i.status,'evidence':i.evidence,'assigned_to':i.assigned_to,'resolution_notes':i.resolution_notes,'created_at':i.created_at,'updated_at':i.updated_at}
def severity(score): return 'Critical' if score>=75 else 'High' if score>=50 else 'Medium' if score>=25 else 'Low'


def recalc_risk(db, d):
    """
    Calculate device risk using the latest event for each detector layer.

    Historical events remain stored for auditing, but older events from
    the same layer do not override the latest detector result.

    This is a synthetic research prototype, not a calibrated
    probability of compromise.
    """

    categories = {
        "authentication": "Authentication",
        "behavior": "Behavioral AI",
        "communication": "Communication",
        "credentials": "Credential misuse",
        "firmware": "Firmware integrity",
    }

    severity_scores = {
        "Critical": 100,
        "High": 75,
        "Medium": 40,
        "Low": 15,
        "Info": 0,
    }

    # Load weights from settings, falling back to defaults.
    stored = db.query(AppSetting).filter_by(key="risk_weights").first()

    raw_weights = (
        stored.value
        if stored and stored.value
        else DEFAULT_SETTINGS["risk_weights"]
    )

    # The value may be saved as JSON text.
    if isinstance(raw_weights, str):
        raw_weights = json.loads(raw_weights)

    # Use every layer, treat a missing weight as 0, and force numbers.
    weights = {
        key: float(raw_weights.get(key, 0))
        for key in categories
    }

    evidence = {}
    scores = {}

    for key, category in categories.items():

        # Only detector events are used.
        # Risk assessment events are excluded because they are summaries,
        # not independent detector evidence.
        latest_event = (
            db.query(Event)
            .filter(
                Event.device_id == d.device_id,
                Event.category == category,
            )
            .order_by(desc(Event.id))
            .first()
        )

        if latest_event is not None:
            score = severity_scores.get(latest_event.severity, 40)

            scores[key] = score

            evidence[key] = [{
                "event_id": latest_event.id,
                "title": latest_event.title,
                "severity": latest_event.severity,
                "simulated": latest_event.simulated,
                "source": (latest_event.evidence or {}).get("source", "simulation" if latest_event.simulated else "application"),
            }]

    available_weight = sum(weights[key] for key in scores)
    total_weight = sum(weights.values())

    overall = (
        sum(scores[key] * weights[key] for key in scores)
        / available_weight
        if available_weight > 0
        else None
    )

    coverage = (
        available_weight / total_weight * 100
        if total_weight > 0
        else 0
    )

    if overall is not None:
        d.risk_score = round(overall, 2)
        d.trust_score = round(100 - overall, 2)
        d.risk_category = severity(overall)
    else:
        d.risk_score = None
        d.trust_score = None
        d.risk_category = "Not evaluated"

    db.add(
        Event(
            device_id=d.device_id,
            category="Risk assessment",
            severity=(
                severity(overall)
                if overall is not None
                else "Info"
            ),
            title="Risk score recalculated",
            description=(
                "Weighted score calculated from the latest available "
                "event in each evaluated security layer."
            ),
            evidence={
                "scores": scores,
                "weights": weights,
                "coverage_pct": round(coverage, 2),
                "unevaluated": [
                    key for key in weights if key not in scores
                ],
                # A derived summary: simulated only if any evidence it used was simulated.
                "source": "risk engine",
                "evidence_sources": sorted({e[0]["source"] for e in evidence.values()}),
            },
            simulated=any(e[0]["simulated"] for e in evidence.values()),
        )
    )

    return {
        "device_id": d.device_id,
        "risk_score": d.risk_score,
        "trust_score": d.trust_score,
        "risk_category": d.risk_category,
        "layer_scores": scores,
        "layer_evidence": evidence,
        "coverage_pct": round(coverage, 2),
        "unevaluated_layers": [
            key for key in weights if key not in scores
        ],
        "note": (
            "Prototype risk score, not a calibrated probability "
            "of compromise."
        ),
    }
@app.get('/api/v1/research/dataset-predict/{record_index}')
def dataset_predict(
    record_index: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db)
):
    import pandas as pd
    import joblib

    project_dir = Path(__file__).resolve().parents[2]
    dataset_path = project_dir / "datasets" / "my_data.csv"
    model_path = project_dir / "ml_model" / "medsecure_model.joblib"

    if not dataset_path.exists() or not model_path.exists():
        raise HTTPException(500, "Dataset or trained model not found")

    df = pd.read_csv(dataset_path)

    if record_index < 0 or record_index >= len(df):
        raise HTTPException(404, "Dataset record not found")

    bundle = joblib.load(model_path)
    model = bundle["model"]
    feature_columns = bundle["feature_columns"]

    row = df.iloc[[record_index]].copy()
    actual_category = str(row["Attack Category"].iloc[0])

    row = row.drop(
        columns=[
            c for c in [
                "Attack Category", "Label",
                "SrcAddr", "DstAddr", "SrcMac", "DstMac"
            ]
            if c in row.columns
        ]
    )

    row = row.reindex(columns=feature_columns)
    prediction = str(model.predict(row)[0])

    audit(
        db=db,
        actor=user.username,
        action="dataset.ml_prediction",
        resource=str(record_index),
    )
    db.commit()

    in_test = record_index in device_data.test_index()
    return {
        "record_index": record_index,
        "split": "test" if in_test else "train",
        "split_note": None if in_test else "This record was used to train the model; its prediction is not an unbiased evaluation.",
        "predicted_category": prediction,
        "actual_category": actual_category,
        "correct": prediction == actual_category,
        "model": "Random Forest",
        "dataset": "DMP IoMT",
        "note": "Dataset demonstration; not a live-device prediction."
    }


@app.get('/health')
def health():
    return {
        'status': 'ok',
        'service': 'MedSecure Sentinel API',
        'mode': 'synthetic research prototype'
    }


@app.get('/ready')
def ready(db: Session = Depends(get_db)):
    return {
        'ready': True,
        'database': 'connected',
        'devices': db.query(Device).count()
    }

@app.post('/api/v1/auth/register')
def register(body:RegisterIn, db:Session=Depends(get_db), authorization:str|None=Header(default=None)):
    if body.role not in ['analyst','administrator']: raise HTTPException(422,'Role must be analyst or administrator')
    actor=body.username
    if signup_mode()=='admin':
        # Closed sign-up: the caller must be a signed-in administrator, who may create analyst or administrator accounts.
        if not authorization: raise HTTPException(403,'Public sign-up is disabled. Ask an administrator to create your account.')
        admin=admin_user(current_user(authorization,db)); actor=admin.username
    if db.query(User).filter_by(username=body.username).first(): raise HTTPException(409,'Username already exists')
    if signup_mode()=='open' and db.query(User).count() and body.role=='administrator': raise HTTPException(403,'Administrator role can only be assigned by an existing administrator')
    u=User(username=body.username,password_hash=hash_password(body.password),role=body.role); db.add(u); audit(db,actor,'user.register',body.username,metadata={'role':body.role,'signup_mode':signup_mode()}); db.commit(); return {'username':u.username,'role':u.role}
def bootstrap_admin(db):
    """Create the first administrator from deployment secrets (BOOTSTRAP_ADMIN_USERNAME / BOOTSTRAP_ADMIN_PASSWORD).
    Does nothing when either variable is unset or when any administrator already exists, so the secret can be removed after first start."""
    username=os.getenv('BOOTSTRAP_ADMIN_USERNAME','').strip(); password=os.getenv('BOOTSTRAP_ADMIN_PASSWORD','')
    if not username or not password: return None
    if db.query(User).filter_by(role='administrator').first(): return None
    if len(password)<12: raise RuntimeError('BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters.')
    if db.query(User).filter_by(username=username).first(): raise RuntimeError(f'Cannot bootstrap administrator: user {username!r} already exists with another role.')
    db.add(User(username=username,password_hash=hash_password(password),role='administrator')); audit(db,'system','user.bootstrap_admin',username); db.commit()
    return username
def _reset_requested(): return os.getenv('ADMIN_PASSWORD_RESET','').strip().lower() in ('1','true','yes')
def reset_admin_password(db):
    """Recover administrator access from deployment secrets, only when ADMIN_PASSWORD_RESET is explicitly enabled.

    Sets the password of the existing administrator named BOOTSTRAP_ADMIN_USERNAME to BOOTSTRAP_ADMIN_PASSWORD (hashed as
    usual) and clears that account's failed-login count and lock. Nothing else changes: no other account, device, key,
    incident or audit record is touched, and rate limiting stays on. It never creates an administrator when one already
    exists and never promotes another user, so a mistyped username stops start-up with a clear error instead.
    Remove ADMIN_PASSWORD_RESET after the first successful sign-in."""
    if not _reset_requested(): return None
    username=os.getenv('BOOTSTRAP_ADMIN_USERNAME','').strip(); password=os.getenv('BOOTSTRAP_ADMIN_PASSWORD','')
    if not username or not password: raise RuntimeError('ADMIN_PASSWORD_RESET needs BOOTSTRAP_ADMIN_USERNAME and BOOTSTRAP_ADMIN_PASSWORD.')
    if len(password)<12: raise RuntimeError('BOOTSTRAP_ADMIN_PASSWORD must be at least 12 characters.')
    u=db.query(User).filter_by(username=username).first()
    admins=[a.username for a in db.query(User).filter_by(role='administrator').order_by(User.id).all()]
    if u is None:
        if not admins: return None  # no administrator yet: the normal bootstrap creates one
        raise RuntimeError(f'ADMIN_PASSWORD_RESET: no administrator named {username!r}. Existing administrators: {", ".join(admins)}. '
                           'Set BOOTSTRAP_ADMIN_USERNAME to one of them.')
    if u.role!='administrator': raise RuntimeError(f'ADMIN_PASSWORD_RESET: {username!r} is not an administrator; its role is not changed.')
    u.password_hash=hash_password(password); u.failed_logins=0; u.locked_until=None; u.active=True
    audit(db,'system','user.admin_password_reset',username,metadata={'trigger':'ADMIN_PASSWORD_RESET'}); db.commit()
    return username
# Login brute-force protection, in two layers:
#  1. Per source (login_throttle): LOGIN_RATE_MAX_FAILURES_PER_ACCOUNT failures from one source for one username, or
#     LOGIN_RATE_MAX_FAILURES_PER_SOURCE failures from one source overall, block that source for LOGIN_RATE_BLOCK_MINUTES
#     (HTTP 429). The account itself stays usable from everywhere else, so one attacker cannot lock a user out.
#  2. Per account (users.failed_logins / locked_until): LOGIN_MAX_FAILURES consecutive failures from any mix of sources
#     lock the account for LOGIN_LOCKOUT_MINUTES. This backstop stops guessing spread across many sources.
# Every 401 uses the same message and unknown usernames are counted like real ones, so responses never reveal
# whether a username exists or is locked.
LOGIN_FAILED_MESSAGE='Invalid username or password, or too many failed attempts. Try again later.'
LOGIN_RATE_LIMIT_MESSAGE='Too many failed sign-in attempts from this connection. Please wait {minutes} minute(s) and try again.'
def login_policy():
    return max(1,int(os.getenv('LOGIN_MAX_FAILURES','20'))), max(1,int(os.getenv('LOGIN_LOCKOUT_MINUTES','15')))
_dummy_hash=[]
def _equalise_timing(password):
    # Unknown usernames still pay the PBKDF2 cost, so response time does not reveal which usernames exist.
    if not _dummy_hash: _dummy_hash.append(hash_password(secrets.token_urlsafe(16)))
    verify_password(password,_dummy_hash[0])
def _aware(dt): return dt if dt is None or dt.tzinfo else dt.replace(tzinfo=timezone.utc)
def login_source(request:Request, frontend_key:str|None, forwarded_ip:str|None)->str:
    """The source used for login rate limiting.

    The Streamlit frontend makes every request from its own server, so it forwards the end user's address in
    X-MedSecure-Client-IP together with the shared FRONTEND_PROXY_KEY. The forwarded address is used only when that key
    matches; otherwise (direct API callers, a wrong or missing key) the connection address is used.
    """
    trusted=os.getenv('FRONTEND_PROXY_KEY','')
    if trusted and frontend_key and forwarded_ip and hmac.compare_digest(trusted.encode(),frontend_key.encode()):
        try: return 'client:'+str(ipaddress.ip_address(forwarded_ip.strip()))
        except ValueError: pass
    return 'peer:'+(request.client.host if request.client else 'unknown')
@app.post('/api/v1/auth/login')
def login(body:LoginIn, request:Request, db:Session=Depends(get_db),
          x_medsecure_frontend_key:str|None=Header(default=None), x_medsecure_client_ip:str|None=Header(default=None)):
    source=login_source(request,x_medsecure_frontend_key,x_medsecure_client_ip)
    wait=throttle.retry_after(source,body.username)
    if wait:
        # Checked before the username is looked up: the answer is the same whether or not the account exists.
        audit(db,body.username,'auth.login','', 'failure',{'reason':'rate limited','source':source}); db.commit()
        raise HTTPException(429,LOGIN_RATE_LIMIT_MESSAGE.format(minutes=max(1,-(-wait//60))),headers={'Retry-After':str(wait)})
    def reject(reason,meta=None):
        triggered=throttle.record_failure(source,body.username)
        if triggered: audit(db,'system','auth.rate_limit',body.username,metadata={'source':source,'limits':triggered,'block_minutes':login_throttle.settings()['block_seconds']//60})
        audit(db,body.username,'auth.login','', 'failure',{'reason':reason,'source':source,**(meta or {})}); db.commit(); raise HTTPException(401,LOGIN_FAILED_MESSAGE)
    u=db.query(User).filter_by(username=body.username).first(); now=datetime.now(timezone.utc)
    if not u:
        _equalise_timing(body.password); reject('invalid credentials')
    if u.locked_until and _aware(u.locked_until)<=now:  # lock period over: start a fresh count
        u.locked_until=None; u.failed_logins=0
    if u.locked_until:
        # Locked: the password is not checked at all, and the attempt neither extends the lock nor counts towards it.
        _equalise_timing(body.password); reject('account locked')
    if not verify_password(body.password,u.password_hash) or not u.active:
        max_failures,lock_minutes=login_policy(); u.failed_logins=(u.failed_logins or 0)+1; meta={'consecutive_failures':u.failed_logins}
        if u.failed_logins>=max_failures:
            u.locked_until=now+timedelta(minutes=lock_minutes); u.failed_logins=0
            audit(db,'system','auth.lockout',u.username,metadata={'failures':max_failures,'locked_minutes':lock_minutes,'locked_until':u.locked_until.isoformat()})
        reject('invalid credentials',meta)
    throttle.record_success(source,body.username)
    u.failed_logins=0; u.locked_until=None; token=create_token(u.username,u.role,int(os.getenv('JWT_MINUTES','60'))); audit(db,u.username,'auth.login',u.username,metadata={'source':source}); db.commit()
    return {'access_token':token,'token_type':'bearer','expires_in':int(os.getenv('JWT_MINUTES','60'))*60,'user':{'username':u.username,'role':u.role}}
@app.middleware('http')
async def _mark_preview_responses(request:Request, call_next):
    response=await call_next(request)
    if getattr(request.state,'preview',False): response.headers[PREVIEW_HEADER]='not-saved'
    return response
@app.post('/api/v1/auth/public-viewer')
def public_viewer_token(db:Session=Depends(get_db)):
    """Read-only access token for the public demonstration. Exists only when PUBLIC_DEMO is enabled."""
    if not public_demo(): raise HTTPException(404,'Not Found')
    u=db.query(User).filter_by(username=PUBLIC_VIEWER_USERNAME,role=VIEWER_ROLE,active=True).first()
    if not u: raise HTTPException(503,'The public demonstration is not ready')
    minutes=int(os.getenv('JWT_MINUTES','60'))
    return {'access_token':create_token(u.username,u.role,minutes),'token_type':'bearer','expires_in':minutes*60,'user':{'username':u.username,'role':u.role}}
@app.get('/api/v1/auth/me')
def me(user:User=Depends(current_user)): return {'username':user.username,'role':user.role}

def event_source(e):
    return (e.evidence or {}).get('source') or ('simulation' if e.simulated else 'application')
@app.get('/api/v1/dashboard')
def dashboard(db:Session=Depends(get_db), user:User=Depends(current_user)):
    devices=db.query(Device).all(); events=db.query(Event).order_by(desc(Event.id)).limit(12).all(); incidents=db.query(Incident).filter(Incident.status!='Resolved').all()
    all_events=db.query(Event).all(); cat={}; by_source={}; auth={}; latest_prediction={}
    for e in all_events:
        cat[e.category]=cat.get(e.category,0)+1; src=event_source(e); by_source[src]=by_source.get(src,0)+1
        if e.category=='Authentication':
            outcome='failed' if e.severity in ('High','Critical') else 'succeeded'
            auth.setdefault(src,{'succeeded':0,'failed':0})[outcome]+=1
        if e.category=='Network traffic AI' and e.device_id and (e.evidence or {}).get('roles'):
            if e.device_id not in latest_prediction or e.id>latest_prediction[e.device_id]['event_id']:
                latest_prediction[e.device_id]={'event_id':e.id,'created_at':e.created_at,'roles':e.evidence['roles'],'model':e.evidence.get('model')}
    try: traffic=device_data.summary([d.device_id for d in devices])
    except FileNotFoundError: traffic=None
    return {'synthetic':True,'total_devices':len(devices),'dataset_linked_devices':sum(device_dict(d)['dataset_linked'] for d in devices),'low_risk':sum(d.risk_category=='Low' for d in devices),'attention':sum(d.risk_category in ['Medium','High'] for d in devices),'high_critical':sum(d.risk_category in ['High','Critical'] for d in devices),'authentication_failures':db.query(Event).filter(Event.category=='Authentication',Event.severity.in_(['High','Critical'])).count(),'suspicious_communication':db.query(Event).filter(Event.category=='Communication').count(),'behavioral_anomalies':db.query(Event).filter(Event.category=='Behavioral AI',Event.severity.in_(['High','Critical'])).count(),'firmware_failures':db.query(Event).filter(Event.category=='Firmware integrity',Event.severity.in_(['High','Critical'])).count(),'open_incidents':len(incidents),'events_by_category':cat,'events_by_source':by_source,'authentication_activity':auth,'dataset_traffic':traffic,'traffic_predictions':[{'device_id':k,**v} for k,v in sorted(latest_prediction.items())],'risk_distribution':{s:sum(d.risk_category==s for d in devices) for s in ['Low','Medium','High','Critical']},'devices':[device_dict(d) for d in devices],'recent_events':[{**event_dict(e),'source':event_source(e)} for e in events],'recent_incidents':[incident_dict(i) for i in incidents[:5]]}

@app.get('/api/v1/devices')
def list_devices(search:str='', risk:str='', db:Session=Depends(get_db), user:User=Depends(current_user)):
    q=db.query(Device)
    if search: q=q.filter((Device.name.contains(search))|(Device.device_id.contains(search))|(Device.device_type.contains(search)))
    if risk: q=q.filter(Device.risk_category==risk)
    return {'items':[device_dict(d) for d in q.order_by(Device.device_id).all()],'total':q.count()}
def _catalog_or_503():
    try: return device_catalog.load_catalog()
    except (FileNotFoundError, KeyError, ValueError) as exc: raise HTTPException(503,f'Device dataset unavailable: {exc}')
@app.get('/api/v1/devices/available')
def available_devices(db:Session=Depends(get_db), user:User=Depends(current_user)):
    """Dataset device IDs that are not yet registered. Registered = a row exists in the devices table."""
    catalog=_catalog_or_503()
    registered={device_catalog.normalize_id(r[0]) for r in db.query(Device.device_id).all()}
    items=[e for did,e in catalog['entities'].items() if did not in registered]
    return {'dataset':catalog['dataset'],'id_column':'SrcMac / DstMac (MAC address)','items':items,'total_in_dataset':len(catalog['entities']),
            'registered_from_dataset':sorted(did for did in catalog['entities'] if did in registered),
            'excluded':list(catalog['excluded'].values())}
@app.post('/api/v1/devices')
def add_device(body:DeviceIn, db:Session=Depends(get_db), user:User=Depends(current_user)):
    if user.role!='administrator': raise HTTPException(403,'Administrator role required')
    catalog=_catalog_or_503(); did=device_catalog.normalize_id(body.device_id)
    if did in catalog['excluded']: raise HTTPException(422,'Device ID is excluded: '+catalog['excluded'][did]['reason'])
    entry=catalog['entities'].get(did)
    if not entry: raise HTTPException(422,f"Device ID '{body.device_id}' is not in the device dataset ({catalog['dataset']})")
    if db.query(Device).filter(func.lower(Device.device_id)==did).first(): raise HTTPException(409,'Device ID is already registered')
    values=body.model_dump(); values['device_id']=did
    # The dataset is the source of truth for the network address when it has exactly one.
    if entry['ip_address']: values['ip_address']=entry['ip_address']
    elif values['ip_address'] not in entry['ip_addresses']: raise HTTPException(422,'IP address must be one recorded for this device in the dataset')
    private,pub,fp=new_device_keypair(); d=Device(**values,public_key_pem=pub,key_fingerprint=fp); db.add(d)
    try: db.flush()  # the unique index on devices.device_id rejects a concurrent duplicate here
    except IntegrityError:
        db.rollback(); audit(db,user.username,'device.register',did,'failure',{'reason':'duplicate'}); db.commit()
        raise HTTPException(409,'Device ID is already registered')
    path=key_path(did)
    with open(path,'w') as f: f.write(private)
    os.chmod(path,0o600)
    audit(db,user.username,'device.register',did,metadata={'key_fingerprint':fp,'source':'dataset','dataset':catalog['dataset']})
    try: db.commit()
    except IntegrityError:
        db.rollback(); os.remove(path); raise HTTPException(409,'Device ID is already registered')
    return device_dict(d)
@app.get('/api/v1/devices/{device_id}')
def get_device(device_id:str, db:Session=Depends(get_db), user:User=Depends(current_user)):
    d=db.query(Device).filter_by(device_id=device_id).first()
    if not d: raise HTTPException(404,'Device not found')
    return {**device_dict(d),'events':[event_dict(e) for e in db.query(Event).filter_by(device_id=device_id).order_by(desc(Event.id)).limit(50).all()]}
@app.patch('/api/v1/devices/{device_id}/state')
def device_state(device_id:str, enabled:Optional[bool]=None, quarantined:Optional[bool]=None, db:Session=Depends(get_db), user:User=Depends(current_user)):
    if user.role!='administrator': raise HTTPException(403,'Administrator role required')
    d=db.query(Device).filter_by(device_id=device_id).first()
    if not d: raise HTTPException(404,'Device not found')
    if enabled is not None: d.enabled=enabled
    if quarantined is not None: d.quarantined=quarantined
    audit(db,user.username,'device.state_change',device_id,metadata={'enabled':d.enabled,'quarantined':d.quarantined}); db.commit(); return device_dict(d)

def linked_device(db, device_id):
    d=db.query(Device).filter_by(device_id=device_id).first()
    if not d: raise HTTPException(404,'Device not found')
    return d
def dataset_call(fn, *args):
    try: return fn(*args)
    except (device_data.NotLinked, PermissionError) as exc: raise HTTPException(422,str(exc))
    except FileNotFoundError as exc: raise HTTPException(503,str(exc))
    except ValueError as exc: raise HTTPException(404,str(exc))
@app.get('/api/v1/devices/{device_id}/traffic')
def device_traffic(device_id:str, role:str='', split:str='all', limit:int=Query(25,ge=1,le=200), offset:int=Query(0,ge=0), db:Session=Depends(get_db), user:User=Depends(current_user)):
    """Dataset flows linked to the device by exact MAC match, per role (source/destination)."""
    d=linked_device(db,device_id); profile=dataset_call(device_data.traffic_profile,d.device_id)
    if split not in ('all','test','train'): raise HTTPException(422,'split must be all, test or train')
    role=role or next(iter(profile['roles']),'')
    if role and role not in profile['roles']: raise HTTPException(422,f'Device does not appear as traffic {role} in the dataset')
    return {**profile,'records':dataset_call(device_data.records,d.device_id,role,split,limit,offset) if role else None}
class TrafficPredictionIn(BaseModel): record_index:Optional[int]=None
@app.post('/api/v1/devices/{device_id}/traffic-prediction')
def device_traffic_prediction(device_id:str, body:TrafficPredictionIn, db:Session=Depends(get_db), user:User=Depends(current_user)):
    """DMP IoMT Random Forest on the device's held-out dataset flows (one record, or all of them)."""
    d=linked_device(db,device_id); result=dataset_call(device_data.predict_records,d.device_id,body.record_index)
    if body.record_index is None:
        attack=sum(r['predicted_attack'] for r in result['roles'].values()); total=sum(r['held_out_records'] for r in result['roles'].values())
        sev='Medium' if attack else 'Info'; title=f'Network traffic AI: {attack} of {total} held-out flows predicted as attack'
        evidence={'source':'dataset','model':result['model'],'split':'test','roles':result['roles']}
    else:
        sev='Medium' if result['predicted_label']=='Attack' else 'Info'; title=f"Network traffic AI: record {body.record_index} predicted {result['predicted_category']}"
        evidence={'source':'dataset','model':result['model'],'split':'test','record_index':body.record_index,'record_roles':result['roles'],'predicted_category':result['predicted_category'],'probabilities':result['probabilities'],'dataset_category':result['dataset_category']}
    e=event(db,d.device_id,'Network traffic AI',sev,title,'Random Forest prediction on held-out historical dataset records; not a confirmed real-world attack.',evidence,simulated=False)
    audit(db,user.username,'network.device_prediction',d.device_id,metadata={'record_index':body.record_index,'event_id':e.id})
    db.commit(); return {**result,'event_id':e.id}
@app.post('/api/v1/devices/{device_id}/communication-analysis')
def device_communication(device_id:str, db:Session=Depends(get_db), user:User=Depends(current_user)):
    """Rule-based communication indicators from the device's dataset flows; feeds the risk engine's communication layer."""
    d=linked_device(db,device_id); result=dataset_call(device_data.communication_indicators,d.device_id,get_setting(db,'communication'))
    sev=result['severity']
    title='Dataset communication: '+('device IP observed with another MAC address' if sev=='High' else 'jitter or packet loss above threshold' if sev=='Medium' else 'indicators within configured thresholds')
    e=event(db,d.device_id,'Communication',sev,title,'Rule-based indicators computed from the device dataset flows; not proof of interception.',result,simulated=False)
    if sev=='High' and not db.query(Incident).filter(Incident.device_id==d.device_id,Incident.category=='Communication',Incident.title=='Device IP observed with another MAC address',Incident.status!='Resolved').first():
        create_incident(db,'Device IP observed with another MAC address','Communication','High',d.device_id,'Dataset flows used this device IP address with a different MAC address, which is consistent with spoofing.',{'event_id':e.id,'identity_conflicts':{r:v['identity_conflicts'] for r,v in result['roles'].items()}})
    risk=recalc_risk(db,d); audit(db,user.username,'communication.analyze',d.device_id,metadata={'severity':sev,'event_id':e.id,'source':'dataset'})
    db.commit(); return {**result,'event_id':e.id,'risk':risk}
@app.get('/api/v1/devices/{device_id}/trace')
def device_trace(device_id:str, db:Session=Depends(get_db), user:User=Depends(current_user)):
    """Everything recorded for one Device ID: identity, dataset link, events per layer, incidents, audit trail, risk."""
    d=linked_device(db,device_id); entry=dataset_entry(d.device_id); profile=None; reason=None
    if entry:
        try: profile=device_data.traffic_profile(d.device_id)
        except FileNotFoundError as exc: reason=str(exc)
    else: reason='This Device ID was not registered from the dataset, so no dataset records can be associated with it.'
    events=db.query(Event).filter_by(device_id=d.device_id).order_by(desc(Event.id)).all(); layers={}
    for e in events:
        layer=layers.setdefault(e.category,{'events':0,'by_source':{},'latest':None})
        layer['events']+=1; src=event_source(e); layer['by_source'][src]=layer['by_source'].get(src,0)+1
        if layer['latest'] is None: layer['latest']={**event_dict(e),'source':src}
    audits=[a for a in db.query(Audit).order_by(desc(Audit.id)).limit(2000).all() if a.resource==d.device_id or (a.metadata_json or {}).get('device_id')==d.device_id]
    return {'device':device_dict(d),
            'identity':{'device_id':d.device_id,'mac_address':entry['mac_address'] if entry else None,'ip_address':d.ip_address,
                        'dataset_ip_addresses':entry['ip_addresses'] if entry else [],'link_basis':'Device ID equals a MAC address in the dataset' if entry else None},
            'dataset':profile,'dataset_link_reason':reason,'layers':layers,
            'events':[{**event_dict(e),'source':event_source(e)} for e in events[:100]],
            'incidents':[incident_dict(i) for i in db.query(Incident).filter_by(device_id=d.device_id).order_by(desc(Incident.id)).all()],
            'audit':[{'id':a.id,'actor':a.actor,'action':a.action,'resource':a.resource,'outcome':a.outcome,'metadata':a.metadata_json,'created_at':a.created_at} for a in audits[:100]]}
@app.get('/api/v1/traffic/summary')
def traffic_summary(db:Session=Depends(get_db), user:User=Depends(current_user)):
    return dataset_call(device_data.summary,[r[0] for r in db.query(Device.device_id).all()])

@app.post('/api/v1/authentication/{device_id}/challenge')
def challenge(device_id:str, db:Session=Depends(get_db), user:User=Depends(current_user)):
    d=db.query(Device).filter_by(device_id=device_id).first()
    if not d or not d.enabled or d.quarantined: raise HTTPException(404,'Enabled, non-quarantined device not found')
    nonce=secrets.token_urlsafe(32); exp=datetime.now(timezone.utc)+timedelta(minutes=2); payload=json.dumps({'device_id':device_id,'nonce':nonce,'purpose':'device-authentication','expires_at':exp.isoformat()},sort_keys=True,separators=(',',':'))
    c=Challenge(nonce=nonce,device_id=device_id,payload=payload,expires_at=exp); db.add(c); audit(db,user.username,'auth.challenge.create',device_id); db.commit(); return {'nonce':nonce,'payload':payload,'expires_at':exp,'fingerprint':d.key_fingerprint}
@app.post('/api/v1/authentication/{device_id}/simulate-sign')
def simulate_sign(device_id:str, nonce:str, db:Session=Depends(get_db), user:User=Depends(current_user)):
    c=db.query(Challenge).filter_by(device_id=device_id,nonce=nonce).first()
    if not c or c.consumed: raise HTTPException(400,'Challenge missing or already consumed')
    keypath=key_path(device_id)
    if not os.path.exists(keypath): raise HTTPException(400,'Local simulation private key unavailable')
    signature=sign_payload(open(keypath).read(),c.payload); return {'signature':signature,'warning':'Development-only simulated device signing; private key is kept server-side.'}
@app.post('/api/v1/authentication/{device_id}/verify')
def verify_auth(device_id:str, body:VerifyIn, nonce:str=Query(...), db:Session=Depends(get_db), user:User=Depends(current_user)):
    c=db.query(Challenge).filter_by(device_id=device_id,nonce=nonce).first(); d=db.query(Device).filter_by(device_id=device_id).first()
    if not c or not d: raise HTTPException(404,'Challenge or device not found')
    if c.consumed: event(db,device_id,'Authentication','High','Replay attempt rejected','Challenge was already consumed.'); audit(db,user.username,'auth.verify',device_id,'failure',{'reason':'replay'}); db.commit(); raise HTTPException(409,'Challenge already consumed (replay rejected)')
    c.consumed=True; exp=c.expires_at
    if exp.tzinfo is None: exp=exp.replace(tzinfo=timezone.utc)
    valid=exp>datetime.now(timezone.utc) and verify_signature(d.public_key_pem or '',c.payload,body.signature)
    if valid: event(db,device_id,'Authentication','Info','Device signature verified','Valid RSA-PSS/SHA-256 signature.',{'fingerprint':d.key_fingerprint,'nonce':nonce},simulated=False); d.last_seen=datetime.now(timezone.utc)
    else:
        event(db,device_id,'Authentication','High','Device signature rejected','Invalid, malformed, or expired signature.',{'challenge_expired':exp<=datetime.now(timezone.utc),'nonce':nonce},simulated=False); create_incident(db,'Invalid device signature','Authentication','High',device_id,'Device authentication verification failed.',{'fingerprint':d.key_fingerprint})
        check_credential_misuse(db,d)
    risk=recalc_risk(db,d)
    audit(db,user.username,'auth.verify',device_id,'success' if valid else 'failure',{'risk_score':risk['risk_score']}); db.commit(); return {'verified':valid,'status':'Verified' if valid else 'Rejected','algorithm':'RSA-PSS with SHA-256','fingerprint':d.key_fingerprint,'risk_score':d.risk_score,'risk_category':d.risk_category}
def check_credential_misuse(db, d):
    """Raise a credential-misuse event when in-app signature rejections for a device reach the configured threshold."""
    rule=get_setting(db,'credentials'); limit=int(rule.get('failed_attempts',5)); window=int(rule.get('window_minutes',10))
    since=datetime.now(timezone.utc)-timedelta(minutes=window)
    rejected=[e for e in db.query(Event).filter(Event.device_id==d.device_id,Event.category=='Authentication',Event.title=='Device signature rejected',Event.simulated.is_(False)).all()
              if (e.created_at if e.created_at.tzinfo else e.created_at.replace(tzinfo=timezone.utc))>=since]
    if len(rejected)==limit:  # fire once when the threshold is reached
        ev={'failed_attempts':len(rejected),'window_minutes':window,'rule':f'failed_attempts >= {limit}','event_ids':[e.id for e in rejected]}
        event(db,d.device_id,'Credential misuse','High','Repeated device authentication failures','Signature rejections reached the configured threshold.',ev,simulated=False)
        create_incident(db,'Repeated device authentication failures','Credential misuse','High',d.device_id,'Authentication failures for this device reached the configured threshold.',ev)

class AuthDemoIn(BaseModel): mode:str='valid'
@app.post('/api/v1/authentication/{device_id}/demonstration')
def authentication_demonstration(device_id:str, body:AuthDemoIn, db:Session=Depends(get_db), user:User=Depends(current_user)):
    """The complete challenge-response in one request, using the existing steps unchanged: issue a challenge, sign it with
    the device's server-side key (development simulation of the device), verify it. 'tampered' alters one character of the
    signature before verification; 'replay' verifies the same signed challenge a second time. For public visitors this runs
    as a preview (nothing is saved), which is why it is one request: a separate challenge would not survive to the next."""
    if body.mode not in ('valid','tampered','replay'): raise HTTPException(422,'mode must be valid, tampered or replay')
    issued=challenge(device_id,db,user); signature=simulate_sign(device_id,issued['nonce'],db,user)['signature']
    if body.mode=='tampered':
        i=len(signature)//2; signature=signature[:i]+('A' if signature[i]!='A' else 'B')+signature[i+1:]
    result={'mode':body.mode,'challenge':issued,'signature':signature,
            'verification':verify_auth(device_id,VerifyIn(signature=signature),issued['nonce'],db,user)}
    if body.mode=='replay':
        try: verify_auth(device_id,VerifyIn(signature=signature),issued['nonce'],db,user); result['replay']={'status_code':200,'detail':'accepted'}
        except HTTPException as e: result['replay']={'status_code':e.status_code,'detail':e.detail}
    return result
@app.post('/api/v1/analysis/behavior')
def behavior(body:InferIn, db:Session=Depends(get_db), user:User=Depends(current_user)):
    try: result=infer(body.sample)
    except (ValueError,TypeError) as e: raise HTTPException(422,str(e))
    d=None
    if body.device_id:
        d=db.query(Device).filter_by(device_id=body.device_id).first()
        if not d: raise HTTPException(404,'Device not found')
    sev='High' if result['classification']=='Anomalous' else 'Info'
    # Telemetry is entered in the synthetic feature space; the dataset has no CPU/memory/session fields for this model.
    event(db,d.device_id if d else None,'Behavioral AI',sev,'Behavioral anomaly '+result['classification'].lower(), 'Isolation Forest synthetic telemetry inference.',{**result,'telemetry_source':'user-entered values in the synthetic telemetry feature space'})
    if d and result['classification']=='Anomalous': create_incident(db,'Abnormal device behavior','Behavioral AI','High',d.device_id,'Isolation Forest marked synthetic telemetry as anomalous.',result)
    if d: result={**result,'device_id':d.device_id,'risk':recalc_risk(db,d)}
    audit(db,user.username,'behavior.analyze',d.device_id if d else 'batch',metadata={'classification':result['classification']}); db.commit(); return result
@app.post('/api/v1/analysis/behavior/evaluate')
def behavior_eval(user:User=Depends(current_user)): return evaluate()

@app.post('/api/v1/simulations/{scenario}')
def run_scenario(scenario:str, body:ScenarioIn, db:Session=Depends(get_db), user:User=Depends(current_user)):
    d=db.query(Device).filter_by(device_id=body.device_id).first() if body.device_id else db.query(Device).first()
    if not d: raise HTTPException(400,'Create or seed a device first')
    before={'risk_score':d.risk_score,'trust_score':d.trust_score,'risk_category':d.risk_category}; outputs=[]
    if scenario=='normal':
        event(db,d.device_id,'Authentication','Info','Normal authentication succeeded','Synthetic normal scenario.',{'signature':'valid simulated RSA-PSS'}); event(db,d.device_id,'Behavioral AI','Info','Normal telemetry observed','Synthetic telemetry within baseline.',{'packet_rate':40,'response_ms':35}); event(db,d.device_id,'Communication','Info','Communication baseline normal','No configured communication rule exceeded.',{'latency_ms':35,'jitter_ms':4,'packet_loss_pct':0.2}); event(db,d.device_id,'Firmware integrity','Info','Firmware integrity verified','Synthetic trusted digest matched.',{'hash_match':True,'version':d.firmware_version}); outputs.append('Normal synthetic evidence recorded')
    elif scenario in ['invalid-signature','credential-misuse']:
        cat='Authentication' if scenario=='invalid-signature' else 'Credential misuse'; title='Invalid device signature rejected' if scenario=='invalid-signature' else 'Credential misuse threshold exceeded'; ev={'failed_attempts':7,'window_minutes':5,'rule':'failed_attempts >= 5'}
        event(db,d.device_id,cat,'High',title,'Controlled simulated security scenario.',ev); create_incident(db,title,cat,'High',d.device_id,'Investigation required; this is simulated evidence.',ev); outputs.append('High-severity event and incident created')
    elif scenario=='abnormal-behavior':
        sample={'packet_rate':130,'response_ms':190,'cpu_pct':92,'memory_pct':93,'failed_requests':9,'connection_frequency':14,'bytes_sent':95000,'session_seconds':40,'reconnections':6,'error_frequency':8}
        result=infer(sample); event(db,d.device_id,'Behavioral AI','High','Abnormal synthetic telemetry detected','Isolation Forest inference.',result); create_incident(db,'Abnormal device behavior','Behavioral AI','High',d.device_id,'Isolation Forest anomaly from synthetic sample.',result); outputs.append(result)
    elif scenario=='suspicious-communication':
        ev={'latency_ms':260,'jitter_ms':75,'packet_loss_pct':12,'reconnections':11,'thresholds':DEFAULT_SETTINGS['communication'],'indicators':['latency spike','high jitter','packet loss','reconnection burst']}; event(db,d.device_id,'Communication','High','Suspicious communication indicators','MITM-like indicators; not proof of interception.',ev); create_incident(db,'Suspicious communication pattern','Communication','High',d.device_id,'Multiple simulated communication indicators exceeded thresholds.',ev); outputs.append(ev)
    elif scenario in ['tampered-firmware','firmware-downgrade']:
        ver='0.9.0' if scenario=='firmware-downgrade' else d.firmware_version; ev={'version':ver,'minimum_version':DEFAULT_SETTINGS['minimum_firmware_version'],'hash_match':False if scenario=='tampered-firmware' else None,'rule':'SHA-256 mismatch' if scenario=='tampered-firmware' else 'version below minimum'}
        title='Firmware hash mismatch' if scenario=='tampered-firmware' else 'Firmware downgrade blocked'; event(db,d.device_id,'Firmware integrity','Critical',title,'Synthetic firmware policy violation.',ev); create_incident(db,title,'Firmware integrity','Critical',d.device_id,'Firmware policy violation in controlled simulation.',ev); outputs.append(ev)
    elif scenario=='combined':
        for cat,title,sev,ev in [('Authentication','Invalid signature', 'High',{'valid':False}),('Behavioral AI','Anomalous telemetry','High',{'packet_rate':130,'cpu_pct':92}),('Communication','Suspicious communication','High',{'latency_ms':260,'jitter_ms':75}),('Credential misuse','Repeated failed authentication','High',{'failed_attempts':7}),('Firmware integrity','Firmware integrity mismatch','Critical',{'hash_match':False})]:
            event(db,d.device_id,cat,sev,title,'Combined simulated scenario.',ev)
        create_incident(db,'Combined multilayer security incident','Multilayer','Critical',d.device_id,'Multiple synthetic security layers generated alerts.',{'layers':['authentication','behavior','communication','credentials','firmware']}); outputs.append('Five layers recorded and consolidated incident created')
    else: raise HTTPException(404,'Unknown scenario. Use normal, invalid-signature, abnormal-behavior, suspicious-communication, credential-misuse, tampered-firmware, firmware-downgrade, combined.')
    risk=recalc_risk(db,d); audit(db,user.username,'simulation.run',scenario,metadata={'device_id':d.device_id,'simulated':True}); db.commit()
    return {'scenario':scenario,'simulated':True,'device_id':d.device_id,'before':before,'after':{'risk_score':d.risk_score,'trust_score':d.trust_score,'risk_category':d.risk_category},'risk_assessment':risk,'results':outputs,'events':[event_dict(e) for e in db.query(Event).filter_by(device_id=d.device_id).order_by(desc(Event.id)).limit(10).all()],'incidents':[incident_dict(i) for i in db.query(Incident).filter_by(device_id=d.device_id).order_by(desc(Incident.id)).limit(5).all()]}

@app.post('/api/v1/risk/{device_id}/recalculate')
def risk(device_id:str, db:Session=Depends(get_db), user:User=Depends(current_user)):
    d=db.query(Device).filter_by(device_id=device_id).first()
    if not d: raise HTTPException(404,'Device not found')
    result=recalc_risk(db,d); audit(db,user.username,'risk.recalculate',device_id); db.commit(); return result
@app.get('/api/v1/incidents')
def incidents(status:str='', db:Session=Depends(get_db), user:User=Depends(current_user)):
    q=db.query(Incident)
    if status: q=q.filter(Incident.status==status)
    return {'items':[incident_dict(i) for i in q.order_by(desc(Incident.created_at)).all()]}
@app.patch('/api/v1/incidents/{incident_id}')
def update_incident(incident_id:int, body:IncidentUpdate, db:Session=Depends(get_db), user:User=Depends(current_user)):
    i=db.query(Incident).filter_by(id=incident_id).first()
    if not i: raise HTTPException(404,'Incident not found')
    if body.status and body.status not in ['Open','Acknowledged','Investigating','Resolved']: raise HTTPException(422,'Invalid incident status')
    previous=i.status
    for k,v in body.model_dump(exclude_none=True).items(): setattr(i,k,v)
    audit(db,user.username,'incident.status_change',str(i.id),metadata={'from':previous,'to':i.status}); db.commit(); return incident_dict(i)
@app.get('/api/v1/events')
def events(category:str='', db:Session=Depends(get_db), user:User=Depends(current_user)):
    q=db.query(Event)
    if category: q=q.filter(Event.category==category)
    return {'items':[event_dict(e) for e in q.order_by(desc(Event.id)).limit(500).all()]}
@app.get('/api/v1/topology')
def topology(db:Session=Depends(get_db), user:User=Depends(current_user)):
    devices=db.query(Device).all(); nodes=[{'id':d.device_id,'type':'gateway' if 'gateway' in d.device_type.lower() else 'device','label':d.name,'device':device_dict(d)} for d in devices]
    edges=[]; gateway=next((d for d in devices if 'gateway' in d.device_type.lower()),None)
    if gateway:
        for d in devices:
            if d.device_id != gateway.device_id: edges.append({'id':f'{gateway.device_id}-{d.device_id}','source':gateway.device_id,'target':d.device_id,'suspicious':d.risk_category in ['High','Critical']})
    return {'synthetic':True,'nodes':nodes,'edges':edges}
@app.get('/api/v1/audit')
def audit_logs(db:Session=Depends(get_db), user:User=Depends(current_user)):
    if user.role==VIEWER_ROLE:
        # Public view: no actors, metadata (IP addresses), account or sign-in records.
        rows=db.query(Audit).filter(~Audit.action.like('auth.%'),~Audit.action.like('user.%')).order_by(desc(Audit.id)).limit(500).all()
        return {'redacted':True,'items':[{'id':a.id,'action':a.action,'resource':a.resource,'outcome':a.outcome,'created_at':a.created_at} for a in rows]}
    return {'items':[{'id':a.id,'actor':a.actor,'action':a.action,'resource':a.resource,'outcome':a.outcome,'metadata':a.metadata_json,'created_at':a.created_at} for a in db.query(Audit).order_by(desc(Audit.id)).limit(500).all()]}
@app.get('/api/v1/settings')
def settings(db:Session=Depends(get_db), user:User=Depends(current_user)):
    stored={s.key:s.value for s in db.query(AppSetting).all()}; return {**DEFAULT_SETTINGS,**stored}
@app.put('/api/v1/settings/{key}')
def update_setting(key:str, body:SettingIn, db:Session=Depends(get_db), user:User=Depends(admin_user)):
    if key not in DEFAULT_SETTINGS: raise HTTPException(404,'Unknown setting key')
    if key=='risk_weights':
        vals=body.value
        if set(vals)!=set(DEFAULT_SETTINGS['risk_weights']) or any(not isinstance(v,(int,float)) or v<0 for v in vals.values()) or abs(sum(vals.values())-100)>0.001: raise HTTPException(422,'Risk weights must include all five layers and total 100')
    row=db.query(AppSetting).filter_by(key=key).first()
    if row: row.value=body.value
    else: db.add(AppSetting(key=key,value=body.value))
    audit(db,user.username,'settings.update',key,metadata=body.value); db.commit(); return {'key':key,'value':body.value}
@app.get('/api/v1/research/evaluation')
def research(user:User=Depends(current_user)): return evaluate()
@app.get('/api/v1/research/features')
def research_features(user:User=Depends(current_user)): return {'features':FEATURES,'synthetic':True}
@app.get('/api/v1/export/devices')
def export_devices(db:Session=Depends(get_db), user:User=Depends(current_user)):
    import csv,io
    from fastapi.responses import StreamingResponse
    out=io.StringIO(); w=csv.DictWriter(out,fieldnames=['device_id','name','device_type','firmware_version','ip_address','location','risk_score','trust_score','risk_category']); w.writeheader()
    for d in db.query(Device).all(): w.writerow({k:device_dict(d).get(k) for k in w.fieldnames})
    from io import BytesIO
    return StreamingResponse(iter([out.getvalue()]),media_type='text/csv',headers={'Content-Disposition':'attachment; filename="medsecure-devices.csv"'})
@app.post('/api/v1/seed')
def seed(db:Session=Depends(get_db), user:User=Depends(admin_user)):
    if db.query(Device).count(): return {'message':'Sample devices already exist','count':db.query(Device).count()}
    samples=[('MON-001','Bedside Monitor 01','Patient monitor','192.0.2.11'),('WRB-002','Wearable Sensor 02','Wearable sensor','192.0.2.12'),('GW-001','Monitoring Gateway','Remote patient-monitoring gateway','192.0.2.20'),('MED-003','Smart Infusion Unit 03','Smart medical equipment','192.0.2.13'),('ENV-004','Room Environment Sensor','Environmental monitoring sensor','192.0.2.14')]
    for did,name,typ,ip in samples:
        priv,pub,fp=new_device_keypair(); d=Device(device_id=did,name=name,device_type=typ,ip_address=ip,public_key_pem=pub,key_fingerprint=fp); db.add(d); db.flush()
        with open(os.path.join(KEY_DIR,did+'.pem'),'w') as f: f.write(priv)
        os.chmod(os.path.join(KEY_DIR,did+'.pem'),0o600)
    db.commit(); audit(db,user.username,'demo.seed','devices',metadata={'count':len(samples)}); db.commit(); return {'message':'Synthetic devices initialized','count':len(samples),'synthetic':True}


# ---------------------------------------------------------------------------
# Image-based traffic detection (CNN on 8x8 CICIoMT2024 traffic images)
# ---------------------------------------------------------------------------
MAX_IMAGE_BYTES = 2 * 1024 * 1024


@app.post('/api/v1/image-detection/predict')
async def predict_uploaded_image(file: UploadFile = File(...), db: Session = Depends(get_db), user: User = Depends(current_user)):
    if file.content_type not in ('image/png', 'image/jpeg'):
        raise HTTPException(415, 'Upload a PNG or JPEG traffic-representation image.')
    contents = await file.read(MAX_IMAGE_BYTES + 1)
    if len(contents) > MAX_IMAGE_BYTES:
        raise HTTPException(413, 'Image must be under 2 MB.')
    try:
        # Imported lazily so the rest of the API still starts if PyTorch is unavailable.
        from .image_detection.cnn_service import predict_image
    except ImportError as exc:
        raise HTTPException(503, f'Image detection is unavailable: {exc}')
    try:
        with Image.open(BytesIO(contents)) as image:
            image.load()
            result = predict_image(image)
    except UnidentifiedImageError:
        raise HTTPException(400, 'Invalid image file.')
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    audit(db, user.username, 'image.predict', file.filename or 'upload', metadata={'prediction': result['prediction'], 'confidence': result['confidence']})
    db.commit()
    return result


# ---------------------------------------------------------------------------
# Network-traffic detection (Random Forest trained on CICIoMT2024 flow features)
# ---------------------------------------------------------------------------
class NetworkTrafficIn(BaseModel):
    sample: dict[str, float]
    model: str = 'random_forest'  # or 'rfe_mlp'


@app.post('/api/v1/analysis/network-traffic')
def network_traffic_analysis(body: NetworkTrafficIn, db: Session = Depends(get_db), user: User = Depends(current_user)):
    try:
        # Imported lazily: the module loads a ~49 MB model, and the rest of the API
        # should still start if the artifacts are missing.
        from .network_detection import predict_network_traffic
    except (ImportError, RuntimeError) as exc:
        raise HTTPException(503, f'Network traffic detection is unavailable: {exc}')
    try:
        result = predict_network_traffic(body.sample, body.model)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    audit(db, user.username, 'network.analyze', 'network-flow', metadata={'classification': result['classification'], 'model': result['model']})
    db.commit()
    return result


DATASET_DEVICE_PROFILES={('Traffic source',):('Dataset sensor','Wearable sensor'),('Traffic destination',):('Dataset server','Medical data server')}
def prepare_public_demo(db):
    """PUBLIC_DEMO start-up: make the read-only demonstration show real dataset results after every (re)start.

    Ensures the viewer account exists, registers the legitimate dataset devices that are not registered yet (the normal
    registration code, so each gets its key pair), and runs only the dataset-derived analyses (communication indicators and
    held-out traffic predictions, which also update the risk score) for devices that have none yet. Runs no simulations.
    Recorded with actor 'system'. Idempotent: existing devices and results are left as they are."""
    if not public_demo(): return None
    if not db.query(User).filter_by(username=PUBLIC_VIEWER_USERNAME).first():
        # Random password that is never stored or shown: the account cannot sign in, it only receives viewer tokens.
        db.add(User(username=PUBLIC_VIEWER_USERNAME,password_hash=hash_password(secrets.token_urlsafe(48)),role=VIEWER_ROLE)); db.commit()
    system=User(username='system',role='administrator')  # in-memory actor for the audit trail; not saved as an account
    try: catalog=device_catalog.load_catalog()
    except Exception as e: print(f'Public demo: dataset catalogue unavailable ({e}); no devices prepared.'); return None
    registered={device_catalog.normalize_id(r[0]) for r in db.query(Device.device_id).all()}; prepared=[]
    for did,entry in catalog['entities'].items():
        if did in registered: continue
        name,dtype=DATASET_DEVICE_PROFILES.get(tuple(entry['roles']),('Dataset device','Smart medical equipment'))
        add_device(DeviceIn(device_id=did,name=f'{name} {did}',device_type=dtype,location='Simulated Ward B',firmware_version='1.0.0',
                            ip_address=entry['ip_address'] or entry['ip_addresses'][0]),db,system); prepared.append(did)
    for d in db.query(Device).all():
        if not dataset_entry(d.device_id): continue
        if not db.query(Event).filter(Event.device_id==d.device_id,Event.category=='Communication',Event.simulated.is_(False)).first():
            device_communication(d.device_id,db,system)
        if not db.query(Event).filter(Event.device_id==d.device_id,Event.category=='Network traffic AI',Event.simulated.is_(False)).first():
            device_traffic_prediction(d.device_id,TrafficPredictionIn(),db,system)
    return prepared
@app.on_event('startup')
def _bootstrap_admin_on_startup():
    from .database import SessionLocal
    with SessionLocal() as db:
        # A refused administrator secret (mistyped username, short password, ...) changes no account, and must not take
        # the rest of the application down with it: report it in the log and keep starting.
        reset=created=refused=None
        try:
            reset=reset_admin_password(db)
            if not reset: created=bootstrap_admin(db)
        except RuntimeError as e:
            db.rollback(); refused=e
            print(f'Administrator secrets not applied, no account was changed: {e}')
        admins=[a.username for a in db.query(User).filter_by(role='administrator').order_by(User.id).all()]
        if public_demo():
            prepared=prepare_public_demo(db)
            if prepared is not None: print(f'Public read-only demonstration ready; dataset devices registered at start-up: {", ".join(prepared) or "none (already registered)"}')
    if reset: print(f'Administrator password reset from deployment secrets: {reset}. Remove ADMIN_PASSWORD_RESET now.')
    elif created: print(f'Bootstrap administrator created: {created}')
    elif not refused and os.getenv('BOOTSTRAP_ADMIN_USERNAME') and os.getenv('BOOTSTRAP_ADMIN_PASSWORD'):
        # Changing the bootstrap secrets never changes an existing administrator; say so instead of failing silently.
        print(f'BOOTSTRAP_ADMIN_* ignored: an administrator already exists ({", ".join(admins)}). '
              'To set that administrator\'s password from the secrets, also set ADMIN_PASSWORD_RESET=true and restart.')
