"""Public read-only demonstration (PUBLIC_DEMO): viewer tokens can read but never change anything."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.database import Base, get_db
from app import main
from app.main import app
from app.models import User, Device, Event, Incident, Audit

SENSOR, SERVER, ATTACKER = '84:3a:4b:0f:5b:94', 'b8:ca:3a:cf:0b:87', 'd8:9e:f3:95:02:75'


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'public.db'}", connect_args={'check_same_thread': False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override():
        db = Session()
        try: yield db
        finally: db.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override
    monkeypatch.setattr(main, 'KEY_DIR', str(tmp_path / 'keys')); os.makedirs(tmp_path / 'keys')
    monkeypatch.setenv('PUBLIC_DEMO', 'true')
    monkeypatch.setenv('SIGNUP_MODE', 'admin')  # as in the deployment (production default)
    with Session() as db:
        main.prepare_public_demo(db)
    yield TestClient(app), Session
    if previous is None: app.dependency_overrides.pop(get_db, None)
    else: app.dependency_overrides[get_db] = previous


def viewer(client):
    r = client.post('/api/v1/auth/public-viewer')
    assert r.status_code == 200 and r.json()['user'] == {'username': 'public_viewer', 'role': 'viewer'}
    return {'Authorization': f"Bearer {r.json()['access_token']}"}


def counts(Session):
    with Session() as db:
        return {m.__name__: db.query(m).count() for m in (User, Device, Event, Incident, Audit)}


def test_startup_registers_the_dataset_devices_with_real_dataset_results_only(env, tmp_path):
    _, Session = env
    with Session() as db:
        assert sorted(d.device_id for d in db.query(Device).all()) == [SENSOR, SERVER]  # never the excluded attacker MAC
        events = db.query(Event).all()
        assert {e.category for e in events} >= {'Communication', 'Network traffic AI'}
        assert all(not e.simulated and (e.evidence or {}).get('source') in ('dataset', 'risk engine') for e in events)
        assert db.query(Device).filter_by(device_id=SENSOR).one().risk_score is not None
        assert {a.actor for a in db.query(Audit).all()} == {'system'}
        viewer_user = db.query(User).filter_by(username='public_viewer').one()
        assert viewer_user.role == 'viewer' and db.query(User).count() == 1
    assert sorted(os.listdir(tmp_path / 'keys')) == ['84-3a-4b-0f-5b-94.pem', 'b8-ca-3a-cf-0b-87.pem']


def test_startup_preparation_is_idempotent(env):
    _, Session = env
    before = counts(Session)
    with Session() as db:
        assert main.prepare_public_demo(db) == []
    assert counts(Session) == before


def test_viewer_can_read_every_public_page(env):
    client, _ = env
    h = viewer(client)
    for path in ('/api/v1/dashboard', '/api/v1/devices', '/api/v1/devices/available', f'/api/v1/devices/{SENSOR}',
                 f'/api/v1/devices/{SENSOR}/trace', f'/api/v1/devices/{SERVER}/traffic?limit=5', '/api/v1/traffic/summary',
                 '/api/v1/incidents', '/api/v1/events', '/api/v1/audit', '/api/v1/auth/me'):
        assert client.get(path, headers=h).status_code == 200, path
    r = client.post('/api/v1/analysis/behavior/evaluate', headers=h)
    assert r.status_code == 200 and r.json()['model'] == 'IsolationForest'


WRITES = [
    ('post', '/api/v1/auth/register', {'username': 'intruder', 'password': 'A-long-password-1', 'role': 'administrator'}),
    ('post', '/api/v1/devices', {'device_id': SENSOR, 'name': 'x', 'device_type': 'x'}),
    ('patch', f'/api/v1/devices/{SENSOR}/state', {'state': 'Quarantined'}),
    ('post', f'/api/v1/devices/{SENSOR}/traffic-prediction', {}),
    ('post', f'/api/v1/devices/{SENSOR}/communication-analysis', None),
    ('post', f'/api/v1/authentication/{SENSOR}/challenge', None),
    ('post', f'/api/v1/authentication/{SENSOR}/simulate-sign?nonce=abc', None),
    ('post', f'/api/v1/authentication/{SENSOR}/verify?nonce=abc', {'signature': 'x'}),
    ('post', '/api/v1/analysis/behavior', {'sample': {f: 1.0 for f in main.FEATURES}}),
    ('post', '/api/v1/simulations/combined', {'device_id': SENSOR}),
    ('post', f'/api/v1/risk/{SENSOR}/recalculate', None),
    ('patch', '/api/v1/incidents/1', {'status': 'Resolved'}),
    ('put', '/api/v1/settings/communication', {'value': {}}),
    ('post', '/api/v1/seed', None),
    ('post', '/api/v1/analysis/network-traffic', {'sample': {}}),
    ('get', '/api/v1/research/dataset-predict/0', None),
]


@pytest.mark.parametrize('method,path,body', WRITES, ids=[w[1] for w in WRITES])
def test_viewer_cannot_change_anything(env, method, path, body):
    client, Session = env
    h = viewer(client)
    before = counts(Session)
    kwargs = {'headers': h, **({'json': body} if body is not None else {})}
    r = getattr(client, method)(path, **kwargs)
    assert r.status_code == 403 and r.json()['detail'] == 'The public demonstration is read-only'
    assert counts(Session) == before


def test_image_upload_is_refused_for_viewers(env):
    client, Session = env
    before = counts(Session)
    r = client.post('/api/v1/image-detection/predict', headers=viewer(client), files={'file': ('x.png', b'\x89PNG', 'image/png')})
    assert r.status_code == 403 and counts(Session) == before


def test_public_audit_view_hides_actors_metadata_and_sign_in_records(env):
    client, Session = env
    with Session() as db:
        db.add(Audit(actor='admin_name', action='auth.login', resource='', outcome='failure', metadata_json={'source': 'client:203.0.113.5'}))
        db.add(Audit(actor='admin_name', action='user.register', resource='teammate', outcome='success', metadata_json={})); db.commit()
    body = client.get('/api/v1/audit', headers=viewer(client)).json()
    assert body['redacted'] and body['items']
    assert all(set(i) == {'id', 'action', 'resource', 'outcome', 'created_at'} for i in body['items'])
    assert not any(i['action'].startswith(('auth.', 'user.')) for i in body['items'])
    assert 'admin_name' not in str(body) and '203.0.113.5' not in str(body) and 'teammate' not in str(body)


def test_viewer_account_cannot_sign_in_and_tokens_stop_when_public_mode_is_off(env, monkeypatch):
    client, _ = env
    assert client.post('/api/v1/auth/login', json={'username': 'public_viewer', 'password': 'anything-at-all'}).status_code == 401
    h = viewer(client)
    monkeypatch.setenv('PUBLIC_DEMO', 'false')
    assert client.post('/api/v1/auth/public-viewer').status_code == 404
    assert client.get('/api/v1/dashboard', headers=h).status_code == 401  # an issued viewer token is useless outside public mode


def test_public_mode_is_off_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv('PUBLIC_DEMO', raising=False)
    assert TestClient(app).post('/api/v1/auth/public-viewer').status_code == 404
    engine = create_engine(f"sqlite:///{tmp_path / 'off.db'}"); Base.metadata.create_all(bind=engine)
    with sessionmaker(bind=engine)() as db:
        assert main.prepare_public_demo(db) is None and db.query(Device).count() == 0
