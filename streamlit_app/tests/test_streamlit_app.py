"""End-to-end tests of every Streamlit page against the real backend (tests run in file order on one database)."""

import json

import pytest
import requests

from streamlit.testing.v1 import AppTest

from conftest import APP_DIR

SENSOR = '84:3a:4b:0f:5b:94'
SERVER = 'b8:ca:3a:cf:0b:87'
ATTACKER = 'd8:9e:f3:95:02:75'
TIMEOUT = 180


def page(view: str, session: dict) -> AppTest:
    """Run one page module exactly as the app does, with a signed-in session."""
    script = (f'import sys\nsys.path.insert(0, {str(APP_DIR)!r})\n'
              f'from views import {view}\n{view}.render()\n')
    at = AppTest.from_string(script, default_timeout=TIMEOUT)
    at.session_state['token'] = session['access_token']
    at.session_state['user'] = session['user']
    return at.run()


def ok(at: AppTest) -> AppTest:
    assert not at.exception, [e.value for e in at.exception]
    return at


def errors(at):
    return [e.value for e in at.error]


def texts(at) -> str:
    parts = [m.value for m in at.subheader] + [m.value for m in at.markdown] + [m.value for m in at.caption] + [m.value for m in at.success] + \
            [m.value for m in at.info] + [m.value for m in at.warning] + [m.value for m in at.error]
    return '\n'.join(str(p) for p in parts)


def button(at, label):
    return next(b for b in at.button if b.label == label)


# --- entry point and sign-in -------------------------------------------------------------------------

def test_login_rejects_wrong_password_and_accepts_valid_credentials(backend):
    at = AppTest.from_file(str(APP_DIR / 'streamlit_app.py'), default_timeout=TIMEOUT).run()
    ok(at)
    assert 'token' not in at.session_state
    at.text_input[0].input(backend['admin']['username'])
    at.text_input[1].input('wrong-password-value')
    ok(button(at, 'Sign in securely').click().run())
    assert any(e.startswith('Invalid username or password') for e in errors(at))
    assert 'token' not in at.session_state
    at.text_input[1].input(backend['admin']['password'])
    ok(button(at, 'Sign in securely').click().run())
    assert at.session_state['user'] == {'username': 'demo_admin', 'role': 'administrator'}
    # Signed in: the default page is the Overview; the token is never rendered.
    assert 'Security overview' in texts(at)
    assert at.session_state['token'] not in texts(at)
    ok(next(b for b in at.sidebar.button if b.label == 'Sign out').click().run())
    assert 'token' not in at.session_state


def test_public_signup_is_closed_on_deployment_settings(backend):
    r = requests.post(backend['url'] + '/api/v1/auth/register', json={'username': 'intruder', 'password': 'A-long-password-123', 'role': 'administrator'}, timeout=30)
    assert r.status_code == 403
    r = requests.post(backend['url'] + '/api/v1/auth/register', json={'username': 'intruder', 'password': 'A-long-password-123'}, timeout=30)
    assert r.status_code == 403


# --- Device Inventory --------------------------------------------------------------------------------

def test_analyst_cannot_register_devices(tokens):
    at = ok(page('devices', tokens['analyst']))
    assert 'Only administrators can register devices.' in texts(at)


def test_admin_registers_dataset_devices_and_attacker_is_not_offered(tokens):
    at = ok(page('devices', tokens['admin']))
    options = at.selectbox(key='reg_choice').options
    assert [o.split(' — ')[0] for o in options] == [SENSOR, SERVER]  # only the two legitimate dataset MACs
    assert ATTACKER in texts(at) and 'Never uses an IP address of its own' in texts(at)
    for mac, name in ((SENSOR, 'Wearable Sensor (dataset)'), (SERVER, 'Monitoring Server (dataset)')):
        at.selectbox(key='reg_choice').select(next(o for o in at.selectbox(key='reg_choice').options if o.startswith(mac)))
        at.run()
        name_box = next(t for t in at.text_input if t.label == 'Device name')
        name_box.input(name)
        ok(button(at, 'Register device').click().run())
        assert not errors(at), errors(at)
        assert f'Registered {mac}' in texts(at)
    at = ok(page('devices', tokens['admin']))
    assert 'All legitimate dataset device IDs are already registered' in texts(at)
    inventory = at.dataframe[0].value
    assert set(inventory['device_id']) == {SENSOR, SERVER} and inventory['dataset_linked'].all()
    assert inventory.loc[inventory.device_id == SENSOR, 'ip_address'].item() == '10.0.1.172'


def test_device_trace(tokens):
    at = ok(page('devices', tokens['admin']))
    at.selectbox(key='trace_device').select(next(o for o in at.selectbox(key='trace_device').options if o.startswith(SENSOR)))
    ok(at.run())
    assert 'Dataset link' in texts(at)
    assert any('device.register' in set(df.value.get('action', [])) for df in at.dataframe if 'action' in df.value)


# --- Device Authentication ---------------------------------------------------------------------------

def _select(at, key, prefix):
    at.selectbox(key=key).select(next(o for o in at.selectbox(key=key).options if o.startswith(prefix)))
    return ok(at.run())


def test_authentication_verify_replay_and_tamper(tokens):
    at = _select(page('authentication', tokens['admin']), 'auth_pick', SENSOR)
    ok(button(at, 'Generate challenge').click().run())
    assert at.code and '"purpose":"device-authentication"' in at.code[0].value
    ok(button(at, 'Sign challenge (simulated device)').click().run())
    assert len(at.text_area(key='auth_signature').value) > 100
    ok(button(at, 'Verify signature').click().run())
    assert any('Verified' in s.value for s in at.success)
    # Replay of the consumed challenge is rejected by the backend.
    ok(button(at, 'Verify signature').click().run())
    assert any('replay rejected' in e for e in errors(at))
    # A tampered signature on a fresh challenge is rejected and raises an incident.
    ok(button(at, 'Generate challenge').click().run())
    ok(button(at, 'Sign challenge (simulated device)').click().run())
    sig = at.text_area(key='auth_signature').value
    at.text_area(key='auth_signature').input(('A' if sig[0] != 'A' else 'B') + sig[1:])
    ok(button(at, 'Verify signature').click().run())
    assert any('Rejected' in e for e in errors(at))


# --- Communication Security --------------------------------------------------------------------------

def test_communication_dataset_analysis_and_simulation(tokens, backend):
    at = _select(page('communication', tokens['admin']), 'comm_device', SENSOR)
    ok(button(at, 'Analyse communication').click().run())
    assert at.metric[0].value == 'High'  # the sensor's IP appears with the attacker's MAC in the dataset
    table = at.dataframe[0].value
    assert ATTACKER in table['other_macs'].iloc[0]
    assert 'Identity conflict found' in texts(at)
    at = _select(page('communication', tokens['admin']), 'comm_sim_device', SERVER)
    ok(button(at, 'Run simulated scenario').click().run())
    assert 'Simulation' in texts(at)
    events = requests.get(backend['url'] + '/api/v1/events', headers={'Authorization': f"Bearer {tokens['admin']['access_token']}"}, timeout=30).json()['items']
    sim = [e for e in events if e['device_id'] == SERVER and e['category'] == 'Communication']
    assert sim and all(e['simulated'] and e['evidence']['source'] == 'simulation' for e in sim)
    data = [e for e in events if e['device_id'] == SENSOR and e['category'] == 'Communication']
    assert data and all(not e['simulated'] and e['evidence']['source'] == 'dataset' for e in data)


# --- Behavioural AI and risk assessment ------------------------------------------------------------

def test_behavioural_ai_classifies_synthetic_telemetry_and_records_simulation(tokens, backend):
    at = _select(page('behaviour', tokens['admin']), 'behaviour_device', SERVER)
    ok(button(at, 'Run Isolation Forest').click().run())  # the baseline defaults
    assert at.metric[0].value == 'Normal'
    for field, value in {'packet_rate': 130.0, 'response_ms': 190.0, 'cpu_pct': 92.0, 'memory_pct': 93.0, 'failed_requests': 9.0}.items():
        at.number_input(key=f'beh_{field}').set_value(value)
    ok(button(at, 'Run Isolation Forest').click().run())
    assert at.metric[0].value == 'Anomalous'
    assert 'Simulation' in texts(at)
    assert 'cpu_pct' in set(at.dataframe[0].value['feature'])
    events = requests.get(backend['url'] + '/api/v1/events', headers={'Authorization': f"Bearer {tokens['admin']['access_token']}"}, timeout=30).json()['items']
    assert any(e['device_id'] == SERVER and e['category'] == 'Behavioral AI' and e['severity'] == 'High' for e in events)
    ok(button(at, 'Run benchmark').click().run())
    assert 'Synthetic benchmark' in texts(at)


def test_risk_assessment_uses_the_backend_risk_engine(tokens):
    at = _select(page('incidents', tokens['admin']), 'risk_device', SERVER)
    ok(button(at, 'Recalculate risk').click().run())
    layers = at.dataframe[0].value
    assert 'behavior' in set(layers['layer'])  # evidence from the Behavioural AI test above
    assert 'Risk engine' in texts(at)


# --- Network Traffic AI ------------------------------------------------------------------------------

def test_network_ai_device_predictions_use_held_out_records(tokens):
    at = _select(page('network_ai', tokens['admin']), 'nai_device', SERVER)
    ok(button(at, 'Predict all held-out flows').click().run())
    batch = at.session_state['nai_batch']
    dest = batch['roles']['destination']
    assert dest['held_out_records'] == 3264  # 20 % stratified test split of all 16,318 flows
    assert dest['dataset_attack'] == 409
    records = at.dataframe[2].value
    assert set(records['split']) == {'test'}
    at.selectbox(key='nai_record').select(int(records['record_index'].iloc[0]))
    ok(button(at, 'Predict this record').click().run())
    assert f"Record {int(records['record_index'].iloc[0])}: predicted" in texts(at)


def test_network_ai_manual_cic_model(tokens):
    at = ok(page('network_ai', tokens['analyst']))
    ok(button(at, 'Classify flow').click().run())
    assert any('RandomForest-CICIoMT2024' in i.value for i in at.info)
    at.radio(key='cic_model').set_value('both')
    ok(button(at, 'Classify flow').click().run())
    assert {'RandomForest-CICIoMT2024', 'RFE+MLP-CICIoMT2024'} <= {m for i in at.info for m in i.value.split(' · ')}


# --- Image detection ---------------------------------------------------------------------------------

def test_image_detection_page_and_backend_call(tokens, backend):
    at = ok(page('image_detection', tokens['analyst']))
    assert 'Not device-linked' in texts(at)
    # AppTest cannot drive st.file_uploader, so make the page's exact API call inside a Streamlit session.
    script = (f'import sys, io\nsys.path.insert(0, {str(APP_DIR)!r})\nimport api, streamlit as st\nfrom PIL import Image\n'
              "buf = io.BytesIO(); Image.new('L', (8, 8), 128).save(buf, format='PNG')\n"
              "st.session_state['res'] = api.post('/image-detection/predict', files={'file': ('flow.png', buf.getvalue(), 'image/png')})\n")
    at = AppTest.from_string(script, default_timeout=TIMEOUT)
    at.session_state['token'] = tokens['analyst']['access_token']
    res = ok(at.run()).session_state['res']
    assert res['prediction'] in res['probabilities'] and 0 <= res['confidence'] <= 100


# --- Overview and Incidents & Audit -------------------------------------------------------------------

def test_overview_reflects_activity_with_sources(tokens):
    at = ok(page('overview', tokens['admin']))
    text = texts(at)
    assert '<div class="ms-metric-label">Registered devices</div><div class="ms-metric-value">2</div>' in text
    assert '2 linked to dataset records' in text and 'of 16,318 labelled flows' in text
    assert 'Network traffic AI predictions on held-out dataset flows' in text and 'Held-out flows' in text


def test_incident_update_and_audit_trail(tokens, backend):
    at = ok(page('incidents', tokens['admin']))
    incidents = next(df.value for df in at.dataframe if 'title' in df.value and 'status' in df.value)
    assert 'Device IP observed with another MAC address' in set(incidents['title'])
    status = next(s for s in at.selectbox if s.label == 'New status')
    status.select('Investigating')
    ok(button(at, 'Save').click().run())
    assert any('updated' in s.value for s in at.success)
    audit = requests.get(backend['url'] + '/api/v1/audit', headers={'Authorization': f"Bearer {tokens['admin']['access_token']}"}, timeout=30).json()['items']
    actions = {a['action'] for a in audit}
    assert {'user.bootstrap_admin', 'device.register', 'auth.verify', 'communication.analyze', 'network.device_prediction',
            'image.predict', 'incident.status_change', 'simulation.run'} <= actions


def test_no_private_material_reaches_the_frontend(tokens, backend):
    """Device listings and traces must not contain private keys."""
    h = {'Authorization': f"Bearer {tokens['admin']['access_token']}"}
    blob = json.dumps([requests.get(backend['url'] + p, headers=h, timeout=60).json()
                       for p in ('/api/v1/devices', f'/api/v1/devices/{SENSOR}/trace', '/api/v1/dashboard')])
    assert 'PRIVATE KEY' not in blob


# --- User Accounts (administrators only) --------------------------------------------------------------

def test_admin_creates_account_and_analyst_cannot(tokens, backend):
    at = ok(page('accounts', tokens['analyst']))
    assert 'Only administrators can create accounts.' in texts(at)
    at = ok(page('accounts', tokens['admin']))
    fields = {t.label: t for t in at.text_input}
    fields['Username'].input('examiner01')
    fields['Initial password (10–128 characters)'].input('Examiner-pass-2026')
    fields['Confirm password'].input('Examiner-pass-2026')
    ok(button(at, 'Create account').click().run())
    assert any("Created analyst account 'examiner01'" in s.value for s in at.success)
    r = requests.post(backend['url'] + '/api/v1/auth/login', json={'username': 'examiner01', 'password': 'Examiner-pass-2026'}, timeout=30)
    assert r.status_code == 200 and r.json()['user']['role'] == 'analyst'


# --- Security regression: infrastructure details and login lockout ----------------------------------------

def _all_text(at) -> str:
    import re  # the shared stylesheet is not page text (its CSS contains values such as 'font-size:9px')
    raw = texts(at) + '\n'.join(str(c.value) for c in at.sidebar.caption) + '\n'.join(str(m.value) for m in at.sidebar.markdown)
    return re.sub(r'<style>.*?</style>', '', raw, flags=re.S)


def test_backend_status_is_shown_without_the_backend_address(backend):
    at = ok(AppTest.from_file(str(APP_DIR / 'streamlit_app.py'), default_timeout=TIMEOUT).run())
    page_text = _all_text(at)
    assert 'Backend: Online' in page_text
    assert backend['url'] not in page_text and '127.0.0.1' not in page_text
    at.text_input[0].input(backend['admin']['username'])
    at.text_input[1].input(backend['admin']['password'])
    ok(button(at, 'Sign in securely').click().run())
    assert 'API connected' in _all_text(at) and backend['url'] not in _all_text(at)  # top-bar status once signed in


def test_offline_backend_is_reported_without_the_address(backend, monkeypatch):
    unused = 'http://127.0.0.1:9'  # discard port: nothing listens there
    monkeypatch.setenv('BACKEND_URL', unused)
    at = ok(AppTest.from_file(str(APP_DIR / 'streamlit_app.py'), default_timeout=TIMEOUT).run())
    assert 'Backend: Offline' in _all_text(at)
    at.text_input[0].input('someone')
    at.text_input[1].input('some-password-value')
    ok(button(at, 'Sign in securely').click().run())
    assert errors(at) == ['The MedSecure Sentinel service is offline or unreachable. Please try again shortly.']
    assert unused not in _all_text(at) and ':9' not in _all_text(at)


def test_login_rate_limit_through_the_streamlit_sign_in(tokens, backend):
    """Five wrong passwords from one connection block that connection for the account (production defaults);
    the correct password is then refused from there too, but the account itself is not locked."""
    h = {'Authorization': f"Bearer {tokens['admin']['access_token']}"}
    creds = {'username': 'lockout_user', 'password': 'Lockout-test-pass-2026'}
    assert requests.post(backend['url'] + '/api/v1/auth/register', json=creds, headers=h, timeout=30).status_code == 200
    at = ok(AppTest.from_file(str(APP_DIR / 'streamlit_app.py'), default_timeout=TIMEOUT).run())
    at.text_input[0].input(creds['username'])
    for i in range(5):
        at.text_input[1].input(f'wrong-password-{i}')
        ok(button(at, 'Sign in securely').click().run())
        assert errors(at) == ['Invalid username or password, or too many failed attempts. Try again later.']
    at.text_input[1].input(creds['password'])
    ok(button(at, 'Sign in securely').click().run())
    assert 'token' not in at.session_state
    assert errors(at) == ['Too many failed sign-in attempts from this connection. Please wait 15 minute(s) and try again.']
    audit = requests.get(backend['url'] + '/api/v1/audit', headers=h, timeout=30).json()['items']
    assert any(a['action'] == 'auth.rate_limit' and a['resource'] == 'lockout_user' for a in audit)
    assert not any(a['action'] == 'auth.lockout' and a['resource'] == 'lockout_user' for a in audit)  # account not locked
    # Other accounts are unaffected.
    assert requests.post(backend['url'] + '/api/v1/auth/login', json=tokens['analyst_credentials'], timeout=30).status_code == 200


# --- End-user address forwarding for the backend's per-connection login limits ----------------------------

def _login_as(user_ip, creds, with_key=True):
    """Sign in through the app's own api.login, as if the browser connected from user_ip."""
    script = (f'import sys, os\nsys.path.insert(0, {str(APP_DIR)!r})\nimport api, streamlit as st\n'
              + ('' if with_key else "os.environ.pop('FRONTEND_PROXY_KEY', None)\n")
              + f'api._end_user_ip = lambda: {user_ip!r}\n'
              + "st.session_state['headers'] = api.client_identity_headers()\n"
              + 'try:\n'
              + f"    st.session_state['user_out'] = api.login({creds['username']!r}, {creds['password']!r})\n"
              + 'except api.ApiError as exc:\n'
              + "    st.session_state['error'] = (exc.status, exc.detail)\n")
    at = AppTest.from_string(script, default_timeout=TIMEOUT)
    return ok(at.run())


def test_end_user_can_sign_in_while_an_attackers_connection_is_blocked(tokens, backend):
    """The previous test blocked 127.0.0.1 for lockout_user. A real user on another address, forwarded by the
    Streamlit server with the shared key, is not affected: one attacker cannot lock the user out."""
    creds = {'username': 'lockout_user', 'password': 'Lockout-test-pass-2026'}
    blocked = requests.post(backend['url'] + '/api/v1/auth/login', json=creds, timeout=30)
    assert blocked.status_code == 429  # still blocked from the attacking connection
    at = _login_as('203.0.113.77', creds)
    assert at.session_state['headers'] == {'X-MedSecure-Frontend-Key': backend['proxy_key'], 'X-MedSecure-Client-IP': '203.0.113.77'}
    assert at.session_state['user_out'] == {'username': 'lockout_user', 'role': 'analyst'}
    h = {'Authorization': f"Bearer {tokens['admin']['access_token']}"}
    audit = requests.get(backend['url'] + '/api/v1/audit', headers=h, timeout=30).json()['items']
    latest = next(a for a in audit if a['action'] == 'auth.login' and a['resource'] == 'lockout_user' and a['outcome'] == 'success')
    assert latest['metadata']['source'] == 'client:203.0.113.77'


def test_no_forwarding_without_the_shared_key(backend, tokens):
    at = _login_as('203.0.113.78', tokens['analyst_credentials'], with_key=False)
    assert at.session_state['headers'] == {}
    assert at.session_state['user_out']['username'] == 'demo_analyst'
