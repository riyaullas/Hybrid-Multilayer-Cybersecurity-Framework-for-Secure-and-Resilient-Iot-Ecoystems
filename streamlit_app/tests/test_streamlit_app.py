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
    view, _, fn = view.partition(':')
    script = (f'import sys\nsys.path.insert(0, {str(APP_DIR)!r})\n'
              f'from views import {view}\n{view}.{fn or "render"}()\n')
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

def api_get(backend, tokens, path):
    return requests.get(backend['url'] + '/api/v1' + path, headers={'Authorization': f"Bearer {tokens['admin']['access_token']}"},
                        timeout=30).json()


def test_analyst_cannot_register_devices(tokens):
    at = ok(page('devices', tokens['analyst']))
    assert 'Register device' not in [b.label for b in at.button]
    assert not [s for s in at.selectbox if s.key == 'reg_choice']


def test_admin_registers_dataset_devices_and_attacker_is_not_offered(tokens, backend):
    at = ok(page('devices', tokens['admin']))
    ok(button(at, 'Register device').click().run())
    options = at.selectbox(key='reg_choice').options
    assert [o.split(' — ')[0] for o in options] == [SENSOR, SERVER]  # only the two legitimate dataset MACs
    for mac, name in ((SENSOR, 'Wearable Sensor (dataset)'), (SERVER, 'Monitoring Server (dataset)')):
        if not [s for s in at.selectbox if s.key == 'reg_choice']:
            ok(button(at, 'Register device').click().run())
        at.selectbox(key='reg_choice').select(next(o for o in at.selectbox(key='reg_choice').options if o.startswith(mac)))
        ok(at.run())
        at.text_input(key='reg_name').input(name)
        ok(button(at, 'Create device').click().run())
        assert not errors(at), errors(at)
        assert f'Device {mac} registered' in texts(at)
    at = ok(page('devices', tokens['admin']))
    ok(button(at, 'Register device').click().run())
    text = texts(at)
    assert 'No unregistered device IDs' in text and ATTACKER in text and 'Never uses an IP address of its own' in text
    inventory = {d['device_id']: d for d in api_get(backend, tokens, '/devices')['items']}
    assert set(inventory) == {SENSOR, SERVER} and all(d['dataset_linked'] for d in inventory.values())
    assert inventory[SENSOR]['ip_address'] == '10.0.1.172'
    assert 'Wearable Sensor (dataset)' in text  # the inventory table


def test_device_trace(tokens):
    at = ok(page('devices', tokens['admin']))
    ok(at.button(key=f'devices-{SENSOR}').click().run())
    text = texts(at)
    assert f'Device trace · {SENSOR}' in text and 'Dataset records (my_data.csv)' in text and 'device.register' in text


# --- Device Authentication ---------------------------------------------------------------------------

def _select(at, key, prefix):
    at.selectbox(key=key).select(next(o for o in at.selectbox(key=key).options if prefix in o))
    return ok(at.run())


def test_authentication_verify_replay_and_tamper(tokens):
    at = _select(page('authentication', tokens['admin']), 'auth_pick', SENSOR)
    ok(button(at, 'Generate challenge').click().run())
    payload = next(t for t in at.text_area if t.label == 'Challenge payload').value
    assert '"purpose":"device-authentication"' in payload
    ok(button(at, 'Simulate sign').click().run())
    assert len(at.text_area(key='auth_signature').value) > 100
    ok(button(at, 'Verify signature').click().run())
    assert at.session_state['auth_result']['verified']
    # Replay of the consumed challenge is rejected by the backend.
    ok(button(at, 'Verify signature').click().run())
    assert any('replay rejected' in e for e in errors(at))
    # A tampered signature on a fresh challenge is rejected and raises an incident.
    ok(button(at, 'Generate challenge').click().run())
    ok(button(at, 'Simulate sign').click().run())
    sig = at.text_area(key='auth_signature').value
    at.text_area(key='auth_signature').input(('A' if sig[0] != 'A' else 'B') + sig[1:])
    ok(button(at, 'Verify signature').click().run())
    assert not at.session_state['auth_result']['verified'] and 'Rejected' in texts(at)


# --- Communication Security --------------------------------------------------------------------------

def test_communication_dataset_analysis_and_simulation(tokens, backend):
    at = _select(page('communication', tokens['admin']), 'comm_device', SENSOR)
    ok(button(at, 'Analyse device communication').click().run())
    assert at.session_state['comm_result']['severity'] == 'High'  # the sensor's IP appears with the attacker's MAC in the dataset
    assert ATTACKER in texts(at)
    at = _select(page('communication', tokens['admin']), 'comm_sim_device', SERVER)
    ok(at.button(key='comm_sim_run').click().run())
    assert 'Scenario evidence' in texts(at)
    events = api_get(backend, tokens, '/events')['items']
    sim = [e for e in events if e['device_id'] == SERVER and e['category'] == 'Communication']
    assert sim and all(e['simulated'] and e['evidence']['source'] == 'simulation' for e in sim)
    data = [e for e in events if e['device_id'] == SENSOR and e['category'] == 'Communication']
    assert data and all(not e['simulated'] and e['evidence']['source'] == 'dataset' for e in data)


# --- Behavioural AI and risk assessment ------------------------------------------------------------

def test_behavioural_ai_classifies_synthetic_telemetry_and_records_simulation(tokens, backend):
    at = _select(page('behaviour', tokens['admin']), 'behaviour_device', SERVER)
    assert 'Held-out synthetic evaluation' in texts(at)
    ok(button(at, 'Analyze telemetry').click().run())  # the React page's default values are anomalous
    res = at.session_state['behaviour_result']
    assert res['classification'] == 'Anomalous' and 'cpu_pct' in {f['feature'] for f in res['unusual_features']}
    assert 'cpu_pct' in texts(at)
    events = api_get(backend, tokens, '/events')['items']
    assert any(e['device_id'] == SERVER and e['category'] == 'Behavioral AI' and e['severity'] == 'High' for e in events)


def test_risk_assessment_uses_the_backend_risk_engine(tokens):
    at = _select(page('incidents:render_risk', tokens['admin']), 'risk_device', SERVER)
    ok(button(at, 'Recalculate').click().run())
    assert 'behavior' in at.session_state['risk_result']['layer_scores']  # evidence from the Behavioural AI test above
    assert 'Risk assessment explanation' in texts(at)


# --- Network Traffic AI ------------------------------------------------------------------------------

def test_network_ai_device_predictions_use_held_out_records(tokens):
    at = _select(page('network_ai', tokens['admin']), 'nai_device', SERVER)
    ok(button(at, 'Predict all held-out flows for this device').click().run())
    dest = at.session_state['nai_batch']['roles']['destination']
    assert dest['held_out_records'] == 3264  # 20 % stratified test split of all 16,318 flows
    assert dest['dataset_attack'] == 409
    ok(button(at, 'Predict').click().run())
    one = at.session_state['nai_single']
    assert f"Record {one['record_index']}: predicted" in texts(at)


def test_network_ai_manual_cic_model(tokens):
    at = ok(page('network_ai', tokens['analyst']))
    ok(button(at, 'Analyze network traffic').click().run())  # both models by default
    assert 'RandomForest-CICIoMT2024' in texts(at) and 'RFE+MLP-CICIoMT2024' in texts(at)
    at.radio(key='cic_model').set_value('random_forest')
    ok(button(at, 'Analyze network traffic').click().run())
    assert list(at.session_state['cic_results']) == ['random_forest']


# --- Image detection ---------------------------------------------------------------------------------

def test_image_detection_page_and_backend_call(tokens, backend):
    at = ok(page('image_detection', tokens['analyst']))
    assert 'Not device-linked' in texts(at)
    ok(button(at, 'Use the attack sample').click().run())
    ok(button(at, 'Classify image').click().run())
    assert 'Classification result' in texts(at)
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
    incidents = api_get(backend, tokens, '/incidents')['items']
    target = next(i for i in incidents if i['title'] == 'Device IP observed with another MAC address' and i['status'] != 'Investigating')
    at = ok(page('incidents:render_incidents', tokens['admin']))
    assert 'Device IP observed with another MAC address' in texts(at)
    ok(at.selectbox(key=f"inc_set_{target['id']}").select('Investigating').run())
    assert next(i for i in api_get(backend, tokens, '/incidents')['items'] if i['id'] == target['id'])['status'] == 'Investigating'
    audit = api_get(backend, tokens, '/audit')['items']
    actions = {a['action'] for a in audit}
    assert {'user.bootstrap_admin', 'device.register', 'auth.verify', 'communication.analyze', 'network.device_prediction',
            'image.predict', 'incident.status_change', 'simulation.run'} <= actions
    at = ok(page('incidents:render_audit', tokens['admin']))
    assert 'incident.status_change' in texts(at)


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
