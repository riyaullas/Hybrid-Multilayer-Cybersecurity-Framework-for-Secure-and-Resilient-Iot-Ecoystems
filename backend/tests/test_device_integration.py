import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.database import Base, get_db
from app import main, device_data
from app.main import app
from app.models import Device, Event, Incident

SENSOR = '84:3a:4b:0f:5b:94'    # dataset SrcMac of all normal flows (IP 10.0.1.172)
SERVER = 'b8:ca:3a:cf:0b:87'    # dataset DstMac of every flow (IP 10.0.1.150)
ATTACKER = 'd8:9e:f3:95:02:75'  # SrcMac of every labelled attack flow, using the sensor's IP


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'int.db'}", connect_args={'check_same_thread': False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    def override():
        db = Session()
        try: yield db
        finally: db.close()
    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override
    monkeypatch.setattr(main, 'KEY_DIR', str(tmp_path))
    client = TestClient(app)
    assert client.post('/api/v1/auth/register', json={'username': 'int_admin', 'password': 'A-long-test-password!', 'role': 'administrator'}).status_code == 200
    tok = client.post('/api/v1/auth/login', json={'username': 'int_admin', 'password': 'A-long-test-password!'}).json()['access_token']
    h = {'Authorization': f'Bearer {tok}'}
    for mac in (SENSOR, SERVER):
        r = client.post('/api/v1/devices', headers=h, json={'device_id': mac, 'name': mac, 'device_type': 'Sensor', 'manufacturer': 'V', 'firmware_version': '1.0.0', 'ip_address': 'x', 'location': 'Ward'})
        assert r.status_code == 200, r.text
    with Session() as db:
        db.add(Device(device_id='SIM-006', name='Legacy', device_type='Wearable sensor')); db.commit()
    yield client, h, Session
    if previous is None: app.dependency_overrides.pop(get_db, None)
    else: app.dependency_overrides[get_db] = previous
    engine.dispose()


def test_split_matches_training_script():
    """The reproduced held-out split must be the one train_model.py evaluated (same published metrics)."""
    import pandas as pd
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import accuracy_score
    df = pd.read_csv(device_data.device_catalog.dataset_path()).dropna(subset=['Attack Category'])
    y = df['Attack Category'].astype(str)
    X = df.drop(columns=['Attack Category', 'Label', 'SrcAddr', 'DstAddr', 'SrcMac', 'DstMac'])
    _, X_test, _, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    assert set(X_test.index) == set(device_data.test_index())
    bundle = device_data.model_bundle()
    assert round(accuracy_score(y_test, bundle['model'].predict(X_test[bundle['feature_columns']])), 4) == 0.9393


def test_traffic_profile_keeps_roles_separate(env):
    client, h, _ = env
    sensor = client.get(f'/api/v1/devices/{SENSOR}/traffic', headers=h).json()
    assert list(sensor['roles']) == ['source']
    src = sensor['roles']['source']
    assert src['records'] == 14272 and src['attack_records'] == 0 and src['held_out_test_records'] == 2855
    assert src['identity_conflicts'] == {'records': 2046, 'other_macs': {ATTACKER: 2046}}
    assert all(r['SrcMac'] == SENSOR for r in sensor['records']['items'])
    server = client.get(f'/api/v1/devices/{SERVER}/traffic?split=test&limit=200', headers=h).json()
    assert list(server['roles']) == ['destination']
    dst = server['roles']['destination']
    assert dst['records'] == 16318 and dst['attack_records'] == 2046 and dst['identity_conflicts']['records'] == 0
    assert server['records']['total'] == 3264 and all(r['split'] == 'test' for r in server['records']['items'])


def test_legacy_device_is_not_linked(env):
    client, h, _ = env
    assert client.get('/api/v1/devices/SIM-006/traffic', headers=h).status_code == 422
    trace = client.get('/api/v1/devices/SIM-006/trace', headers=h).json()
    assert trace['dataset'] is None and 'not registered from the dataset' in trace['dataset_link_reason']
    assert trace['device']['dataset_linked'] is False


def test_device_prediction_uses_only_held_out_records(env):
    client, h, Session = env
    tests = device_data.test_index()
    train_row = next(i for i in range(100) if i not in tests)
    test_row = next(i for i in range(100) if i in tests)
    r = client.post(f'/api/v1/devices/{SERVER}/traffic-prediction', headers=h, json={'record_index': train_row})
    assert r.status_code == 422 and 'train' in r.json()['detail']
    r = client.post(f'/api/v1/devices/{SERVER}/traffic-prediction', headers=h, json={'record_index': test_row})
    assert r.status_code == 200, r.text
    assert r.json()['predicted_label'] in ('Attack', 'Benign') and abs(sum(r.json()['probabilities'].values()) - 1) < 1e-6
    batch = client.post(f'/api/v1/devices/{SERVER}/traffic-prediction', headers=h, json={}).json()
    dst = batch['roles']['destination']
    assert dst['held_out_records'] == 3264 and dst['dataset_attack'] == 409
    assert dst['predicted_attack'] + dst['predicted_benign'] == 3264
    with Session() as db:
        e = db.get(Event, batch['event_id'])
        assert e.device_id == SERVER and e.category == 'Network traffic AI' and e.simulated is False and e.evidence['source'] == 'dataset'
    # A record that is not the device's own traffic is refused.
    attacker_row = next(i for i in sorted(tests) if device_data.frame().loc[i, 'SrcMac'] == ATTACKER)
    assert client.post(f'/api/v1/devices/{SENSOR}/traffic-prediction', headers=h, json={'record_index': attacker_row}).status_code == 422


def test_communication_analysis_feeds_risk_and_incidents(env):
    client, h, Session = env
    r = client.post(f'/api/v1/devices/{SENSOR}/communication-analysis', headers=h)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body['severity'] == 'High' and body['uses_dataset_labels'] is False
    assert body['risk']['layer_evidence']['communication'][0]['source'] == 'dataset'
    client.post(f'/api/v1/devices/{SENSOR}/communication-analysis', headers=h)
    with Session() as db:
        assert db.query(Incident).filter_by(device_id=SENSOR, category='Communication').count() == 1
    server = client.post(f'/api/v1/devices/{SERVER}/communication-analysis', headers=h).json()
    assert server['severity'] == 'Info' and server['unavailable']['latency_ms']


def test_behavior_analysis_is_linked_to_device(env):
    client, h, Session = env
    sample = {'packet_rate': 130, 'response_ms': 190, 'cpu_pct': 92, 'memory_pct': 93, 'failed_requests': 9, 'connection_frequency': 14, 'bytes_sent': 95000, 'session_seconds': 40, 'reconnections': 6, 'error_frequency': 8}
    r = client.post('/api/v1/analysis/behavior', headers=h, json={'sample': sample, 'device_id': SENSOR})
    assert r.status_code == 200, r.text
    assert r.json()['device_id'] == SENSOR and 'behavior' in r.json()['risk']['layer_scores']
    assert client.post('/api/v1/analysis/behavior', headers=h, json={'sample': sample, 'device_id': 'nope'}).status_code == 404
    with Session() as db:
        e = db.query(Event).filter_by(device_id=SENSOR, category='Behavioral AI').one()
        assert e.simulated is True and e.evidence['source'] == 'simulation'


def test_repeated_auth_failures_raise_one_credential_misuse_event(env):
    client, h, Session = env
    for _ in range(6):
        nonce = client.post(f'/api/v1/authentication/{SENSOR}/challenge', headers=h).json()['nonce']
        r = client.post(f'/api/v1/authentication/{SENSOR}/verify?nonce={nonce}', headers=h, json={'signature': 'bad'})
        assert r.status_code == 200 and r.json()['verified'] is False
    with Session() as db:
        assert db.query(Event).filter_by(device_id=SENSOR, category='Credential misuse').count() == 1
        assert db.query(Event).filter_by(device_id=SENSOR, category='Authentication', simulated=False).count() == 6
    assert r.json()['risk_category'] in ('High', 'Critical')


def test_trace_dashboard_and_summary_are_consistent(env):
    client, h, _ = env
    client.post(f'/api/v1/devices/{SENSOR}/communication-analysis', headers=h)
    client.post('/api/v1/simulations/normal', headers=h, json={'device_id': SENSOR})
    trace = client.get(f'/api/v1/devices/{SENSOR}/trace', headers=h).json()
    assert trace['identity']['mac_address'] == SENSOR and trace['identity']['dataset_ip_addresses'] == ['10.0.1.172']
    assert trace['layers']['Communication']['by_source'] == {'dataset': 1, 'simulation': 1}
    actions = {a['action'] for a in trace['audit']}
    assert {'device.register', 'communication.analyze', 'simulation.run'} <= actions
    dash = client.get('/api/v1/dashboard', headers=h).json()
    assert dash['total_devices'] == 3 and dash['dataset_linked_devices'] == 2
    assert dash['events_by_source']['dataset'] == 1 and dash['events_by_source']['simulation'] >= 4
    summary = client.get('/api/v1/traffic/summary', headers=h).json()
    assert summary['records'] == 16318 and summary['attack_records'] == 2046 and summary['records_not_linked'] == 0
    assert {(d['device_id'], d['role']) for d in summary['registered_devices']} == {(SENSOR, 'source'), (SERVER, 'destination')}
