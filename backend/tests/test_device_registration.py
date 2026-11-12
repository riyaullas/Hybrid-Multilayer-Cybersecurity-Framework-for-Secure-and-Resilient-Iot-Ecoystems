import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.database import Base, get_db
from app import main
from app.main import app
from app.models import Device

SENSOR_MAC = '84:3a:4b:0f:5b:94'    # SrcMac of all normal traffic in datasets/my_data.csv
SERVER_MAC = 'b8:ca:3a:cf:0b:87'    # DstMac (receiving host)
ATTACKER_MAC = 'd8:9e:f3:95:02:75'  # SrcMac of every Spoofing / Data Alteration record


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'reg.db'}", connect_args={'check_same_thread': False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override():
        db = Session()
        try: yield db
        finally: db.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override
    monkeypatch.setattr(main, 'KEY_DIR', str(tmp_path))  # keep test keys out of backend/device_keys
    client = TestClient(app)
    for name, role in (('reg_admin', 'administrator'), ('reg_analyst', 'analyst')):
        assert client.post('/api/v1/auth/register', json={'username': name, 'password': 'A-long-test-password!', 'role': role}).status_code == 200
    def headers(name):
        tok = client.post('/api/v1/auth/login', json={'username': name, 'password': 'A-long-test-password!'}).json()['access_token']
        return {'Authorization': f'Bearer {tok}'}
    # Pre-existing manually registered device, as in the real database.
    with Session() as db:
        db.add(Device(device_id='SIM-006', name='New simulated sensor', device_type='Wearable sensor')); db.commit()
    yield client, headers('reg_admin'), headers('reg_analyst'), Session, tmp_path
    if previous is None: app.dependency_overrides.pop(get_db, None)
    else: app.dependency_overrides[get_db] = previous
    engine.dispose()


def body(device_id, **kw):
    return {'device_id': device_id, 'name': 'Dataset sensor', 'device_type': 'Patient monitor', 'manufacturer': 'Vendor', 'firmware_version': '1.0.0', 'ip_address': '0.0.0.0', 'location': 'Ward C', **kw}


def test_available_ids_come_from_dataset(env):
    client, admin, _, _, _ = env
    r = client.get('/api/v1/devices/available', headers=admin)
    assert r.status_code == 200, r.text
    data = r.json()
    assert data['dataset'] == 'datasets/my_data.csv'
    ids = {i['device_id']: i for i in data['items']}
    assert set(ids) == {SENSOR_MAC, SERVER_MAC}
    assert ids[SENSOR_MAC]['ip_address'] == '10.0.1.172' and ids[SENSOR_MAC]['roles'] == ['Traffic source']
    assert ids[SENSOR_MAC]['traffic_categories'] == {'normal': 14272}
    assert ids[SERVER_MAC]['ip_address'] == '10.0.1.150' and ids[SERVER_MAC]['record_count'] == 16318
    assert [e['device_id'] for e in data['excluded']] == [ATTACKER_MAC]


def test_register_selected_id_populates_dataset_fields_and_blocks_reuse(env):
    client, admin, analyst, _, tmp = env
    r = client.post('/api/v1/devices', headers=admin, json=body(SENSOR_MAC.upper()))
    assert r.status_code == 200, r.text
    d = r.json()
    assert d['device_id'] == SENSOR_MAC and d['ip_address'] == '10.0.1.172'  # IP taken from dataset, not the request
    assert (tmp / '84-3a-4b-0f-5b-94.pem').exists()
    avail = client.get('/api/v1/devices/available', headers=admin).json()
    assert [i['device_id'] for i in avail['items']] == [SERVER_MAC]
    assert avail['registered_from_dataset'] == [SENSOR_MAC]
    assert client.post('/api/v1/devices', headers=admin, json=body(SENSOR_MAC)).status_code == 409
    inventory = {i['device_id'] for i in client.get('/api/v1/devices', headers=analyst).json()['items']}
    assert inventory == {'SIM-006', SENSOR_MAC}
    # Device Authentication still works end to end for a MAC-based ID.
    c = client.post(f'/api/v1/authentication/{SENSOR_MAC}/challenge', headers=analyst); assert c.status_code == 200, c.text
    nonce = c.json()['nonce']
    sig = client.post(f'/api/v1/authentication/{SENSOR_MAC}/simulate-sign?nonce={nonce}', headers=analyst); assert sig.status_code == 200, sig.text
    v = client.post(f'/api/v1/authentication/{SENSOR_MAC}/verify?nonce={nonce}', headers=analyst, json={'signature': sig.json()['signature']})
    assert v.status_code == 200 and v.json()['verified'] is True


@pytest.mark.parametrize('device_id,status', [('SIM-010', 422), ('aa:bb:cc:dd:ee:ff', 422), (ATTACKER_MAC, 422)])
def test_rejects_ids_not_offered_by_dataset(env, device_id, status):
    client, admin, _, _, _ = env
    assert client.post('/api/v1/devices', headers=admin, json=body(device_id)).status_code == status


def test_analyst_cannot_register(env):
    client, _, analyst, _, _ = env
    assert client.post('/api/v1/devices', headers=analyst, json=body(SERVER_MAC)).status_code == 403


def test_concurrent_duplicate_returns_409_and_leaves_no_key(env, monkeypatch):
    """Another request commits the same ID after this request's pre-check: the unique index must reject it."""
    client, admin, _, Session, tmp = env
    real = main.new_device_keypair
    def racing_keypair():
        with Session() as other:
            other.add(Device(device_id=SERVER_MAC, name='Winner', device_type='Gateway')); other.commit()
        return real()
    monkeypatch.setattr(main, 'new_device_keypair', racing_keypair)
    r = client.post('/api/v1/devices', headers=admin, json=body(SERVER_MAC))
    assert r.status_code == 409, r.text
    with Session() as db:
        assert db.query(Device).filter_by(device_id=SERVER_MAC).count() == 1
        assert db.query(Device).filter_by(device_id=SERVER_MAC).one().name == 'Winner'
    assert not (tmp / 'b8-ca-3a-cf-0b-87.pem').exists()


def test_exclusion_uses_identity_evidence_not_labels(tmp_path, monkeypatch):
    """An attack-labelled MAC with its own IP stays eligible; a MAC that only uses another MAC's IP is excluded."""
    from app import device_catalog
    rows = ["SrcAddr,DstAddr,SrcMac,DstMac,Attack Category,Label",
            "10.0.0.1,10.0.0.9,aa:aa:aa:aa:aa:01,ff:ff:ff:ff:ff:09,normal,0",
            "10.0.0.2,10.0.0.9,aa:aa:aa:aa:aa:02,ff:ff:ff:ff:ff:09,Spoofing,1",
            "10.0.0.1,10.0.0.9,aa:aa:aa:aa:aa:03,ff:ff:ff:ff:ff:09,normal,0"]
    path = tmp_path / "mini.csv"; path.write_text("\n".join(rows) + "\n")
    monkeypatch.setenv("DEVICE_DATASET_PATH", str(path))
    cat = device_catalog.load_catalog()
    assert set(cat["entities"]) == {"aa:aa:aa:aa:aa:01", "aa:aa:aa:aa:aa:02", "ff:ff:ff:ff:ff:09"}
    assert list(cat["excluded"]) == ["aa:aa:aa:aa:aa:03"]  # labelled normal, but borrows 10.0.0.1 from :01
    assert cat["entities"]["ff:ff:ff:ff:ff:09"]["observed_role"].startswith("Receives traffic only")
