"""Per-source login rate limiting alongside the account lockout: stops guessing without letting an attacker lock users out."""
import os, secrets, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.database import Base, get_db
from app import main, login_throttle
from app.main import app, LOGIN_FAILED_MESSAGE
from app.models import User, Audit
from app.security import hash_password

PASSWORD = 'A-long-test-password!'
PROXY_KEY = secrets.token_urlsafe(48)
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'rate.db'}", connect_args={'check_same_thread': False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override():
        db = Session()
        try: yield db
        finally: db.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override
    for var in ('LOGIN_MAX_FAILURES', 'LOGIN_LOCKOUT_MINUTES', 'LOGIN_RATE_MAX_FAILURES_PER_ACCOUNT', 'LOGIN_RATE_MAX_FAILURES_PER_SOURCE',
                'LOGIN_RATE_WINDOW_MINUTES', 'LOGIN_RATE_BLOCK_MINUTES'):
        monkeypatch.delenv(var, raising=False)  # production defaults: 5 per source+account, 20 per source, 20 per account
    monkeypatch.setenv('FRONTEND_PROXY_KEY', PROXY_KEY)
    with Session() as db:
        db.add(User(username='nurse', password_hash=hash_password(PASSWORD), role='analyst')); db.commit()
    yield TestClient(app), Session
    if previous is None: app.dependency_overrides.pop(get_db, None)
    else: app.dependency_overrides[get_db] = previous


def login(client, password, username='nurse', ip=None, key=PROXY_KEY):
    headers = {'X-MedSecure-Client-IP': ip, 'X-MedSecure-Frontend-Key': key} if ip else {}
    return client.post('/api/v1/auth/login', json={'username': username, 'password': password}, headers=headers)


def account(Session):
    with Session() as db:
        return db.query(User).filter_by(username='nurse').one()


def test_one_source_is_blocked_after_five_failures_but_the_user_can_still_sign_in_elsewhere(env):
    client, Session = env
    for i in range(5):
        assert login(client, f'wrong-{i}', ip='198.51.100.7').status_code == 401
    blocked = login(client, PASSWORD, ip='198.51.100.7')  # even the correct password, from the attacking source
    assert blocked.status_code == 429 and int(blocked.headers['Retry-After']) > 0
    assert 'Too many failed sign-in attempts' in blocked.json()['detail']
    # The account is NOT locked: the real user signs in from their own connection.
    assert account(Session).locked_until is None
    assert login(client, PASSWORD, ip='203.0.113.20').status_code == 200
    with Session() as db:
        limits = db.query(Audit).filter_by(action='auth.rate_limit', resource='nurse').all()
    assert len(limits) == 1 and limits[0].metadata_json['limits'] == ['source+account'] and limits[0].metadata_json['source'] == 'client:198.51.100.7'


def test_blocks_do_not_reveal_whether_a_username_exists(env):
    client, _ = env
    for name in ('nurse', 'no_such_user'):
        codes = [login(client, f'wrong-{i}', username=name, ip='198.51.100.8').status_code for i in range(6)]
        assert codes == [401] * 5 + [429], name
    assert login(client, 'x', username='nurse', ip='198.51.100.8').json() == login(client, 'x', username='no_such_user', ip='198.51.100.8').json()


def test_password_spraying_from_one_source_is_blocked_for_every_username(env):
    client, _ = env
    for i in range(20):  # one guess each against 20 different usernames
        assert login(client, 'Spring2026!', username=f'user{i}', ip='198.51.100.9').status_code == 401
    assert login(client, PASSWORD, ip='198.51.100.9').status_code == 429
    assert login(client, PASSWORD, ip='203.0.113.21').status_code == 200  # other connections are unaffected


def test_block_expires_and_the_source_recovers(env, monkeypatch):
    client, _ = env
    now = [1000.0]
    monkeypatch.setattr(login_throttle.throttle, 'clock', lambda: now[0])
    for i in range(5):
        login(client, f'wrong-{i}', ip='198.51.100.10')
    assert login(client, PASSWORD, ip='198.51.100.10').status_code == 429
    now[0] += 15 * 60 + 1
    assert login(client, PASSWORD, ip='198.51.100.10').status_code == 200


def test_failures_outside_the_window_are_forgotten(env, monkeypatch):
    client, _ = env
    now = [5000.0]
    monkeypatch.setattr(login_throttle.throttle, 'clock', lambda: now[0])
    for i in range(4):
        login(client, f'wrong-{i}', ip='198.51.100.11')
    now[0] += 15 * 60 + 1
    for i in range(4):
        assert login(client, f'again-{i}', ip='198.51.100.11').status_code == 401  # a fresh window: still below 5
    assert login(client, PASSWORD, ip='198.51.100.11').status_code == 200


def test_successful_sign_in_clears_the_source_account_count(env):
    client, _ = env
    for i in range(4):
        login(client, f'wrong-{i}', ip='198.51.100.12')
    assert login(client, PASSWORD, ip='198.51.100.12').status_code == 200
    for i in range(4):
        assert login(client, f'typo-{i}', ip='198.51.100.12').status_code == 401
    assert login(client, PASSWORD, ip='198.51.100.12').status_code == 200


def test_account_lockout_still_stops_guessing_spread_over_many_sources(env):
    client, Session = env
    for n in range(4):  # 4 sources x 5 failures = 20 consecutive failures for the account
        for i in range(5):
            login(client, f'wrong-{n}-{i}', ip=f'198.51.100.{20 + n}')
    assert account(Session).locked_until is not None
    r = login(client, PASSWORD, ip='203.0.113.30')  # a fresh source with the right password is refused while locked
    assert r.status_code == 401 and r.json()['detail'] == LOGIN_FAILED_MESSAGE


@pytest.mark.parametrize('key', [None, 'wrong-key', ''])
def test_forwarded_address_is_ignored_without_the_frontend_key(env, key):
    """A direct caller cannot dodge the limit by inventing X-MedSecure-Client-IP values."""
    client, _ = env
    for i in range(5):
        headers = {'X-MedSecure-Client-IP': f'192.0.2.{i}'}
        if key is not None: headers['X-MedSecure-Frontend-Key'] = key
        client.post('/api/v1/auth/login', json={'username': 'nurse', 'password': f'wrong-{i}'}, headers=headers)
    assert login(client, PASSWORD).status_code == 429  # all five were counted against the real connection


def test_forwarded_address_is_ignored_when_no_frontend_key_is_configured(env, monkeypatch):
    client, _ = env
    monkeypatch.delenv('FRONTEND_PROXY_KEY')
    for i in range(5):
        login(client, f'wrong-{i}', ip=f'192.0.2.{i}', key='anything')
    assert login(client, PASSWORD).status_code == 429


def test_invalid_forwarded_address_falls_back_to_the_connection(env):
    client, _ = env
    for i in range(5):
        login(client, f'wrong-{i}', ip='not-an-ip-address')
    assert login(client, PASSWORD).status_code == 429


def test_rate_limit_defaults(monkeypatch):
    for var in ('LOGIN_RATE_MAX_FAILURES_PER_ACCOUNT', 'LOGIN_RATE_MAX_FAILURES_PER_SOURCE', 'LOGIN_RATE_WINDOW_MINUTES', 'LOGIN_RATE_BLOCK_MINUTES'):
        monkeypatch.delenv(var, raising=False)
    assert login_throttle.settings() == {'per_source_account': 5, 'per_source': 20, 'window_seconds': 900, 'block_seconds': 900}


def test_tracked_state_is_bounded(monkeypatch):
    t = login_throttle.LoginThrottle()
    monkeypatch.setattr(login_throttle, 'MAX_TRACKED_KEYS', 100)
    for i in range(300):
        t.record_failure(f'peer:10.0.{i // 250}.{i % 250}', 'someone')
    assert len(t._failures) <= 100


# --- production configuration of FRONTEND_PROXY_KEY ---------------------------------------------------

def _start(tmp_path, extra_env):
    env = {k: v for k, v in os.environ.items() if k not in ('JWT_SECRET', 'DEPLOYMENT_MODE', 'FRONTEND_PROXY_KEY')}
    env.update({'DATABASE_URL': f"sqlite:///{(tmp_path / 'start.db').as_posix()}", 'DEVICE_KEY_DIR': str(tmp_path / 'keys'),
                'DEPLOYMENT_MODE': 'production', **extra_env})
    return subprocess.run([sys.executable, '-c', 'import app.main; print("STARTED")'], cwd=BACKEND_DIR, env=env, capture_output=True, text=True, timeout=300)


def test_production_rejects_weak_or_reused_frontend_key(tmp_path):
    jwt = secrets.token_urlsafe(48)
    for key in ('short-key', jwt):
        r = _start(tmp_path, {'JWT_SECRET': jwt, 'FRONTEND_PROXY_KEY': key})
        assert r.returncode != 0 and 'FRONTEND_PROXY_KEY' in r.stderr


def test_production_accepts_strong_or_absent_frontend_key(tmp_path):
    jwt = secrets.token_urlsafe(48)
    assert 'STARTED' in _start(tmp_path, {'JWT_SECRET': jwt, 'FRONTEND_PROXY_KEY': secrets.token_urlsafe(48)}).stdout
    assert 'STARTED' in _start(tmp_path, {'JWT_SECRET': jwt}).stdout
