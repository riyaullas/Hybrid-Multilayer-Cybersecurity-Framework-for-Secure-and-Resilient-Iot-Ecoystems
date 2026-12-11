"""Security hardening: login brute-force lockout and production JWT secret validation."""
import hashlib, os, secrets, subprocess, sys
from datetime import datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.database import Base, get_db
from app import main
from app.main import app, LOGIN_FAILED_MESSAGE
from app.models import User, Audit
from app.security import jwt_secret_problems, require_production_jwt_secret, hash_password

PASSWORD = 'A-long-test-password!'
BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'sec.db'}", connect_args={'check_same_thread': False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override():
        db = Session()
        try: yield db
        finally: db.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override
    monkeypatch.setenv('LOGIN_MAX_FAILURES', '3')
    monkeypatch.setenv('LOGIN_LOCKOUT_MINUTES', '15')
    # These tests exercise the account-level lockout; the per-source limits are covered in test_login_rate_limit.py.
    monkeypatch.setenv('LOGIN_RATE_MAX_FAILURES_PER_ACCOUNT', '100')
    monkeypatch.setenv('LOGIN_RATE_MAX_FAILURES_PER_SOURCE', '1000')
    with Session() as db:
        db.add(User(username='nurse', password_hash=hash_password(PASSWORD), role='analyst')); db.commit()
    yield TestClient(app), Session
    if previous is None: app.dependency_overrides.pop(get_db, None)
    else: app.dependency_overrides[get_db] = previous


def attempt(client, password, username='nurse'):
    return client.post('/api/v1/auth/login', json={'username': username, 'password': password})


def user(Session):
    with Session() as db:
        return db.query(User).filter_by(username='nurse').one()


# --- login lockout -------------------------------------------------------------------------------------

def test_repeated_failures_lock_the_account_even_for_the_correct_password(env):
    client, Session = env
    for i in range(2):
        assert attempt(client, f'wrong-{i}').status_code == 401
    assert user(Session).failed_logins == 2 and user(Session).locked_until is None
    assert attempt(client, 'wrong-2').status_code == 401  # third consecutive failure reaches the limit
    locked = user(Session)
    assert locked.locked_until is not None and locked.failed_logins == 0
    r = attempt(client, PASSWORD)  # correct password while locked is still refused
    assert r.status_code == 401 and r.json()['detail'] == LOGIN_FAILED_MESSAGE
    with Session() as db:
        lockouts = db.query(Audit).filter_by(action='auth.lockout', resource='nurse').all()
        reasons = [a.metadata_json.get('reason') for a in db.query(Audit).filter_by(action='auth.login', outcome='failure').all()]
    assert len(lockouts) == 1 and lockouts[0].actor == 'system'
    assert reasons.count('account locked') == 1


def test_attempts_during_lockout_do_not_extend_it(env):
    client, Session = env
    for i in range(3):
        attempt(client, f'wrong-{i}')
    until = user(Session).locked_until
    for i in range(5):
        attempt(client, f'again-{i}')
    assert user(Session).locked_until == until and user(Session).failed_logins == 0


def test_lockout_expires_and_the_user_recovers(env):
    client, Session = env
    for i in range(3):
        attempt(client, f'wrong-{i}')
    with Session() as db:  # simulate the lock period passing
        u = db.query(User).filter_by(username='nurse').one(); u.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1); db.commit()
    r = attempt(client, PASSWORD)
    assert r.status_code == 200 and r.json()['user'] == {'username': 'nurse', 'role': 'analyst'}
    assert user(Session).locked_until is None and user(Session).failed_logins == 0


def test_expired_lock_gives_a_fresh_count(env):
    client, Session = env
    with Session() as db:
        u = db.query(User).filter_by(username='nurse').one(); u.locked_until = datetime.now(timezone.utc) - timedelta(minutes=1); u.failed_logins = 2; db.commit()
    assert attempt(client, 'wrong').status_code == 401
    assert user(Session).locked_until is None and user(Session).failed_logins == 1


def test_successful_login_resets_the_counter(env):
    client, Session = env
    attempt(client, 'wrong-1'); attempt(client, 'wrong-2')
    assert attempt(client, PASSWORD).status_code == 200
    assert user(Session).failed_logins == 0
    attempt(client, 'wrong-3'); attempt(client, 'wrong-4')  # two more failures: below the limit again
    assert user(Session).locked_until is None
    assert attempt(client, PASSWORD).status_code == 200


def test_responses_do_not_reveal_whether_a_username_exists_or_is_locked(env):
    client, Session = env
    unknown = attempt(client, PASSWORD, username='nobody')
    wrong = attempt(client, 'wrong-password')
    attempt(client, 'wrong-2'); attempt(client, 'wrong-3')
    locked = attempt(client, PASSWORD)
    bodies = {(r.status_code, r.text) for r in (unknown, wrong, locked)}
    assert bodies == {(401, '{"detail":"' + LOGIN_FAILED_MESSAGE + '"}')}
    for i in range(10):  # unknown usernames have no counter and cannot be "locked" into revealing anything
        assert attempt(client, f'x{i}', username='nobody').json()['detail'] == LOGIN_FAILED_MESSAGE


def test_inactive_account_cannot_sign_in(env):
    client, Session = env
    with Session() as db:
        db.query(User).filter_by(username='nurse').one().active = False; db.commit()
    r = attempt(client, PASSWORD)
    assert r.status_code == 401 and r.json()['detail'] == LOGIN_FAILED_MESSAGE


def test_lockout_policy_defaults(monkeypatch):
    monkeypatch.delenv('LOGIN_MAX_FAILURES', raising=False); monkeypatch.delenv('LOGIN_LOCKOUT_MINUTES', raising=False)
    assert main.login_policy() == (20, 15)  # account-wide backstop; per-source limits stop single-source guessing at 5


# --- production JWT secret validation --------------------------------------------------------------------

WEAK_SECRETS = {
    'missing': None,
    'empty': '',
    'whitespace': '    ',
    'development default': 'development-only-secret-change-me',
    'repository example': 'replace-with-a-long-random-secret-before-use',
    'docker-compose default': 'local-demo-secret-change-this-before-use',
    'short random': secrets.token_urlsafe(16),
    'one character': 'x' * 40,
    'repeated pattern': 'Qw7!Zp' * 7,
    'low variety': 'aabbccddeeffgg' * 3,
    'sequential': 'abcdefghijklmnopqrstuvwxyzABCDEF',
    'placeholder word': 'MyApplicationPassword-' + secrets.token_urlsafe(24),
}


@pytest.mark.parametrize('name', list(WEAK_SECRETS))
def test_weak_secrets_are_rejected(name):
    assert jwt_secret_problems(WEAK_SECRETS[name]), name
    with pytest.raises(RuntimeError) as exc:
        require_production_jwt_secret(WEAK_SECRETS[name])
    assert 'secrets.token_urlsafe(48)' in str(exc.value)  # the error explains how to generate a proper secret


@pytest.mark.parametrize('secret', [secrets.token_urlsafe(48), secrets.token_urlsafe(32), hashlib.sha256(b'fixed test input').hexdigest()])
def test_strong_secrets_are_accepted(secret):
    assert jwt_secret_problems(secret) == []
    require_production_jwt_secret(secret)


def _start(tmp_path, extra_env):
    env = {k: v for k, v in os.environ.items() if k not in ('JWT_SECRET', 'DEPLOYMENT_MODE', 'BOOTSTRAP_ADMIN_USERNAME', 'BOOTSTRAP_ADMIN_PASSWORD')}
    env.update({'DATABASE_URL': f"sqlite:///{(tmp_path / 'start.db').as_posix()}", 'DEVICE_KEY_DIR': str(tmp_path / 'keys'), **extra_env})
    return subprocess.run([sys.executable, '-c', 'import app.main; print("STARTED")'], cwd=BACKEND_DIR, env=env, capture_output=True, text=True, timeout=300)


@pytest.mark.parametrize('secret', [None, 'development-only-secret-change-me', 'x' * 32])
def test_production_startup_refuses_weak_secret(tmp_path, secret):
    r = _start(tmp_path, {'DEPLOYMENT_MODE': 'production', **({'JWT_SECRET': secret} if secret is not None else {})})
    assert r.returncode != 0 and 'STARTED' not in r.stdout
    assert 'DEPLOYMENT_MODE=production refuses to start' in r.stderr and 'secrets.token_urlsafe(48)' in r.stderr


def test_production_startup_accepts_strong_secret(tmp_path):
    r = _start(tmp_path, {'DEPLOYMENT_MODE': 'production', 'JWT_SECRET': secrets.token_urlsafe(48)})
    assert r.returncode == 0 and 'STARTED' in r.stdout, r.stderr[-500:]


def test_local_development_still_starts_without_a_secret(tmp_path):
    r = _start(tmp_path, {})
    assert r.returncode == 0 and 'STARTED' in r.stdout, r.stderr[-500:]
