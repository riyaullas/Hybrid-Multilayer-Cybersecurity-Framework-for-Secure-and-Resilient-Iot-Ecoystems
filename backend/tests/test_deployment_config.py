"""Deployment controls: closed sign-up (SIGNUP_MODE) and administrator bootstrap from deployment secrets."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from app.database import Base, get_db
from app import main
from app.main import app
from app.models import User, Audit

PASSWORD = 'A-long-test-password!'


@pytest.fixture
def env(tmp_path, monkeypatch):
    engine = create_engine(f"sqlite:///{tmp_path / 'deploy.db'}", connect_args={'check_same_thread': False})
    Session = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    def override():
        db = Session()
        try: yield db
        finally: db.close()

    previous = app.dependency_overrides.get(get_db)
    app.dependency_overrides[get_db] = override
    for var in ('SIGNUP_MODE', 'BOOTSTRAP_ADMIN_USERNAME', 'BOOTSTRAP_ADMIN_PASSWORD', 'ADMIN_PASSWORD_RESET'):
        monkeypatch.delenv(var, raising=False)
    yield TestClient(app), Session
    if previous is None: app.dependency_overrides.pop(get_db, None)
    else: app.dependency_overrides[get_db] = previous


def login(client, username):
    r = client.post('/api/v1/auth/login', json={'username': username, 'password': PASSWORD})
    assert r.status_code == 200
    return {'Authorization': f"Bearer {r.json()['access_token']}"}


def test_default_mode_is_open_for_local_development(env, monkeypatch):
    monkeypatch.setattr(main, 'PRODUCTION', False)
    assert main.signup_mode() == 'open'


def test_production_defaults_to_closed_and_unknown_values_fail_closed(monkeypatch):
    monkeypatch.setattr(main, 'PRODUCTION', True)
    monkeypatch.delenv('SIGNUP_MODE', raising=False)
    assert main.signup_mode() == 'admin'
    monkeypatch.setenv('SIGNUP_MODE', 'anyone')
    assert main.signup_mode() == 'admin'


def test_closed_signup_rejects_anonymous_and_analyst_callers(env, monkeypatch):
    client, Session = env
    monkeypatch.setenv('SIGNUP_MODE', 'admin')
    with Session() as db:
        db.add(User(username='boss', password_hash=main.hash_password(PASSWORD), role='administrator'))
        db.add(User(username='ana', password_hash=main.hash_password(PASSWORD), role='analyst')); db.commit()
    # Anonymous public sign-up is refused, including on an empty-looking first request for an administrator.
    for role in ('analyst', 'administrator'):
        r = client.post('/api/v1/auth/register', json={'username': f'public_{role}', 'password': PASSWORD, 'role': role})
        assert r.status_code == 403 and 'sign-up is disabled' in r.json()['detail']
    # A signed-in analyst cannot create accounts.
    r = client.post('/api/v1/auth/register', headers=login(client, 'ana'), json={'username': 'x_user', 'password': PASSWORD})
    assert r.status_code == 403
    # A forged token is rejected.
    r = client.post('/api/v1/auth/register', headers={'Authorization': 'Bearer not-a-token'}, json={'username': 'y_user', 'password': PASSWORD})
    assert r.status_code == 401
    with Session() as db:
        assert {u.username for u in db.query(User).all()} == {'boss', 'ana'}


def test_closed_signup_lets_administrator_create_accounts(env, monkeypatch):
    client, Session = env
    monkeypatch.setenv('SIGNUP_MODE', 'admin')
    with Session() as db:
        db.add(User(username='boss', password_hash=main.hash_password(PASSWORD), role='administrator')); db.commit()
    h = login(client, 'boss')
    assert client.post('/api/v1/auth/register', headers=h, json={'username': 'teammate', 'password': PASSWORD, 'role': 'analyst'}).json() == {'username': 'teammate', 'role': 'analyst'}
    assert client.post('/api/v1/auth/register', headers=h, json={'username': 'admin2', 'password': PASSWORD, 'role': 'administrator'}).status_code == 200
    assert client.post('/api/v1/auth/register', headers=h, json={'username': 'teammate', 'password': PASSWORD}).status_code == 409
    login(client, 'teammate')
    with Session() as db:
        entry = db.query(Audit).filter_by(action='user.register', resource='teammate').one()
        assert entry.actor == 'boss' and entry.metadata_json['signup_mode'] == 'admin'


def test_bootstrap_admin_creates_once_from_secrets(env, monkeypatch):
    _, Session = env
    with Session() as db:
        assert main.bootstrap_admin(db) is None  # no secrets configured: nothing happens
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'chief')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', PASSWORD)
    with Session() as db:
        assert main.bootstrap_admin(db) == 'chief'
        assert main.bootstrap_admin(db) is None  # an administrator exists: never overwritten or duplicated
        user = db.query(User).filter_by(username='chief').one()
        assert user.role == 'administrator' and PASSWORD not in user.password_hash
        assert main.verify_password(PASSWORD, user.password_hash)


def test_bootstrap_admin_rejects_short_password(env, monkeypatch):
    _, Session = env
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'chief')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', 'short')
    with Session() as db, pytest.raises(RuntimeError):
        main.bootstrap_admin(db)


# --- Administrator password reset (ADMIN_PASSWORD_RESET) -----------------------------------------------

NEW_PASSWORD = 'A-brand-new-admin-password!'


def _existing_admin(Session, monkeypatch):
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'chief')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', PASSWORD)
    with Session() as db:
        main.bootstrap_admin(db)
        db.add(User(username='analyst1', password_hash=main.hash_password(PASSWORD), role='analyst')); db.commit()


def test_changed_bootstrap_secrets_do_not_change_an_existing_administrator(env, monkeypatch):
    """The reported problem: new secrets alone are ignored once an administrator exists."""
    client, Session = env
    _existing_admin(Session, monkeypatch)
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', NEW_PASSWORD)
    with Session() as db:
        assert main.bootstrap_admin(db) is None and main.reset_admin_password(db) is None
    assert client.post('/api/v1/auth/login', json={'username': 'chief', 'password': NEW_PASSWORD}).status_code == 401


def test_reset_sets_the_password_and_clears_the_lock_without_touching_anything_else(env, monkeypatch):
    client, Session = env
    _existing_admin(Session, monkeypatch)
    with Session() as db:  # the administrator is locked out after repeated failures
        chief = db.query(User).filter_by(username='chief').one()
        chief.failed_logins, chief.locked_until = 7, main.datetime.now(main.timezone.utc) + main.timedelta(minutes=15)
        before = {u.username: u.password_hash for u in db.query(User).all()}
        audit_before = db.query(Audit).count(); db.commit()
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', NEW_PASSWORD)
    monkeypatch.setenv('ADMIN_PASSWORD_RESET', 'true')
    with Session() as db:
        assert main.reset_admin_password(db) == 'chief'
        chief = db.query(User).filter_by(username='chief').one()
        assert chief.failed_logins == 0 and chief.locked_until is None and chief.role == 'administrator'
        assert main.verify_password(NEW_PASSWORD, chief.password_hash) and NEW_PASSWORD not in chief.password_hash
        assert chief.password_hash.startswith(before['chief'].split('$')[0])  # same hashing scheme
        assert db.query(User).filter_by(username='analyst1').one().password_hash == before['analyst1']  # others untouched
        assert db.query(User).count() == 2
        assert db.query(Audit).count() == audit_before + 1
        entry = db.query(Audit).filter_by(action='user.admin_password_reset').one()
        assert entry.actor == 'system' and entry.resource == 'chief'
    monkeypatch.delenv('ADMIN_PASSWORD_RESET')
    assert client.post('/api/v1/auth/login', json={'username': 'chief', 'password': PASSWORD}).status_code == 401
    assert client.post('/api/v1/auth/login', json={'username': 'chief', 'password': NEW_PASSWORD}).status_code == 200


@pytest.mark.parametrize('value', ['', 'false', '0', 'no'])
def test_reset_only_runs_when_explicitly_enabled(env, monkeypatch, value):
    _, Session = env
    _existing_admin(Session, monkeypatch)
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', NEW_PASSWORD)
    monkeypatch.setenv('ADMIN_PASSWORD_RESET', value)
    with Session() as db:
        assert main.reset_admin_password(db) is None
        assert main.verify_password(PASSWORD, db.query(User).filter_by(username='chief').one().password_hash)


def test_reset_refuses_unknown_usernames_non_administrators_and_short_passwords(env, monkeypatch):
    _, Session = env
    _existing_admin(Session, monkeypatch)
    monkeypatch.setenv('ADMIN_PASSWORD_RESET', 'true')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', NEW_PASSWORD)
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'new_name')
    with Session() as db, pytest.raises(RuntimeError, match='Existing administrators: chief'):
        main.reset_admin_password(db)  # never creates a second administrator
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'analyst1')
    with Session() as db, pytest.raises(RuntimeError, match='not an administrator'):
        main.reset_admin_password(db)  # never promotes another user
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'chief')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', 'short')
    with Session() as db, pytest.raises(RuntimeError, match='at least 12'):
        main.reset_admin_password(db)
    with Session() as db:
        assert db.query(User).count() == 2 and db.query(User).filter_by(username='analyst1').one().role == 'analyst'
        assert main.verify_password(PASSWORD, db.query(User).filter_by(username='chief').one().password_hash)


def test_reset_with_no_administrator_falls_back_to_bootstrap(env, monkeypatch):
    _, Session = env
    monkeypatch.setenv('ADMIN_PASSWORD_RESET', 'true')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_USERNAME', 'chief')
    monkeypatch.setenv('BOOTSTRAP_ADMIN_PASSWORD', NEW_PASSWORD)
    with Session() as db:
        assert main.reset_admin_password(db) is None
        assert main.bootstrap_admin(db) == 'chief'


@pytest.mark.parametrize('secrets_env', [
    {'ADMIN_PASSWORD_RESET': 'true', 'BOOTSTRAP_ADMIN_USERNAME': 'renamed', 'BOOTSTRAP_ADMIN_PASSWORD': 'Another-long-password-1'},
    {'ADMIN_PASSWORD_RESET': 'true', 'BOOTSTRAP_ADMIN_USERNAME': 'chief', 'BOOTSTRAP_ADMIN_PASSWORD': 'short'},
    {'BOOTSTRAP_ADMIN_USERNAME': 'analyst1', 'BOOTSTRAP_ADMIN_PASSWORD': 'Another-long-password-1'},
])
def test_refused_administrator_secrets_do_not_stop_start_up(env, monkeypatch, capsys, secrets_env):
    """The checks still refuse to change any account, but start-up continues so the application stays available."""
    _, Session = env
    with Session() as db:
        db.add(User(username='chief', password_hash=main.hash_password(PASSWORD), role='administrator'))
        db.add(User(username='analyst1', password_hash=main.hash_password(PASSWORD), role='analyst')); db.commit()
        if secrets_env.get('BOOTSTRAP_ADMIN_USERNAME') == 'analyst1':  # no administrator yet: bootstrap would need 'analyst1'
            db.query(User).filter_by(username='chief').delete(); db.commit()
        before = {(u.username, u.role, u.password_hash) for u in db.query(User).all()}
    for k, v in secrets_env.items(): monkeypatch.setenv(k, v)
    monkeypatch.setattr('app.database.SessionLocal', Session)
    main._bootstrap_admin_on_startup()  # must not raise
    assert 'Administrator secrets not applied, no account was changed' in capsys.readouterr().out
    with Session() as db:
        assert {(u.username, u.role, u.password_hash) for u in db.query(User).all()} == before
