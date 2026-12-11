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
    for var in ('SIGNUP_MODE', 'BOOTSTRAP_ADMIN_USERNAME', 'BOOTSTRAP_ADMIN_PASSWORD'):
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
