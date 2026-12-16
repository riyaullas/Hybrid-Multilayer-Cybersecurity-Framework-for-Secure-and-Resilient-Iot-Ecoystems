"""Free Streamlit Community Cloud mode: with no BACKEND_URL, the app starts the unchanged backend in-process."""
import json
import os
import secrets
import subprocess
import sys

import pytest

from conftest import APP_DIR

pytest.importorskip('fastapi', reason='backend packages are not installed in this environment (see requirements.txt)')

SCRIPT = r'''
import json, sys
from streamlit.testing.v1 import AppTest
app = sys.argv[1]
at = AppTest.from_file(app, default_timeout=300).run()
assert not at.exception, [e.value for e in at.exception]
status = [c.value for c in at.caption if 'Backend' in c.value]
at.text_input[0].input(sys.argv[2]); at.text_input[1].input(sys.argv[3])
next(b for b in at.button if b.label == 'Sign in securely').click().run()
assert not at.exception, [e.value for e in at.exception]
import api, os, requests
url = os.environ['BACKEND_URL']
print(json.dumps({'status': status, 'signed_in': 'token' in at.session_state, 'user': at.session_state['user'] if 'token' in at.session_state else None,
                  'url': url, 'signup': requests.post(url + '/api/v1/auth/register', json={'username': 'x_user', 'password': 'x-password-123'}, timeout=30).status_code,
                  'mode': os.environ['DEPLOYMENT_MODE'], 'db': os.environ['DATABASE_URL'], 'proxy_key_set': bool(os.environ.get('FRONTEND_PROXY_KEY'))}))
'''


def test_app_starts_the_backend_itself_without_a_backend_url(tmp_path):
    password = secrets.token_urlsafe(18)
    env = {k: v for k, v in os.environ.items() if k not in ('BACKEND_URL', 'JWT_SECRET', 'FRONTEND_PROXY_KEY', 'DATABASE_URL', 'DEVICE_KEY_DIR', 'DEPLOYMENT_MODE')}
    env.update({'MEDSECURE_DATA_DIR': str(tmp_path / 'data'), 'BOOTSTRAP_ADMIN_USERNAME': 'cloud_admin', 'BOOTSTRAP_ADMIN_PASSWORD': password})
    r = subprocess.run([sys.executable, '-c', SCRIPT, str(APP_DIR / 'streamlit_app.py'), 'cloud_admin', password],
                       cwd=tmp_path, env=env, capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stderr[-3000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out['status'] == ['🟢 Backend: Online']
    assert out['signed_in'] and out['user'] == {'username': 'cloud_admin', 'role': 'administrator'}
    assert out['url'].startswith('http://127.0.0.1:')  # never a public address
    assert out['mode'] == 'production' and out['signup'] == 403  # production protections stay on
    assert (tmp_path / 'data' / 'medsecure.db').exists() and out['proxy_key_set']


def _run_app(tmp_path, username, password, extra=None):
    env = {k: v for k, v in os.environ.items() if k not in ('BACKEND_URL', 'JWT_SECRET', 'FRONTEND_PROXY_KEY', 'DATABASE_URL', 'DEVICE_KEY_DIR',
                                                         'DEPLOYMENT_MODE', 'ADMIN_PASSWORD_RESET')}
    env.update({'MEDSECURE_DATA_DIR': str(tmp_path / 'data'), 'BOOTSTRAP_ADMIN_USERNAME': username, 'BOOTSTRAP_ADMIN_PASSWORD': password, **(extra or {})})
    r = subprocess.run([sys.executable, '-c', SCRIPT, str(APP_DIR / 'streamlit_app.py'), username, password],
                       cwd=tmp_path, env=env, capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stderr[-3000:]
    return json.loads(r.stdout.strip().splitlines()[-1]), r.stdout + r.stderr


def test_changed_admin_password_needs_the_reset_switch_and_keeps_existing_data(tmp_path):
    """Restarting on the same data with a new BOOTSTRAP_ADMIN_PASSWORD: ignored (and logged) until ADMIN_PASSWORD_RESET is set."""
    old, new = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
    first, _ = _run_app(tmp_path, 'cloud_admin', old)
    assert first['signed_in']
    ignored, log = _run_app(tmp_path, 'cloud_admin', new)
    assert not ignored['signed_in'] and 'BOOTSTRAP_ADMIN_* ignored: an administrator already exists (cloud_admin)' in log
    reset, log = _run_app(tmp_path, 'cloud_admin', new, {'ADMIN_PASSWORD_RESET': 'true'})
    assert reset['signed_in'] and reset['user'] == {'username': 'cloud_admin', 'role': 'administrator'}
    assert 'Administrator password reset from deployment secrets: cloud_admin' in log
    assert new not in log and old not in log  # passwords never appear in the logs
    import sqlite3
    with sqlite3.connect(tmp_path / 'data' / 'medsecure.db') as con:  # same database, one administrator, audit kept
        assert con.execute("select count(*) from users where role='administrator'").fetchone()[0] == 1
        actions = [a for (a,) in con.execute('select action from audit_logs order by id')]
    assert actions[0] == 'user.bootstrap_admin' and 'user.admin_password_reset' in actions  # earlier records preserved


RESTART_SCRIPT = r'''
import json, os, sys, threading
import requests, streamlit as st
from streamlit.testing.v1 import AppTest
app, user, password = sys.argv[1:4]
def run():
    at = AppTest.from_file(app, default_timeout=300).run()
    assert not at.exception, [e.value for e in at.exception]
    return os.environ['BACKEND_URL']
def login(url):
    return requests.post(url + '/api/v1/auth/login', json={'username': user, 'password': password}, timeout=30).status_code
first = run()
same = run()  # an ordinary rerun reuses the running backend
# Streamlit itself runs on uvicorn in the same process: stopping the old backend must leave other servers alone.
import uvicorn
streamlit_like = uvicorn.Server(uvicorn.Config(app=lambda scope, receive, send: None, host='0.0.0.0', port=8501))
# A push changed the backend code while the process kept running (as on Streamlit Community Cloud).
os.environ['MEDSECURE_EMBEDDED_CODE'] = 'code from before the push'
st.cache_resource.clear()
second = run()
try:
    old_alive = requests.get(first + '/health', timeout=3).ok
except requests.RequestException:
    old_alive = False
print(json.dumps({'first': first, 'same': same, 'second': second, 'old_alive': old_alive, 'login': login(second),
                  'other_server_stopped': streamlit_like.should_exit,
                  'threads': sum(t.name == 'medsecure-backend' and t.is_alive() for t in threading.enumerate())}))
'''


def test_backend_restarts_with_updated_code_and_keeps_its_data(tmp_path):
    password = secrets.token_urlsafe(18)
    env = {k: v for k, v in os.environ.items() if k not in ('BACKEND_URL', 'JWT_SECRET', 'FRONTEND_PROXY_KEY', 'DATABASE_URL', 'DEVICE_KEY_DIR',
                                                         'DEPLOYMENT_MODE', 'ADMIN_PASSWORD_RESET', 'MEDSECURE_EMBEDDED_URL', 'MEDSECURE_EMBEDDED_CODE')}
    env.update({'MEDSECURE_DATA_DIR': str(tmp_path / 'data'), 'BOOTSTRAP_ADMIN_USERNAME': 'cloud_admin', 'BOOTSTRAP_ADMIN_PASSWORD': password})
    r = subprocess.run([sys.executable, '-c', RESTART_SCRIPT, str(APP_DIR / 'streamlit_app.py'), 'cloud_admin', password],
                       cwd=tmp_path, env=env, capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stderr[-3000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out['same'] == out['first']  # unchanged code: the running backend is reused
    assert out['second'] != out['first'] and not out['old_alive']  # changed code: the old server stopped, a new one started
    assert out['threads'] == 1
    assert out['other_server_stopped'] is False  # Streamlit's own server keeps running
    assert out['login'] == 200  # same database: the administrator created at the first start still signs in


CONCURRENT_SCRIPT = r'''
import json, sys, threading
from streamlit.testing.v1 import AppTest
app = sys.argv[1]
AppTest.from_file(app, default_timeout=300).run()  # first start
errors, runs = [], []
def visitor():
    for _ in range(4):
        at = AppTest.from_file(app, default_timeout=300).run()
        runs.append(1)
        errors.extend(e.value[:200] for e in at.exception)
threads = [threading.Thread(target=visitor) for _ in range(4)]
[t.start() for t in threads]; [t.join() for t in threads]
print(json.dumps({'runs': len(runs), 'errors': errors}))
'''


def test_concurrent_visitors_load_the_app_without_errors(tmp_path):
    """Sessions run in parallel threads: loading the app's modules must never break another session's run."""
    env = {k: v for k, v in os.environ.items() if k not in ('BACKEND_URL', 'JWT_SECRET', 'FRONTEND_PROXY_KEY', 'DATABASE_URL', 'DEVICE_KEY_DIR',
                                                         'DEPLOYMENT_MODE', 'ADMIN_PASSWORD_RESET', 'MEDSECURE_EMBEDDED_URL', 'MEDSECURE_EMBEDDED_CODE')}
    env.update({'MEDSECURE_DATA_DIR': str(tmp_path / 'data'), 'PUBLIC_DEMO': 'true'})
    r = subprocess.run([sys.executable, '-c', CONCURRENT_SCRIPT, str(APP_DIR / 'streamlit_app.py')],
                       cwd=tmp_path, env=env, capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stderr[-3000:]
    out = json.loads(r.stdout.strip().splitlines()[-1])
    assert out['runs'] == 16 and out['errors'] == []


def test_fingerprint_changes_with_code_not_with_file_times(tmp_path, monkeypatch):
    import shutil
    sys.path.insert(0, str(APP_DIR))
    import embedded_backend
    app_dir = tmp_path / 'backend' / 'app'
    (app_dir / 'network_model').mkdir(parents=True)
    (app_dir / 'main.py').write_text('x = 1\n')
    (app_dir / 'network_model' / 'model.joblib').write_bytes(b'0' * 64)
    monkeypatch.setattr(embedded_backend, 'BACKEND_DIR', tmp_path / 'backend')
    before = embedded_backend.code_fingerprint()
    for path in app_dir.rglob('*'):
        os.utime(path, (1, 1))  # a fresh checkout: new file times, same content
    assert embedded_backend.code_fingerprint() == before
    (app_dir / 'main.py').write_text('x = 2\n')  # an update to the backend code
    changed = embedded_backend.code_fingerprint()
    assert changed != before
    (app_dir / 'network_model' / 'model.joblib').write_bytes(b'0' * 65)  # a new model file
    assert embedded_backend.code_fingerprint() != changed
