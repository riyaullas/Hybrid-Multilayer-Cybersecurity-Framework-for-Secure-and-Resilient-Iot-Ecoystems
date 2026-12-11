"""End-to-end fixtures: start the real FastAPI backend (unchanged code) on a throwaway database and key folder.

The backend runs with the same settings as the hosted deployment (DEPLOYMENT_MODE=production, closed sign-up,
administrator created from bootstrap secrets). Nothing touches backend/medsecure.db or backend/device_keys.

Backend interpreter: MEDSECURE_BACKEND_PYTHON, else backend/.venv. Set BACKEND_URL to test an already running backend instead.
"""
import os
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

APP_DIR = Path(__file__).resolve().parents[1]
REPO = APP_DIR.parent
sys.path.insert(0, str(APP_DIR))


def _backend_python() -> Path | None:
    configured = os.getenv('MEDSECURE_BACKEND_PYTHON')
    candidates = [Path(configured)] if configured else [REPO / 'backend' / '.venv' / 'Scripts' / 'python.exe', REPO / 'backend' / '.venv' / 'bin' / 'python']
    return next((p for p in candidates if p.exists()), None)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


@pytest.fixture(scope='session')
def backend(tmp_path_factory):
    admin = {'username': 'demo_admin', 'password': secrets.token_urlsafe(18)}
    proxy_key = secrets.token_urlsafe(48)  # shared by the backend and this Streamlit process, as in the deployment
    python = _backend_python()
    if python is None:
        pytest.skip('Backend virtual environment not found; set MEDSECURE_BACKEND_PYTHON.')
    data = tmp_path_factory.mktemp('backend_data')
    port = _free_port()
    env = {**os.environ,
           'DEPLOYMENT_MODE': 'production', 'JWT_SECRET': secrets.token_urlsafe(48),
           'DATABASE_URL': f"sqlite:///{(data / 'medsecure.db').as_posix()}", 'DEVICE_KEY_DIR': str(data / 'keys'),
           'BOOTSTRAP_ADMIN_USERNAME': admin['username'], 'BOOTSTRAP_ADMIN_PASSWORD': admin['password'], 'FRONTEND_PROXY_KEY': proxy_key}
    env.pop('SIGNUP_MODE', None)  # production default must be closed sign-up
    log = open(data / 'backend.log', 'w')
    proc = subprocess.Popen([str(python), '-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', str(port)],
                            cwd=os.getenv('MEDSECURE_BACKEND_DIR') or REPO / 'backend', env=env, stdout=log, stderr=subprocess.STDOUT)
    url = f'http://127.0.0.1:{port}'
    try:
        for _ in range(240):
            if proc.poll() is not None:
                raise RuntimeError('Backend exited: ' + (data / 'backend.log').read_text())
            try:
                if requests.get(url + '/health', timeout=1).ok:
                    break
            except requests.RequestException:
                time.sleep(0.5)
        else:
            raise RuntimeError('Backend did not start')
        os.environ['BACKEND_URL'] = url
        os.environ['FRONTEND_PROXY_KEY'] = proxy_key
        yield {'url': url, 'admin': admin, 'data': data, 'proxy_key': proxy_key}
    finally:
        proc.terminate()
        proc.wait(timeout=30)
        log.close()


@pytest.fixture(scope='session')
def tokens(backend):
    def token(user):
        r = requests.post(backend['url'] + '/api/v1/auth/login', json=user, timeout=30)
        r.raise_for_status()
        return r.json()
    admin = token(backend['admin'])
    analyst = {'username': 'demo_analyst', 'password': secrets.token_urlsafe(18)}
    r = requests.post(backend['url'] + '/api/v1/auth/register', json={**analyst, 'role': 'analyst'},
                      headers={'Authorization': f"Bearer {admin['access_token']}"}, timeout=30)
    r.raise_for_status()
    return {'admin': admin, 'analyst': token(analyst), 'analyst_credentials': analyst}
