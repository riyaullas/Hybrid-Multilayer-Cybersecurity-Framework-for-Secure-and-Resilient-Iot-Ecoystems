"""Run the unchanged MedSecure Sentinel FastAPI backend inside this Streamlit app.

Used on free Streamlit Community Cloud, where there is no separate backend host. When BACKEND_URL is configured
(env or Streamlit secrets), nothing here runs and the app talks to that backend instead.

The backend starts in production mode on 127.0.0.1 only, so its API is never reachable from the internet.
Its database and device keys live in a temporary folder: Community Cloud storage is not persistent, so they are
reset whenever the app restarts or wakes from sleep. The administrator is recreated from the secrets each time.
"""
import os
import secrets
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

import requests
import streamlit as st

BACKEND_DIR = Path(__file__).resolve().parents[1] / 'backend'
START_TIMEOUT_SECONDS = 300


def _setting(name: str) -> str:
    value = os.getenv(name, '')
    if not value:
        try:
            value = st.secrets.get(name, '')
        except Exception:  # no secrets.toml present
            value = ''
    return str(value)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def code_fingerprint() -> str:
    """Identifies the backend code and models: changes when an update to the backend arrives, not when files are only
    re-checked-out. Code files are hashed by content; large model files by name and size."""
    import hashlib
    digest = hashlib.sha256()
    app_dir = BACKEND_DIR / 'app'
    for path in sorted(p for p in app_dir.rglob('*') if p.is_file() and p.suffix in ('.py', '.json', '.joblib', '.pt', '.pkl')):
        digest.update(str(path.relative_to(app_dir)).encode())
        digest.update(path.read_bytes() if path.suffix in ('.py', '.json') else str(path.stat().st_size).encode())
    return digest.hexdigest()


def _stop_running_backend(url: str) -> None:
    """Stop the embedded backend server listening at url (started by an earlier version of the code in this process).
    Only that server: Streamlit itself may run on uvicorn in the same process. Its data stays on disk."""
    import gc
    try:
        import uvicorn
        port = int(url.rsplit(':', 1)[1])
    except (ImportError, ValueError, IndexError):
        return
    for server in [o for o in gc.get_objects() if isinstance(o, uvicorn.Server)]:
        config = getattr(server, 'config', None)
        if getattr(config, 'host', None) == '127.0.0.1' and getattr(config, 'port', None) == port:
            server.should_exit = True
    for t in threading.enumerate():
        if t.name == 'medsecure-backend':
            t.join(timeout=15)


@st.cache_resource(show_spinner='Starting MedSecure Sentinel (the first start loads the models and can take a minute)…')
def _start(fingerprint: str) -> str:
    data = Path(os.getenv('MEDSECURE_DATA_DIR') or Path(tempfile.gettempdir()) / 'medsecure_sentinel')
    (data / 'device_keys').mkdir(parents=True, exist_ok=True)
    os.environ.update({
        'DEPLOYMENT_MODE': 'production',
        'DATABASE_URL': f"sqlite:///{(data / 'medsecure.db').as_posix()}",
        'DEVICE_KEY_DIR': str(data / 'device_keys'),
        # A per-process random secret is enough here: the database is reset on restart anyway.
        'JWT_SECRET': _setting('JWT_SECRET') or secrets.token_urlsafe(48),
        # Lets the backend's per-connection login limits see each end user instead of this server.
        'FRONTEND_PROXY_KEY': os.environ.get('FRONTEND_PROXY_KEY') or secrets.token_urlsafe(48),
    })
    for name in ('BOOTSTRAP_ADMIN_USERNAME', 'BOOTSTRAP_ADMIN_PASSWORD', 'ADMIN_PASSWORD_RESET', 'PUBLIC_DEMO'):
        if _setting(name):
            os.environ[name] = _setting(name)

    # A backend already running in this process from the same code (the cache was cleared, or this module was reloaded):
    # reuse it instead of starting a second one.
    running = os.environ.get('MEDSECURE_EMBEDDED_URL')
    if running and any(t.name == 'medsecure-backend' and t.is_alive() for t in threading.enumerate()):
        if os.environ.get('MEDSECURE_EMBEDDED_CODE') == fingerprint:
            try:
                if requests.get(running + '/health', timeout=2).ok:
                    return running
            except requests.RequestException:
                pass
        # The backend code changed after a push (Streamlit Community Cloud keeps this process running): stop the old
        # server and start the updated code on the same data, so the update takes effect without a reboot.
        _stop_running_backend(running)
    # Import the backend code afresh: Streamlit reloads only this app's folder when GitHub changes arrive.
    for module in [m for m in sys.modules if m == 'app' or m.startswith('app.')]:
        del sys.modules[module]
    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))
    import uvicorn
    from app.main import app  # production checks run on import

    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host='127.0.0.1', port=port, workers=1, log_level='warning'))
    thread = threading.Thread(target=server.run, name='medsecure-backend', daemon=True)
    thread.start()
    url = f'http://127.0.0.1:{port}'
    deadline = time.monotonic() + START_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if not thread.is_alive():
            raise RuntimeError('The MedSecure Sentinel backend stopped during start-up; see the app logs.')
        try:
            if requests.get(url + '/health', timeout=2).ok:
                os.environ['MEDSECURE_EMBEDDED_URL'] = url
                os.environ['MEDSECURE_EMBEDDED_CODE'] = fingerprint
                return url
        except requests.RequestException:
            pass
        time.sleep(0.5)
    raise RuntimeError('The MedSecure Sentinel backend did not start in time; see the app logs.')


def ensure_backend() -> None:
    """Start the in-process backend unless an external BACKEND_URL is configured."""
    configured = _setting('BACKEND_URL')
    if configured and configured != os.environ.get('MEDSECURE_EMBEDDED_URL'):
        return  # an external backend (two-service deployment); BACKEND_URL set by this module is the embedded one
    os.environ['BACKEND_URL'] = _start(code_fingerprint())
