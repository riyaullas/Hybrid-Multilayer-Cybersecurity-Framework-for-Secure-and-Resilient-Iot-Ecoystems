"""Test-suite isolation: the backend tests never touch the developer's real database or device keys.

This file is imported by pytest before any test module imports ``app``, so the application's engine and
key folder point at a throwaway directory for the whole run. A session guard also fingerprints the real
``backend/medsecure.db`` and ``backend/device_keys`` and fails the run if any test changes them.
"""
import hashlib
import os
import tempfile
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1]
REAL_DB = BACKEND_DIR / 'medsecure.db'
REAL_KEYS = BACKEND_DIR / 'device_keys'

_TEST_DATA = Path(tempfile.mkdtemp(prefix='medsecure-tests-'))
os.environ['DATABASE_URL'] = f"sqlite:///{(_TEST_DATA / 'medsecure-test.db').as_posix()}"
os.environ['DEVICE_KEY_DIR'] = str(_TEST_DATA / 'device_keys')


def _fingerprint() -> dict:
    files = [REAL_DB] + sorted(REAL_KEYS.glob('*')) if REAL_KEYS.exists() else [REAL_DB]
    return {str(p): (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in files if p.is_file()}


@pytest.fixture(scope='session', autouse=True)
def real_local_data_is_never_modified():
    before = _fingerprint()
    yield
    after = _fingerprint()
    assert after == before, 'A test created, changed or deleted the real backend database or device keys: ' + \
        ', '.join(sorted(set(before) ^ set(after) | {k for k in before.keys() & after.keys() if before[k] != after[k]}))


@pytest.fixture(autouse=True)
def fresh_login_rate_limits():
    """Login rate limits live in process memory; give every test a clean slate."""
    from app.login_throttle import throttle
    throttle.reset()
    yield
    throttle.reset()
