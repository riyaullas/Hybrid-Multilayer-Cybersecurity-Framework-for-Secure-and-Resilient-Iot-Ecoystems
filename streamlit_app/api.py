"""HTTP client for the MedSecure Sentinel FastAPI backend.

The Streamlit frontend holds no models, datasets, database or keys: every value it shows
comes from these API calls. The backend address comes from BACKEND_URL (Streamlit secret or
environment variable); the user's access token is kept only in the Streamlit session.
"""
from __future__ import annotations

import ipaddress
import os
from typing import Any

import requests
import streamlit as st

API_PREFIX = '/api/v1'
TIMEOUT = (10, 120)  # connect, read: the first model call on a cold backend can take a while


class ApiError(Exception):
    def __init__(self, status: int, detail: str):
        super().__init__(f'{status}: {detail}')
        self.status, self.detail = status, detail


def _setting(name: str) -> str:
    """Environment variable first, then Streamlit secrets (Community Cloud)."""
    value = os.getenv(name, '')
    if not value:
        try:
            value = st.secrets.get(name, '')
        except Exception:  # no secrets.toml present
            value = ''
    return value


def backend_url() -> str:
    return (_setting('BACKEND_URL') or 'http://127.0.0.1:8000').rstrip('/')


def _end_user_ip() -> str | None:
    try:
        ip = st.context.ip_address  # None for localhost connections
        return str(ipaddress.ip_address(ip)) if isinstance(ip, str) else None
    except Exception:  # not running in a browser session, or not a valid address
        return None


def client_identity_headers() -> dict:
    """Tell the backend which end user is signing in, so its per-connection login limits apply per user.

    Every request reaches the backend from this Streamlit server, so without this all users would share one
    rate-limit bucket. The backend accepts the forwarded address only with the shared FRONTEND_PROXY_KEY.
    Streamlit's address is a best-effort value (it can be influenced by proxies), so the backend also keeps its
    account-level lockout. Nothing is sent when no key is configured or the address is unknown.
    """
    key, ip = _setting('FRONTEND_PROXY_KEY'), _end_user_ip()
    return {'X-MedSecure-Frontend-Key': key, 'X-MedSecure-Client-IP': ip} if key and ip else {}


def _session() -> requests.Session:
    if '_http' not in st.session_state:
        st.session_state['_http'] = requests.Session()
    return st.session_state['_http']


def _detail(response: requests.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        return response.text[:300] or response.reason
    detail = body.get('detail', body) if isinstance(body, dict) else body
    if isinstance(detail, list):  # FastAPI validation errors
        return '; '.join(f"{'.'.join(str(p) for p in d.get('loc', [])[1:])}: {d.get('msg')}" for d in detail)
    return str(detail)


def request(method: str, path: str, *, auth: bool = True, **kwargs) -> Any:
    headers = kwargs.pop('headers', {})
    if auth:
        token = st.session_state.get('token')
        if not token:
            raise ApiError(401, 'Not signed in')
        headers['Authorization'] = f'Bearer {token}'
    url = backend_url() + (path if path.startswith('/health') else API_PREFIX + path)
    try:
        response = _session().request(method, url, headers=headers, timeout=TIMEOUT, **kwargs)
    except requests.RequestException as exc:
        # The backend address is deployment configuration; it is never shown to users.
        raise ApiError(0, 'The MedSecure Sentinel service is offline or unreachable. Please try again shortly.')
    if response.status_code == 401 and auth:
        st.session_state.pop('token', None)  # expired or revoked: force a fresh sign-in
    if not response.ok:
        raise ApiError(response.status_code, _detail(response))
    return response.json() if response.content else None


def get(path: str, **kwargs):
    return request('GET', path, **kwargs)


def post(path: str, **kwargs):
    return request('POST', path, **kwargs)


def patch(path: str, **kwargs):
    return request('PATCH', path, **kwargs)


def login(username: str, password: str) -> dict:
    body = post('/auth/login', auth=False, json={'username': username, 'password': password}, headers=client_identity_headers())
    st.session_state['token'] = body['access_token']
    st.session_state['user'] = body['user']
    return body['user']


def public_demo() -> bool:
    """PUBLIC_DEMO: visitors browse a read-only demonstration without signing in."""
    return _setting('PUBLIC_DEMO').strip().lower() in ('1', 'true', 'yes')


def start_viewer_session() -> None:
    """Give this browser session a read-only viewer token (the backend refuses every change made with it)."""
    body = post('/auth/public-viewer', auth=False)
    st.session_state['token'] = body['access_token']
    st.session_state['user'] = body['user']


def logout() -> None:
    for key in ('token', 'user'):
        st.session_state.pop(key, None)


def health() -> dict | None:
    try:
        return request('GET', '/health', auth=False)
    except ApiError:
        return None
