"""HTTP client for the MedSecure Sentinel FastAPI backend.

The Streamlit frontend holds no models, datasets, database or keys: every value it shows
comes from these API calls. The backend address comes from BACKEND_URL (Streamlit secret or
environment variable); the user's access token is kept only in the Streamlit session.
"""
from __future__ import annotations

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


def backend_url() -> str:
    url = os.getenv('BACKEND_URL', '')
    if not url:
        try:
            url = st.secrets.get('BACKEND_URL', '')
        except Exception:  # no secrets.toml present
            url = ''
    return (url or 'http://127.0.0.1:8000').rstrip('/')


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
    body = post('/auth/login', auth=False, json={'username': username, 'password': password})
    st.session_state['token'] = body['access_token']
    st.session_state['user'] = body['user']
    return body['user']


def logout() -> None:
    for key in ('token', 'user'):
        st.session_state.pop(key, None)


def health() -> dict | None:
    try:
        return request('GET', '/health', auth=False)
    except ApiError:
        return None
