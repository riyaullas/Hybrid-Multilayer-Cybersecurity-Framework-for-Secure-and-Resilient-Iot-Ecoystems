"""Device Authentication, laid out as the React page (frontend/src/App.tsx, Authentication): a challenge-response
workflow panel next to a security properties panel. Public visitors run the same backend steps in one request
(the demonstration endpoint), which saves nothing."""
import html

import streamlit as st

import api
import ui

MODES = {'valid': 'Valid signature', 'tampered': 'Tampered signature (one character changed)', 'replay': 'Replay the same signed challenge'}


def _reset(device_id: str) -> None:
    if st.session_state.get('auth_device') != device_id:
        st.session_state['auth_device'] = device_id
        for k in ('auth_challenge', 'auth_signature', 'auth_result', 'auth_demo'):
            st.session_state.pop(k, None)


def _result_box(res: dict) -> None:
    """React success-box / error-box after verification."""
    detail = f"{html.escape(res['algorithm'])} · Fingerprint {html.escape(str(res.get('fingerprint') or ''))}"
    if res.get('risk_category'):
        detail += f"<br>Device risk now {ui.num(res.get('risk_score'))} ({html.escape(res['risk_category'])})"
    ui.result_header(res['status'], detail, ok=bool(res['verified']))


def workflow(did: str) -> None:
    """Administrator / analyst: the React step-by-step flow (each step is saved)."""
    ui.muted('Choose a simulated device, generate a short-lived challenge, sign it in local demo mode, then verify the signature.')
    ch = st.session_state.get('auth_challenge')
    b = st.columns([1, 1, 2])
    if b[0].button('Generate challenge', type='primary', icon=':material/add:', width='stretch'):
        ch = ui.call(api.post, f'/authentication/{did}/challenge')
        if ch:
            st.session_state['auth_challenge'] = ch
            st.session_state.pop('auth_signature', None)
            st.session_state.pop('auth_result', None)
    if ch and b[1].button('Simulate sign', icon=':material/fingerprint:', width='stretch'):
        sig = ui.call(api.post, f'/authentication/{did}/simulate-sign', params={'nonce': ch['nonce']})
        if sig:
            st.session_state['auth_signature'] = sig['signature']
    if not ch:
        return
    st.text_area('Challenge payload', ch['payload'], height=130, disabled=True)
    ui.muted(f"Expires: {ui.fmt_time(ch['expires_at'])}")
    st.session_state.setdefault('auth_signature', '')
    st.text_area('Signature', key='auth_signature', height=100,
                 placeholder='Simulated signature appears here; you may modify it to test rejection.')
    if st.button('Verify signature', type='primary', disabled=not st.session_state.get('auth_signature')):
        st.session_state['auth_result'] = ui.call(api.post, f'/authentication/{did}/verify', params={'nonce': ch['nonce']},
                                                  json={'signature': st.session_state['auth_signature']})
    if st.session_state.get('auth_result'):
        _result_box(st.session_state['auth_result'])


def demonstration(did: str) -> None:
    """Public visitor: the same three backend steps in one request; nothing is saved."""
    ui.muted('Choose a device and a scenario. The backend issues a short-lived challenge, the device signs it with its key '
             '(kept on the server), and the backend verifies the RSA-PSS / SHA-256 signature.')
    mode = st.radio('Scenario', list(MODES), format_func=MODES.get, key='auth_demo_mode')
    if st.button('Run authentication', type='primary', icon=':material/fingerprint:', key='auth_demo_run'):
        st.session_state['auth_demo'] = ui.call(api.post, f'/authentication/{did}/demonstration', json={'mode': mode})
    res = st.session_state.get('auth_demo')
    if not res or res['challenge']['payload'].find(did) < 0:
        return
    v = res['verification']
    st.text_area('Challenge payload', res['challenge']['payload'], height=130, disabled=True)
    st.text_area('Signature', res['signature'], height=100, disabled=True)
    _result_box({**v, 'fingerprint': res['challenge']['fingerprint']})
    if res.get('replay'):
        ui.result_header('Replay rejected', f"The second verification of the same challenge was refused (HTTP {res['replay']['status_code']}: "
                         f"{html.escape(str(res['replay']['detail']))}). Each challenge can be used once.", ok=False)
    st.markdown(ui.source_badge('application'), unsafe_allow_html=True)
    ui.preview_note()


def render() -> None:
    ui.page_header('Device authentication', 'RSA-PSS with SHA-256 challenge-response verification and one-time challenge protection.')
    left, right = ui.two_col()
    with left:
        with ui.panel('Challenge-response workflow', 'auth-flow'):
            device = ui.pick_device('auth_pick', label='Device')
            if device:
                _reset(device['device_id'])
                if ui.read_only():
                    demonstration(device['device_id'])
                else:
                    workflow(device['device_id'])
    with right:
        with ui.panel('Security properties', 'auth-props'):
            ui.security_list([
                ('Cryptographically random challenge', 'Nonce is generated using secure random bytes.', True),
                ('Two-minute expiry', 'Expired challenges are rejected by the backend.', True),
                ('Replay prevention', 'Challenge is marked consumed after verification.', True),
                ('Simulation limitation', 'Demo signing uses a local private key. It does not prove physical device integrity.', False)])
