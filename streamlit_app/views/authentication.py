"""Device Authentication: RSA-PSS / SHA-256 challenge-response run by the backend."""
import streamlit as st

import api
import ui


def _reset(device_id: str) -> None:
    if st.session_state.get('auth_device') != device_id:
        st.session_state['auth_device'] = device_id
        for k in ('auth_challenge', 'auth_signature', 'auth_result'):
            st.session_state.pop(k, None)


def render() -> None:
    ui.page_header('Device authentication', 'RSA-PSS with SHA-256 challenge–response verification with one-time challenges (replay protection).')
    ui.note('Each registered device has an RSA key pair created at registration. In this demonstration the backend signs the '
            'challenge on the device\'s behalf with its server-side private key (development simulation of the device). '
            'Verification, replay rejection, incidents and risk updates are the real backend logic and are recorded as '
            '<b>application</b> events.')
    device = ui.pick_device('auth_pick')
    if not device:
        return
    did = device['device_id']
    if ui.read_only():
        ui.public_notice('Running the challenge–response (it uses the device\'s private key on the server)')
        data = ui.call(api.get, '/events', params={'category': 'Authentication'}) or {}
        rows = [{'time': ui.fmt_time(e['created_at']), 'severity': e['severity'], 'title': e['title'],
                 'source': (e.get('evidence') or {}).get('source') or ('simulation' if e['simulated'] else 'application')}
                for e in data.get('items', []) if e['device_id'] == did]
        st.markdown('**Recorded authentication results for this device**')
        ui.table(rows)
        return
    _reset(did)

    c1, c2, c3 = st.columns(3)
    with c1:
        st.markdown('**1 · Challenge**')
        if st.button('Generate challenge', type='primary', width='stretch'):
            ch = ui.call(api.post, f'/authentication/{did}/challenge')
            if ch:
                st.session_state['auth_challenge'] = ch
                st.session_state.pop('auth_signature', None); st.session_state.pop('auth_result', None)
    ch = st.session_state.get('auth_challenge')
    with c2:
        st.markdown('**2 · Device signs**')
        if st.button('Sign challenge (simulated device)', disabled=not ch, width='stretch'):
            sig = ui.call(api.post, f'/authentication/{did}/simulate-sign', params={'nonce': ch['nonce']})
            if sig:
                st.session_state['auth_signature'] = sig['signature']
    with c3:
        st.markdown('**3 · Verify**')
        verify = st.button('Verify signature', disabled=not (ch and st.session_state.get('auth_signature')), width='stretch')

    if ch:
        st.markdown('**Challenge payload** (expires in 2 minutes; single use)')
        st.code(ch['payload'], language='json', wrap_lines=True)
        st.caption(f"Device key fingerprint: {ch['fingerprint']}")
    if ch and st.session_state.get('auth_signature') is not None:
        st.text_area('Signature (base64). Edit it to demonstrate rejection of a tampered signature.', key='auth_signature', height=110)
    if verify:
        res = ui.call(api.post, f'/authentication/{did}/verify', params={'nonce': ch['nonce']}, json={'signature': st.session_state['auth_signature']})
        st.session_state['auth_result'] = res or {'error': True}

    res = st.session_state.get('auth_result')
    if res and not res.get('error'):
        if res['verified']:
            st.success(f"Verified — {res['algorithm']}. The challenge is now consumed.")
        else:
            st.error(f"Rejected — invalid, malformed or expired signature ({res['algorithm']}). An incident was opened.")
        m = st.columns(3)
        m[0].metric('Result', res['status'])
        m[1].metric('Device risk score', res['risk_score'] if res['risk_score'] is not None else '—')
        m[2].metric('Risk category', res['risk_category'] or '—')
        st.caption('Verify again with the same challenge to demonstrate replay rejection (HTTP 409).')
    elif res and res.get('error'):
        st.caption('A replayed or invalid challenge is rejected by the backend and recorded as a high-severity authentication event.')
