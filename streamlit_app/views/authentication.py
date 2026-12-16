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
    tabs = st.tabs(['One-click demonstration', 'Step by step', 'Recorded results'])
    with tabs[0]:
        demonstration(did)
    with tabs[2]:
        recorded(did)
    with tabs[1]:
        if ui.read_only():
            ui.public_notice('The step-by-step flow (each step is saved separately)')
            st.caption('Use the one-click demonstration: it runs the same three backend steps in one request.')
            return
        step_by_step(did)


MODES = {'valid': 'Valid signature', 'tampered': 'Tampered signature (one character changed)', 'replay': 'Replay the same signed challenge'}


def demonstration(did: str) -> None:
    st.caption('Runs the real backend steps in one go: issue a one-time challenge → the device signs it with its key (kept on '
               'the server) → the backend verifies the RSA-PSS / SHA-256 signature.')
    mode = st.radio('Scenario', list(MODES), format_func=MODES.get, horizontal=True, key='auth_demo_mode')
    if st.button('Run authentication', type='primary', key='auth_demo_run'):
        st.session_state['auth_demo'] = ui.call(api.post, f'/authentication/{did}/demonstration', json={'mode': mode})
    res = st.session_state.get('auth_demo')
    if not res or res['challenge']['payload'].find(did) < 0:
        return
    v = res['verification']
    (st.success if v['verified'] else st.error)(
        f"{'Verified' if v['verified'] else 'Rejected'} — {v['algorithm']}" +
        ('' if v['verified'] else '. The signature does not match the challenge, so an incident is opened.'))
    ui.metric_cards([('Result', v['status'], 'fingerprint', 'green' if v['verified'] else 'red', MODES[res['mode']]),
                     ('Device risk score', v['risk_score'] if v['risk_score'] is not None else '—', 'gauge', '', 'After this result'),
                     ('Risk category', v['risk_category'] or '—', 'shield', '', 'Risk engine')])
    if res.get('replay'):
        st.warning(f"Replay: the second verification of the same challenge was refused (HTTP {res['replay']['status_code']}: "
                   f"{res['replay']['detail']}). Each challenge can be used once.")
    with st.expander('Challenge payload and signature'):
        st.code(res['challenge']['payload'], language='json', wrap_lines=True)
        st.caption(f"Device key fingerprint: {res['challenge']['fingerprint']}")
        st.code(res['signature'], wrap_lines=True)
    st.markdown(ui.source_badge('application'), unsafe_allow_html=True)
    ui.preview_note()


def recorded(did: str) -> None:
    data = ui.call(api.get, '/events', params={'category': 'Authentication'}) or {}
    ui.html_table([{'time': ui.fmt_time(e['created_at']), 'severity': e['severity'], 'title': e['title'],
                    'source': (e.get('evidence') or {}).get('source') or ('simulation' if e['simulated'] else 'application')}
                   for e in data.get('items', []) if e['device_id'] == did],
                  [('time', 'Time'), ('title', 'Result'), ('severity', 'Severity'), ('source', 'Source')],
                  empty='No authentication result has been recorded for this device yet.')


def step_by_step(did: str) -> None:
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
