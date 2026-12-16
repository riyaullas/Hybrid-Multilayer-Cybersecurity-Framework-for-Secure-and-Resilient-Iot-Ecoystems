"""Scenario pages (as in the React frontend): Credential Monitoring, Firmware Integrity, Guided Demo Lab and Simulation Table.

Every scenario runs the backend's controlled simulation (POST /simulations/{scenario}). Its evidence is synthetic and is
recorded as simulated, never as observed traffic. Public visitors run them as previews: the real backend code runs, but
nothing is saved.
"""
import altair as alt
import pandas as pd
import streamlit as st

import api
import ui

SCENARIOS = [
    ('normal', 'A · Normal device operation', 'Valid simulated authentication, baseline telemetry, and trusted firmware.',
     'No attack detected'),
    ('invalid-signature', 'B · Invalid device signature', 'Reject an invalid signature and create an investigation event.',
     'Authentication should be rejected'),
    ('abnormal-behavior', 'C · Abnormal device behavior', 'Run Isolation Forest against unusual synthetic telemetry.',
     'Anomaly should be assessed'),
    ('suspicious-communication', 'D · Suspicious communication', 'Generate latency, jitter, packet-loss, and reconnection indicators.',
     'Communication risk should be assessed'),
    ('credential-misuse', 'E · Credential misuse', 'Generate repeated authentication failures above the configured threshold.',
     'Repeated authentication failures should be flagged'),
    ('tampered-firmware', 'F · Tampered firmware', 'Simulate a firmware digest mismatch.', 'Firmware integrity issue should be flagged'),
    ('firmware-downgrade', 'G · Firmware downgrade', 'Check a version below the configured minimum policy.', 'Policy violation should be flagged'),
    ('combined', 'H · Combined multilayer incident', 'Generate evidence across all five security layers and consolidate an incident.',
     'Combined risk assessment should be produced'),
]
BY_ID = {s[0]: s for s in SCENARIOS}

# The order in which to present the project live; each step links to its page.
WALKTHROUGH = [
    ('overview', 'Start on the Overview: registered dataset devices, their labelled traffic, recorded events and incidents.'),
    ('devices', 'Device Inventory: the two devices come from my_data.csv; open Device trace for one device\'s full evidence.'),
    ('network-traffic', 'Network Traffic Analysis: the DMP IoMT dataset, its labelled categories and traffic features.'),
    ('network-ai', 'Network Traffic AI: Random Forest on the device\'s held-out flows, then classify a real CICIoMT2024 flow.'),
    ('image-detection', 'Image-Based Detection: the CNN classifies real test-split traffic images; show its evaluation.'),
    ('behavioral-ai', 'Behavioral AI Lab: Isolation Forest on normal and abnormal telemetry; run the benchmark.'),
    ('authentication', 'Device Authentication: valid, tampered and replayed RSA-PSS signatures.'),
    ('communication', 'Communication Security: dataset spoofing indicators, then the suspicious-communication simulation.'),
    ('credentials', 'Credential Monitoring and Firmware Integrity: the credential, tampering and downgrade scenarios.'),
    ('risk', 'Trust & Risk Engine: how the layers combine into the risk and trust scores.'),
    ('demo-lab', 'Guided Demo Lab (this page): run the combined multilayer incident and compare risk before and after.'),
    ('incidents', 'Security Incidents: the incidents and the event log, each labelled by data source.'),
    ('model-comparison', 'Research Evaluation and Model Comparison: Random Forest, SVM, RFE + MLP and CNN results.'),
    ('audit', 'Audit Logs: every security-relevant action, recorded by the application.'),
]


def run(scenario: str, device_id: str | None) -> dict | None:
    return ui.call(api.post, f'/simulations/{scenario}', json={'seed': 42, **({'device_id': device_id} if device_id else {})})


def result_card(res: dict) -> None:
    saved = 'Preview: nothing saved' if ui.read_only() else 'Simulated events recorded'
    st.success(f"Simulation completed · scenario {res['scenario']} · device {res['device_id']} · {saved}")
    b, a = res['before'], res['after']
    ui.metric_cards([('Risk before', '—' if b['risk_score'] is None else b['risk_score'], 'gauge', '', b.get('risk_category') or ''),
                     ('Risk after', a['risk_score'], 'alert', 'red', a['risk_category']),
                     ('Trust after', a['trust_score'], 'shield', 'green', 'Risk engine'),
                     ('Risk category', a['risk_category'], 'activity', '', 'After this scenario')])
    st.markdown(ui.source_badge('simulation') + ui.source_badge('risk engine'), unsafe_allow_html=True)
    left, right = st.columns(2, gap='medium')
    with left, ui.panel('Scenario evidence', f"evidence-{res['scenario']}"):
        st.json(res.get('results') or [], expanded=True)
        new = [e for e in res.get('events', []) if e.get('simulated')][:6]
        ui.html_table([{**e, 'created_at': ui.fmt_time(e['created_at'])} for e in new],
                      [('title', 'Event'), ('category', 'Layer'), ('severity', 'Severity')], empty='No events.')
    with right, ui.panel('Risk assessment explanation', f"risk-{res['scenario']}"):
        st.json(res.get('risk_assessment') or {}, expanded=False)
    ui.preview_note()


def scenario_runner(scenario: str, key: str) -> None:
    _, name, desc, expected = BY_ID[scenario]
    with ui.panel(f'Controlled scenario runner · {name[4:]}', f'runner-{key}'):
        st.caption(f'{desc} Expected result: {expected}. Events are stored as simulated, not as observed traffic.')
        device = ui.pick_device(f'{key}_device')
        if st.button('Run simulation', type='primary', key=f'{key}_run'):
            st.session_state[f'{key}_result'] = run(scenario, device['device_id'] if device else None)
    res = st.session_state.get(f'{key}_result')
    if res:
        result_card(res)


def recorded(category: str) -> None:
    data = ui.call(api.get, '/events', params={'category': category}, quiet=True) or {}
    with ui.panel(f'Recorded {category.lower()} events', f'recorded-{category}'):
        ui.html_table([{'time': ui.fmt_time(e['created_at']), 'device_id': e['device_id'], 'title': e['title'], 'severity': e['severity'],
                        'source': (e.get('evidence') or {}).get('source') or ('simulation' if e['simulated'] else 'application')}
                       for e in data.get('items', [])],
                      [('time', 'Time'), ('device_id', 'Device'), ('title', 'Event'), ('severity', 'Severity'), ('source', 'Source')],
                      empty='None recorded yet.')


def render_credentials() -> None:
    ui.page_header('Credential monitoring', 'Identify repeated failed authentication and replay-like patterns.')
    settings = ui.call(api.get, '/settings', quiet=True) or {}
    rule = settings.get('credentials') or {}
    ui.note('In-app signature rejections on <b>Device Authentication</b> are counted per device; reaching the configured '
            f"threshold (<b>{rule.get('failed_attempts', '?')}</b> failures within <b>{rule.get('window_minutes', '?')}</b> minutes) "
            'raises a credential-misuse event and incident. The scenario below simulates that pattern.')
    scenario_runner('credential-misuse', 'cred')
    recorded('Credential misuse')


def render_firmware() -> None:
    ui.page_header('Firmware integrity', 'SHA-256 digest comparison and downgrade-policy simulation. Uploaded firmware is never executed.')
    settings = ui.call(api.get, '/settings', quiet=True) or {}
    ui.note('Hashes detect changes only when compared with a trusted expected digest. A hash alone does not establish '
            f"authenticity. Minimum permitted firmware version: <b>{settings.get('minimum_firmware_version', '?')}</b>.")
    scenario_runner('tampered-firmware', 'fw_tamper')
    scenario_runner('firmware-downgrade', 'fw_down')
    recorded('Firmware integrity')


def render_demo_lab() -> None:
    ui.page_header('Guided demo lab', 'Execute eight reproducible security scenarios and compare their risk scores.')
    with ui.panel('Demonstration walkthrough', 'walkthrough'):
        st.caption('A suggested order for presenting the whole project. Each step opens the page.')
        for i, (path, text) in enumerate(WALKTHROUGH, 1):
            c1, c2 = st.columns([0.32, 0.68], vertical_alignment='center')
            with c1:
                ui.page_link(path, f'{i}. {ui.PAGE_REGISTRY[path].title}' if path in ui.PAGE_REGISTRY else None)
            c2.caption(text)
    history = st.session_state.setdefault('demo_history', [])
    left, right = st.columns([0.4, 0.6], gap='medium')
    with left, ui.panel('Scenarios', 'scenario-list'):
        active = st.radio('Scenario', [s[0] for s in SCENARIOS], format_func=lambda s: BY_ID[s][1], index=7, key='demo_active',
                          label_visibility='collapsed')
    with right, ui.panel(BY_ID[active][1], 'scenario-run'):
        st.caption(BY_ID[active][2] + f' Expected result: {BY_ID[active][3]}.')
        device = ui.pick_device('demo_device')
        if st.button('Run scenario', type='primary', key='demo_run'):
            res = run(active, device['device_id'] if device else None)
            if res:
                st.session_state['demo_result'] = res
                b, a = res['before']['risk_score'] or 0, res['after']['risk_score'] or 0
                history.insert(0, {'scenario': BY_ID[active][1], 'label': BY_ID[active][1][4:], 'device_id': res['device_id'],
                                   'before': b, 'after': a, 'change': round(a - b, 2), 'category': res['after']['risk_category']})
    res = st.session_state.get('demo_result')
    if res:
        result_card(res)
    with ui.panel('Simulation history (this browser session)', 'history'):
        if not history:
            st.caption('Run a scenario to compare its risk scores here.')
        else:
            latest = history[0]
            ui.metric_cards([('Simulations completed', len(history), 'activity', '', 'This session'),
                             ('Latest risk score', latest['after'], 'gauge', '', latest['label']),
                             ('Latest risk change', f"{latest['change']:+}", 'alert', 'red' if latest['change'] > 0 else 'green', ''),
                             ('Latest risk category', latest['category'], 'shield', '', '')])
            df = pd.DataFrame(history[::-1])
            st.altair_chart(alt.Chart(df.reset_index()).mark_bar(cornerRadiusTopLeft=4, cornerRadiusTopRight=4).encode(
                x=alt.X('index:O', title='Run', axis=alt.Axis(labelAngle=0)), y=alt.Y('after:Q', title='Risk score after'),
                color=alt.Color('label:N', title='Scenario'), tooltip=['scenario', 'device_id', 'before', 'after', 'change', 'category']
            ).properties(height=220), width='stretch')
            ui.html_table(history, [('scenario', 'Scenario'), ('device_id', 'Device ID'), ('before', 'Risk before'), ('after', 'Risk after'),
                                    ('change', 'Risk change'), ('category', 'Final risk category')])


def render_simulation_table() -> None:
    ui.page_header('Simulation table', 'Execute a scenario through the backend and record its returned risk results. Unrun rows are not test results.')
    ui.note('<b>How to use:</b> select Run for a scenario. The table records returned API results only after the simulation '
            'succeeds. A failed request is shown as Failed, not as a detection result.')
    device = ui.pick_device('simtable_device')
    rows = st.session_state.setdefault('simtable_rows', {})
    c1, c2, c3 = st.columns([0.5, 0.25, 0.25], vertical_alignment='bottom')
    pick = c1.selectbox('Scenario', [x[0] for x in SCENARIOS], format_func=lambda x: BY_ID[x][1], key='simtable_pick')
    chosen = [pick] if c2.button('Run scenario', type='primary', key='simtable_run', width='stretch') else []
    if c3.button('Run all eight', key='simtable_all', width='stretch'):
        chosen = [x[0] for x in SCENARIOS]
    for sid in chosen:
        res = run(sid, device['device_id'] if device else None)
        rows[sid] = ({'status': 'Completed' + (' (preview)' if ui.read_only() else ''), 'device_id': res['device_id'],
                      'before': res['before']['risk_score'], 'after': res['after']['risk_score'],
                      'category': res['after']['risk_category']} if res else {'status': 'Failed'})
    with ui.panel('Simulation scenarios', 'simtable'):
        ui.html_table([{'sid': sid, 'name': name[4:], 'expected': expected, **{'status': 'Not run', 'device_id': '—', 'before': '—',
                        'after': '—', 'category': '—'}, **rows.get(sid, {})} for sid, name, _, expected in SCENARIOS],
                      [('sid', 'Scenario ID'), ('name', 'Scenario'), ('expected', 'Expected result'), ('status', 'Execution status'),
                       ('device_id', 'Device'), ('before', 'Risk before'), ('after', 'Risk after'), ('category', 'Final risk category')])
    with ui.panel('Reading the results', 'reading'):
        st.markdown('- **Expected result** describes the intended test outcome; it is not proof that detection succeeded.\n'
                    '- **Completed** means the backend returned a response. Review the risk values and category to interpret it.\n'
                    '- **Failed** means the request did not complete successfully.')
    ui.preview_note()
