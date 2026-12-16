"""Scenario pages (as in the React frontend): Credential Monitoring, Firmware Integrity, Guided Demo Lab and Simulation Table.

Every scenario runs the backend's controlled simulation (POST /simulations/{scenario}). Its evidence is synthetic and is
recorded as simulated, never as observed traffic. Public visitors run them as previews: the real backend code runs, but
nothing is saved.
"""
import json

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
    """React ResultCard."""
    saved = 'Preview: nothing saved' if ui.read_only() else 'Simulated events persisted'
    ui.result_header('Simulation completed', f"Scenario: {res['scenario']} · Device {res['device_id']} · {saved}")
    b, a = res['before'], res['after']
    ui.metric_cards([('Risk before', ui.num(b.get('risk_score')), 'gauge', '', ''),
                     ('Risk after', ui.num(a.get('risk_score')), 'alert', 'red', ''),
                     ('Trust after', ui.num(a.get('trust_score')), 'shield', 'green', ''),
                     ('Risk category', a.get('risk_category') or '—', 'activity', '', '')])
    with ui.panel('Scenario evidence', f"evidence-{res['scenario']}"):
        ui.json_view(res.get('results') or [])
    with ui.panel('Risk assessment explanation', f"risk-{res['scenario']}"):
        ui.json_view(res.get('risk_assessment') or {})
    ui.preview_note()


def scenario_page(title: str, subtitle: str, scenario: str, icon: str, key: str, eyebrow: str = 'DETECTION LAYER',
                  first: bool = False) -> None:
    """React ScenarioPage: its own heading, the controlled scenario runner banner, and the result card."""
    ui.page_header(title, subtitle, eyebrow, bar=first)
    left, right = ui.feature_banner(key, icon, 'Controlled scenario runner',
                                    'Run a reproducible simulation through the backend, persist the event, and inspect evidence and '
                                    'risk impact. Events are stored as simulated, not as observed traffic.')
    with left:
        device = ui.pick_device(f'{key}_device', label='Target device')
    if right.button('Run simulation', type='primary', icon=':material/play_arrow:', key=f'{key}_run', width='stretch'):
        st.session_state[f'{key}_result'] = run(scenario, device['device_id'] if device else None)
    res = st.session_state.get(f'{key}_result')
    if res:
        result_card(res)


def render_credentials() -> None:
    scenario_page('Credential Monitoring', 'Identify repeated failed authentication and replay-like patterns.', 'credential-misuse',
                  'key', 'cred', first=True)


def render_firmware() -> None:
    ui.page_header('Firmware integrity', 'SHA-256 digest comparison and downgrade-policy simulation. Uploaded firmware is never executed.')
    st.markdown(f'<div class="ms-note">{ui.icon("lock")}<span>Hashes detect changes only when compared with a trusted expected digest. '
                'A hash alone does not establish authenticity.</span></div>', unsafe_allow_html=True)
    scenario_page('Tampered firmware simulation', 'Generate a digest mismatch event against synthetic trusted metadata.',
                  'tampered-firmware', 'file', 'fw_tamper')
    scenario_page('Rollback protection', 'Simulate an attempted version below the configured minimum policy.',
                  'firmware-downgrade', 'shield', 'fw_down')


LABELS = {'normal': 'Normal', 'invalid-signature': 'Invalid Signature', 'abnormal-behavior': 'Abnormal Behavior',
          'suspicious-communication': 'Suspicious Communication', 'credential-misuse': 'Credential Misuse',
          'tampered-firmware': 'Tampered Firmware', 'firmware-downgrade': 'Firmware Downgrade', 'combined': 'Combined Incident'}
DEMO_CSS = """<style>
.st-key-scenlist [role="radiogroup"]{gap:7px;width:100%}
.st-key-scenlist [role="radiogroup"] > div{width:100%}
.st-key-scenlist [data-testid="stRadioOption"]{display:flex;width:100%;border:1px solid #233348;border-radius:8px;
 padding:12px 14px;background:#101a29;margin:0;cursor:pointer}
.st-key-scenlist [data-testid="stRadioOption"]:hover,.st-key-scenlist [data-testid="stRadioOption"]:has(input:checked){border-color:#39858b;background:#112633}
.st-key-scenlist [data-testid="stRadioOption"] > div > div:first-child{display:none}
.st-key-scenlist [data-testid="stRadioOption"] p{font-size:11.5px;color:#8192aa;line-height:1.45;margin:0}
.st-key-scenlist [data-testid="stRadioOption"] strong{display:block;font-size:12.5px;color:#e3ebf6;margin-bottom:3px}
.st-key-scenlist [data-testid="stRadioOption"] code{font:600 12px 'Space Grotesk',sans-serif;color:#62d7dc;background:#183440;border-radius:6px;
 padding:8px 8px;margin-right:12px;float:left}
.st-key-scendetail{background:#101c2b;border:1px solid #2b4054;border-radius:10px;padding:20px!important}
.ms-scen-detail h2{font:600 20px 'Space Grotesk',sans-serif!important;margin:0 0 10px!important;padding:0!important;color:#e7edf7}
.ms-scen-detail p{font-size:12.5px;color:#92a3b9;line-height:1.6}
.ms-mini{border-top:1px solid #2b3c50;margin-top:6px;padding-top:12px;font-size:12px;color:#b5c2d4}
.ms-mini>b{display:flex;gap:7px;align-items:center;color:#73dcb5}.ms-mini p{margin:8px 0}
</style>"""


def render_demo_lab() -> None:
    """React Demo page."""
    ui.page_header('Guided demo lab', 'Execute eight reproducible security scenarios and compare their recorded risk scores.')
    st.markdown(DEMO_CSS, unsafe_allow_html=True)
    history = st.session_state.setdefault('demo_history', [])
    left, right = st.columns([1.25, 0.75], gap='medium')
    with left, st.container(key='scenlist'):
        active = st.radio('Scenario', [x[0] for x in SCENARIOS], index=7, key='demo_active', label_visibility='collapsed',
                          format_func=lambda sid: f"`{[x[0] for x in SCENARIOS].index(sid) + 1:02d}` **{BY_ID[sid][1]}** {BY_ID[sid][2]}")
    with right, st.container(key='scendetail'):
        st.markdown(f'<div class="ms-scen-detail"><div class="ms-eyebrow">SELECTED SCENARIO</div><h2>{ui.html.escape(BY_ID[active][1])}</h2>'
                    f'<p>{ui.html.escape(BY_ID[active][2])}</p></div>', unsafe_allow_html=True)
        device = ui.pick_device('demo_device', label='Target device')
        st.markdown(ui.status_pills(['Simulated', 'API executed', 'Preview, not saved' if ui.read_only() else 'Persisted evidence']),
                    unsafe_allow_html=True)
        if st.button('Execute scenario', type='primary', icon=':material/play_arrow:', key='demo_run', width='stretch'):
            res = run(active, device['device_id'] if device else None)
            if res:
                st.session_state['demo_result'] = res
                b, a = float(res['before'].get('risk_score') or 0), float(res['after'].get('risk_score') or 0)
                history.insert(0, {'scenario': active, 'name': BY_ID[active][1], 'label': LABELS[active], 'device_id': res['device_id'] or '—',
                                   'before': ui.num(b), 'after': ui.num(a), 'change': round(a - b, 2),
                                   'category': res['after'].get('risk_category') or 'Unknown'})
        res = st.session_state.get('demo_result')
        if res and res['scenario'] == active:
            b, a = res['before'], res['after']
            st.markdown(f'<div class="ms-mini"><b>{ui.icon("check-circle", 16)} Simulation completed</b>'
                        f'<p>Risk score: {ui.num(b.get("risk_score"))} → {ui.num(a.get("risk_score"))}</p>'
                        f'<p>Trust score: {ui.num(a.get("trust_score"))} · {ui.html.escape(a.get("risk_category") or "Unknown")} risk</p></div>',
                        unsafe_allow_html=True)

    with ui.panel('Simulation history', 'demo-history'):
        if st.button('Clear history', disabled=not history, key='demo_clear'):
            history.clear()
            st.rerun()
        ui.muted('Results from scenarios executed during this browser session. History clears when you refresh the page.')
        latest = history[0] if history else None
        ui.metric_cards([('Simulations completed', len(history), 'activity', '', ''),
                         ('Latest risk score', latest['after'] if latest else '—', 'gauge', '', ''),
                         ('Latest risk change', (f"{'+' if latest['change'] > 0 else ''}{ui.num(latest['change'])}" if latest else '—'),
                          'activity', '', ''),
                         ('Latest risk category', latest['category'] if latest else '—', 'shield', '', '')])
        if history:
            df = pd.DataFrame([{'run': f"{len(history) - i}. {h['label']}", 'Risk before': float(h['before']), 'Risk after': float(h['after'])}
                               for i, h in enumerate(history)][::-1])
            long = df.melt('run', ['Risk before', 'Risk after'], var_name='series', value_name='risk')
            st.altair_chart(alt.Chart(long).mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5).encode(
                x=alt.X('run:N', sort=list(df['run']), title=None, axis=alt.Axis(labelAngle=0)), xOffset='series:N',
                y=alt.Y('risk:Q', title='Risk score', scale=alt.Scale(domain=[0, 100]), axis=alt.Axis(values=[0, 20, 40, 60, 80, 100], gridDash=[4, 4])),
                color=alt.Color('series:N', scale=alt.Scale(domain=['Risk before', 'Risk after'], range=['#60A5FA', '#22D3EE']),
                                legend=alt.Legend(orient='bottom', title=None)),
                tooltip=['run', 'series', 'risk']).properties(height=300), width='stretch')
        else:
            st.markdown('<div class="ms-empty">Run a scenario to generate your first risk comparison graph and table.</div>', unsafe_allow_html=True)

    with ui.panel('Scenario comparison table', 'demo-table'):
        ui.html_table([{**h, 'change': f"<b>{'+' if h['change'] > 0 else ''}{ui.num(h['change'])}</b>"} for h in history],
                      [('name', 'Scenario'), ('device_id', 'Device ID'), ('before', 'Risk before'), ('after', 'Risk after'),
                       ('change', 'Risk change'), ('category', 'Final risk category')],
                      empty='No simulation results yet. Select a scenario and execute it first.', html_cols=('change',))
    res = st.session_state.get('demo_result')
    if res:
        result_card(res)
    with st.expander('Demonstration walkthrough: a suggested order for presenting the whole project'):
        for i, (path, text) in enumerate(WALKTHROUGH, 1):
            c1, c2 = st.columns([0.32, 0.68], vertical_alignment='center')
            with c1:
                ui.page_link(path, f'{i}. {ui.PAGE_REGISTRY[path].title}' if path in ui.PAGE_REGISTRY else None)
            c2.caption(text)


SIM_TABLE = [('normal', 'Normal device operation', 'No attack detected'),
             ('invalid-signature', 'Invalid device signature', 'Authentication should be rejected'),
             ('abnormal-behavior', 'Abnormal device behavior', 'Anomaly should be assessed'),
             ('suspicious-communication', 'Suspicious communication', 'Communication risk should be assessed'),
             ('credential-misuse', 'Credential misuse', 'Repeated authentication failures should be flagged'),
             ('tampered-firmware', 'Tampered firmware', 'Firmware integrity issue should be flagged'),
             ('firmware-downgrade', 'Firmware downgrade', 'Policy violation should be flagged'),
             ('combined', 'Combined multilayer incident', 'Combined risk assessment should be produced')]
STATUS_CLASS = {'Completed': 'low', 'Failed': 'high'}


def render_simulation_table() -> None:
    """React SimulationTable."""
    results = st.session_state.setdefault('simtable_rows', {})
    rows = [{'id': sid, 'sid': sid, 'name': name, 'expected': expected, 'status': 'Not run', 'device_id': '—', 'before': '—',
             'after': '—', 'category': '—', 'error': '', **results.get(sid, {})} for sid, name, expected in SIM_TABLE]
    actions = ui.header_with_actions('Simulation table', 'Execute a scenario through the backend and record its returned risk results. '
                                     'Unrun rows are not test results.', 1)
    export = {'note': 'Only rows marked Completed contain actual API simulation results. Expected outcomes are test expectations, '
                      'not measured results.', 'simulations': rows}
    actions[0].download_button('Export table JSON', json.dumps(export, indent=2, default=str), 'medsecure-simulation-table.json',
                               'application/json', icon=':material/download:', width='stretch')
    ui.note('<b>How to use:</b> Select Run for a scenario. The table records returned API results only after the simulation succeeds. '
            'A failed request is shown as Failed, not as a detection result. Scenario events are stored as simulated and are never '
            'counted as observed dataset traffic.')
    device = ui.pick_device('simtable_device', label='Target device for scenarios')
    with ui.panel('Simulation scenarios', 'simtable'):
        if st.button('Reset table', icon=':material/refresh:', key='simtable_reset'):
            results.clear()
            st.rerun()
        shown = [{**r, 'status': f"<span class='ms-pill ms-sev-{STATUS_CLASS.get(r['status'], 'none')}'>{r['status']}</span>"} for r in rows]
        clicked = ui.row_table('simtable', shown, [('sid', 'Scenario ID'), ('name', 'Scenario'), ('expected', 'Expected result'),
                                                   ('status', 'Execution status'), ('device_id', 'Device'), ('before', 'Risk before'),
                                                   ('after', 'Risk after'), ('category', 'Final risk category')],
                               [1.5, 1.8, 2.4, 1.1, 1.4, 0.8, 0.8, 1.1], 'Run', html_cols=('status',), action_icon=':material/play_arrow:')
        if clicked:
            res = run(clicked, device['device_id'] if device else None)
            results[clicked] = ({'status': 'Completed', 'device_id': res['device_id'] or '—', 'before': ui.num(res['before'].get('risk_score')),
                                 'after': ui.num(res['after'].get('risk_score')), 'category': res['after'].get('risk_category') or 'Unknown'}
                                if res else {'status': 'Failed', 'error': 'Simulation request failed'})
            st.rerun()
        errors = [f"{r['name']}: {r['error']}" for r in rows if r.get('error')]
        if errors:
            st.error(' · '.join(errors))
        if ui.read_only() and results:
            ui.preview_note()
    with ui.panel('Reading the results', 'simtable-reading'):
        st.markdown('<ul class="ms-doc-list"><li><b>Expected result</b> describes the intended test outcome; it is not proof that detection '
                    'succeeded.</li><li><b>Completed</b> means the backend returned a response. Review the risk values and category to '
                    'interpret the result.</li><li><b>Failed</b> means the request did not complete successfully; check that the backend is '
                    'running and the user is authenticated.</li><li>This is a synthetic academic prototype. These scenarios do not establish '
                    'real-world clinical or security effectiveness.</li></ul>', unsafe_allow_html=True)
