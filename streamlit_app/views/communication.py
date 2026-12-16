"""Communication Security, laid out as the React page (frontend/src/App.tsx, Communication and DatasetCommunication):
the dataset communication analysis panel, then the communication scenario runner."""
import streamlit as st

import api
import ui
from views import scenarios


def dataset_analysis() -> None:
    with ui.panel('Dataset communication analysis (observed records)', 'comm-dataset'):
        ui.muted("Rule-based indicators computed from the selected device's own flows in my_data.csv, using the configured jitter and "
                 "packet-loss thresholds. Dataset attack labels are not used. Results feed the risk engine's communication layer.")
        device = ui.pick_device('comm_device', only_linked=True, label='Dataset-linked device')
        if not device:
            return
        if st.button('Analyse device communication', type='primary', icon=':material/sensors:'):
            st.session_state['comm_result'] = ui.call(api.post, f"/devices/{device['device_id']}/communication-analysis")
        res = st.session_state.get('comm_result')
        if not res or res['device_id'] != device['device_id']:
            return
        risk = res.get('risk') or {}
        ui.metric_cards([('Severity', res['severity'], 'alert', '', res['rule']),
                         ('Jitter threshold', f"{ui.num(res['thresholds']['jitter_ms'])} ms", 'activity', '', 'From settings'),
                         ('Packet-loss threshold', f"{ui.num(res['thresholds']['packet_loss_pct'])}%", 'wifi', '', 'From settings'),
                         ('Risk after', ui.num(risk.get('risk_score')), 'gauge', '', risk.get('risk_category') or '')])
        rows = []
        for r in res['roles'].values():
            j, p, c = r['jitter_ms'], r['packet_loss_pct'], r['identity_conflicts']
            rows.append({'role': r['role_label'], 'flows': f"{r['flows']:,}",
                         'jitter': f"{ui.num(j['median'])} / {ui.num(j['p95'])} ({j['column']})",
                         'jitter_over': f"{j['flows_above_threshold']:,}",
                         'loss': f"{ui.num(p['median'])} / {ui.num(p['p95'])} ({p['column']})",
                         'loss_over': f"{p['flows_above_threshold']:,}",
                         'conflicts': f"{c['records']:,} from {', '.join(c['other_macs'])}" if c['records'] else 'None',
                         'indicators': '; '.join(r['indicators']) or 'None'})
        ui.html_table(rows, [('role', 'Role'), ('flows', 'Flows'), ('jitter', 'Jitter median / p95 (ms)'),
                             ('jitter_over', 'Flows over jitter threshold'), ('loss', 'Loss median / p95 (%)'),
                             ('loss_over', 'Flows over loss threshold'), ('conflicts', 'Same IP, other MAC'), ('indicators', 'Indicators')])
        u = res.get('unavailable') or {}
        ui.muted(f"Not available in the dataset: latency ({u.get('latency_ms', '—')}), reconnections ({u.get('reconnects', '—')}). "
                 'Indicators are not proof of interception.')
        st.markdown(ui.source_badge('dataset'), unsafe_allow_html=True)
        ui.preview_note()


def render() -> None:
    ui.page_header('Communication security', 'Device-level indicators from observed dataset flows, plus the controlled simulation scenario.')
    dataset_analysis()
    scenarios.scenario_page('Communication scenario simulation',
                            'Rule-based analysis of simulated latency, jitter, packet loss, and reconnection patterns.',
                            'suspicious-communication', 'wifi', 'comm_sim')
