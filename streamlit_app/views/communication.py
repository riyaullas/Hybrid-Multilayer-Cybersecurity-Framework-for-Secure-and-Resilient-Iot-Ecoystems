"""Communication Security: dataset-derived indicators per device, plus a clearly labelled simulation."""
import streamlit as st

import api
import ui


def dataset_analysis() -> None:
    st.subheader('Dataset communication analysis')
    ui.note('Rule-based indicators computed by the backend from the selected device\'s own flows in my_data.csv '
            '(jitter, packet loss, and whether this device\'s IP address appears with a different MAC address). '
            'Dataset attack labels are <b>not</b> used by these rules. The result is recorded as a <b>dataset</b> event and updates the risk score.')
    device = ui.pick_device('comm_device', only_linked=True)
    if not device:
        return
    if st.button('Analyse communication', type='primary'):
        st.session_state['comm_result'] = ui.call(api.post, f"/devices/{device['device_id']}/communication-analysis")
    res = st.session_state.get('comm_result')
    if not res or res['device_id'] != device['device_id']:  # until run: the latest recorded analysis
        e = ui.latest_event(device['device_id'], 'Communication', require='roles')
        if not e:
            st.info('No communication analysis has been recorded for this device yet.')
            return
        st.caption(f"Latest recorded analysis ({ui.fmt_time(e['created_at'])}). Select Analyse communication to run it again.")
        res = {**e['evidence'], 'event_id': e['id'], 'device_id': device['device_id'],
               'risk': {'risk_score': device['risk_score'], 'risk_category': device['risk_category']}}
    sev = res['severity']
    m = st.columns(4)
    m[0].metric('Severity', sev)
    m[1].metric('Risk score', res['risk']['risk_score'])
    m[2].metric('Risk category', res['risk']['risk_category'])
    preview = ui.read_only() and res is st.session_state.get('comm_result')
    m[3].metric('Event', 'not saved' if preview else f"#{res['event_id']}")
    st.markdown(ui.severity_badge(sev) + ui.source_badge('dataset'), unsafe_allow_html=True)
    rows = []
    for r in res['roles'].values():
        rows.append({'role': r['role_label'], 'flows': r['flows'],
                     'median_jitter_ms': r['jitter_ms']['median'], 'p95_jitter_ms': r['jitter_ms']['p95'],
                     'flows_jitter_above_threshold': r['jitter_ms']['flows_above_threshold'],
                     'median_packet_loss_pct': r['packet_loss_pct']['median'],
                     'flows_loss_above_threshold': r['packet_loss_pct']['flows_above_threshold'],
                     'ip_seen_with_other_mac': r['identity_conflicts']['records'],
                     'other_macs': ', '.join(r['identity_conflicts']['other_macs']),
                     'indicators': '; '.join(r['indicators']) or 'none'})
    ui.table(rows)
    st.caption(f"Thresholds: jitter {res['thresholds']['jitter_ms']} ms, packet loss {res['thresholds']['packet_loss_pct']} %. "
               f"Rule: {res['rule']} Not available in the dataset: " + ', '.join(f'{k} ({v})' for k, v in res['unavailable'].items()) + '.')
    if res is st.session_state.get('comm_result'):
        ui.preview_note()
    if sev == 'High':
        st.warning('Identity conflict found: an incident "Device IP observed with another MAC address" is open for this device '
                   '(created once; repeated analyses do not duplicate it). This is consistent with spoofing, not proof of it.')


def simulation() -> None:
    st.subheader('Simulation: suspicious communication scenario')
    ui.note('<b>Simulation.</b> Injects a synthetic latency / jitter / packet-loss / reconnection pattern for the chosen device. '
            'Use it to demonstrate how the risk engine reacts; it is not observed traffic.')
    device = ui.pick_device('comm_sim_device')
    if device and st.button('Run simulated scenario'):
        res = ui.call(api.post, '/simulations/suspicious-communication', json={'device_id': device['device_id']})
        if res:
            st.markdown(ui.source_badge('simulation'), unsafe_allow_html=True)
            b, a = res['before'], res['after']
            m = st.columns(2)
            m[0].metric('Risk score', a['risk_score'], delta=None if b['risk_score'] is None else round(a['risk_score'] - b['risk_score'], 2), delta_color='inverse')
            m[1].metric('Risk category', a['risk_category'])
            st.json(res['results'][0], expanded=False)
            ui.preview_note()


def render() -> None:
    ui.page_header('Communication security', 'Man-in-the-middle and spoofing indicators from dataset flows, with a separate simulation.')
    dataset_analysis()
    st.divider()
    simulation()
