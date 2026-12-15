"""Network Traffic AI: DMP IoMT Random Forest on a device's held-out flows, and the CICIoMT2024 manual model."""
import pandas as pd
import streamlit as st

import api
import ui

PAGE = 10
# Input names of the CICIoMT2024 Random Forest (same list and order as the React form); the backend validates them.
CICIOMT_FEATURES = [
    'Header_Length', 'Protocol Type', 'Duration', 'Rate', 'Srate', 'Drate', 'fin_flag_number', 'syn_flag_number',
    'rst_flag_number', 'psh_flag_number', 'ack_flag_number', 'ece_flag_number', 'cwr_flag_number', 'ack_count',
    'syn_count', 'fin_count', 'rst_count', 'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP', 'SSH', 'IRC', 'TCP', 'UDP',
    'DHCP', 'ARP', 'ICMP', 'IGMP', 'IPv', 'LLC', 'Tot sum', 'Min', 'Max', 'AVG', 'Std', 'Tot size', 'IAT', 'Number',
    'Magnitue', 'Radius', 'Covariance', 'Variance', 'Weight',
]


def device_ai() -> None:
    ui.note('Random Forest trained on my_data.csv (stratified 80/20 split, random_state 42). Only the device\'s <b>held-out test</b> '
            'flows are scored, so no training record is evaluated. Predictions on historical records are not confirmed attacks '
            'and are not added to the risk score.')
    device = ui.pick_device('nai_device', only_linked=True)
    if not device:
        return
    did = device['device_id']
    prof = ui.call(api.get, f'/devices/{did}/traffic', params={'limit': 1})
    if not prof:
        return
    ui.table([{'role': r['role_label'], 'records': r['records'], 'held_out_test_records': r['held_out_test_records'],
               'dataset_benign': r['benign_records'], 'dataset_attack': r['attack_records']} for r in prof['roles'].values()])

    if ui.read_only():  # the latest recorded run over all held-out flows
        e = ui.latest_event(did, 'Network traffic AI', require='roles')
        batch = {**e['evidence'], 'device_id': did, 'event_id': e['id']} if e else None
        if not batch:
            st.info('No held-out prediction run has been recorded for this device yet.')
    else:
        if st.button('Predict all held-out flows', type='primary'):
            with st.spinner('Scoring held-out flows…'):
                st.session_state['nai_batch'] = ui.call(api.post, f'/devices/{did}/traffic-prediction', json={})
        batch = st.session_state.get('nai_batch')
    if batch and batch['device_id'] == did:
        st.markdown(ui.source_badge('dataset') + f" Event #{batch['event_id']} · {batch['model']}", unsafe_allow_html=True)
        ui.table([{'role': r['role_label'], 'held_out_records': r['held_out_records'], 'predicted_attack': r['predicted_attack'],
                   'predicted_benign': r['predicted_benign'], 'dataset_attack': r['dataset_attack'], 'dataset_benign': r['dataset_benign'],
                   'agreement_with_labels': f"{r['agreement_with_labels']:.2%}",
                   'predicted_categories': ', '.join(f'{k}: {v}' for k, v in r['predicted_categories'].items())} for r in batch['roles'].values()])
        st.caption(batch.get('note') or 'Random Forest predictions on held-out historical dataset records; not confirmed real-world attacks.')

    st.markdown('**Held-out test records**')
    roles = list(prof['roles'])
    c1, c2 = st.columns([1, 1])
    role = c1.selectbox('Role', roles, format_func=lambda r: prof['roles'][r]['role_label'], key='nai_role')
    total = prof['roles'][role]['held_out_test_records']
    pages = max(1, -(-total // PAGE))
    page = c2.number_input(f'Page (1–{pages})', min_value=1, max_value=pages, value=1, key='nai_page')
    recs = ui.call(api.get, f'/devices/{did}/traffic', params={'role': role, 'split': 'test', 'limit': PAGE, 'offset': (page - 1) * PAGE})
    if recs and recs['records']:
        items = recs['records']['items']
        ui.table(items, ['record_index', 'split', 'SrcAddr', 'SrcMac', 'DstAddr', 'DstMac', 'Sport', 'Dport', 'TotPkts', 'TotBytes', 'Dur', 'Rate', 'attack_category'])
        if ui.read_only():
            st.caption('Predicting individual records is not available in the public read-only demonstration.')
            return
        idx = st.selectbox('Record to predict', [i['record_index'] for i in items], key='nai_record')
        if st.button('Predict this record'):
            one = ui.call(api.post, f'/devices/{did}/traffic-prediction', json={'record_index': int(idx)})
            if one:
                verdict = 'matches' if one['correct'] else 'does not match'
                (st.success if one['predicted_label'] == 'Benign' else st.warning)(
                    f"Record {one['record_index']}: predicted **{one['predicted_category']}** ({one['predicted_label']}) — "
                    f"dataset category {one['dataset_category']}; prediction {verdict} the dataset label. Event #{one['event_id']}.")
                st.bar_chart(pd.DataFrame({'model output score': one['probabilities']}), height=200, color='#1d4ed8')
                st.caption('Model output scores are not calibrated probabilities. ' + one['note'])


def manual_ai() -> None:
    ui.note('<b>Not device-linked.</b> The CICIoMT2024 model uses 45 flow features that do not exist in my_data.csv, so it '
            'cannot be associated with a registered device. Enter feature values in the units used during training.')
    if ui.read_only():
        ui.public_notice('Classifying manually entered flows')
        return
    with st.form('cic_form'):
        cols = st.columns(5)
        values = {f: cols[i % 5].number_input(f, value=0.0, format='%.6f', key=f'cic_{f}') for i, f in enumerate(CICIOMT_FEATURES)}
        submitted = st.form_submit_button('Classify flow', type='primary')
    if submitted:
        res = ui.call(api.post, '/analysis/network-traffic', json={'sample': values})
        if res:
            st.info(f"Classification: **{res['classification']}** · {res['model']} · {res['feature_count']} features")
            if res.get('probabilities'):
                top = sorted(res['probabilities'].items(), key=lambda kv: -kv[1])[:8]
                st.bar_chart(pd.DataFrame({'model output score': dict(top)}), height=220, color='#0f766e')
            st.caption(res['warning'])


def render_dataset() -> None:
    ui.page_header('Network traffic analysis', 'Random Forest attack detection on each registered device\'s held-out flows from the DMP IoMT dataset.')
    device_ai()


def render_model() -> None:
    ui.page_header('Network traffic AI', 'CICIoMT2024 Random Forest attack classifier for individual network flows.')
    manual_ai()


def render() -> None:
    ui.page_header('Network traffic AI', 'Machine-learning classification of network flows.')
    tabs = st.tabs(['Device-linked (DMP IoMT dataset)', 'Manual flow (CICIoMT2024 model)'])
    with tabs[0]:
        device_ai()
    with tabs[1]:
        manual_ai()
