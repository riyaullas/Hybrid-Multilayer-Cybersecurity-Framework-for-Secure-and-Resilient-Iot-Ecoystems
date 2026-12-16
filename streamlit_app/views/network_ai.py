"""Network Traffic AI: DMP IoMT Random Forest on a device's held-out flows, and the CICIoMT2024 manual model."""
import json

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

    if st.button('Predict all held-out flows', type='primary'):
        with st.spinner('Scoring held-out flows…'):
            st.session_state['nai_batch'] = ui.call(api.post, f'/devices/{did}/traffic-prediction', json={})
    batch = st.session_state.get('nai_batch')
    fresh = bool(batch and batch['device_id'] == did)
    if not fresh:  # until run: the latest recorded run over all held-out flows
        e = ui.latest_event(did, 'Network traffic AI', require='roles')
        batch = {**e['evidence'], 'device_id': did, 'event_id': e['id']} if e else None
        if not batch:
            st.info('No held-out prediction run has been recorded for this device yet.')
    if batch and batch['device_id'] == did:
        label = 'not saved' if fresh and ui.read_only() else f"#{batch['event_id']}"
        st.markdown(ui.source_badge('dataset') + f" Event {label} · {batch['model']}", unsafe_allow_html=True)
        ui.table([{'role': r['role_label'], 'held_out_records': r['held_out_records'], 'predicted_attack': r['predicted_attack'],
                   'predicted_benign': r['predicted_benign'], 'dataset_attack': r['dataset_attack'], 'dataset_benign': r['dataset_benign'],
                   'agreement_with_labels': f"{r['agreement_with_labels']:.2%}",
                   'predicted_categories': ', '.join(f'{k}: {v}' for k, v in r['predicted_categories'].items())} for r in batch['roles'].values()])
        st.caption(batch.get('note') or 'Random Forest predictions on held-out historical dataset records; not confirmed real-world attacks.')
        if fresh:
            ui.preview_note()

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
        idx = st.selectbox('Record to predict', [i['record_index'] for i in items], key='nai_record')
        if st.button('Predict this record'):
            one = ui.call(api.post, f'/devices/{did}/traffic-prediction', json={'record_index': int(idx)})
            if one:
                verdict = 'matches' if one['correct'] else 'does not match'
                (st.success if one['predicted_label'] == 'Benign' else st.warning)(
                    f"Record {one['record_index']}: predicted **{one['predicted_category']}** ({one['predicted_label']}) — "
                    f"dataset category {one['dataset_category']}; prediction {verdict} the dataset label." +
                    ('' if ui.read_only() else f" Event #{one['event_id']}."))
                st.bar_chart(pd.DataFrame({'model output score': one['probabilities']}), height=200, color='#1d4ed8')
                st.caption('Model output scores are not calibrated probabilities. ' + one['note'])
                ui.preview_note()


MODELS = {'both': 'Both models (compare)', 'random_forest': 'Random Forest (45 features)', 'rfe_mlp': 'RFE + MLP (20 RFE-selected features)'}
MODELS_RUN = ('random_forest', 'rfe_mlp')


def manual_ai() -> None:
    ui.note('<b>Not device-linked.</b> The CICIoMT2024 model uses 45 flow features that do not exist in my_data.csv, so it '
            'cannot be associated with a registered device. Enter feature values in the units used during training.')
    for f in CICIOMT_FEATURES:
        st.session_state.setdefault(f'cic_{f}', 0.0)
    samples = json.loads((ui.ROOT / 'backend' / 'tests' / 'fixtures' / 'network_flow_samples.json').read_text())
    st.markdown('**Load a real flow from the CICIoMT2024 test split** (never used in training), or type your own values.')
    cols = st.columns(len(samples) + 1)
    for i, (label, sample) in enumerate(samples.items()):
        if cols[i].button(f'Load {label.lower()} flow', key=f'cic_load_{label}', width='stretch'):
            for f in CICIOMT_FEATURES:
                st.session_state[f'cic_{f}'] = float(sample['features'].get(f, 0.0))
            st.session_state['cic_loaded'] = f"{label}: {sample['source']}"
    if cols[-1].button('Clear', key='cic_clear', width='stretch'):
        for f in CICIOMT_FEATURES:
            st.session_state[f'cic_{f}'] = 0.0
        st.session_state.pop('cic_loaded', None)
    if st.session_state.get('cic_loaded'):
        st.caption(f"Loaded: {st.session_state['cic_loaded']} (dataset label shown for comparison; the model does not see it).")
    with st.form('cic_form'):
        cols = st.columns(5)
        values = {f: cols[i % 5].number_input(f, format='%.6f', key=f'cic_{f}') for i, f in enumerate(CICIOMT_FEATURES)}
        model = st.radio('Model', list(MODELS), format_func=MODELS.get, horizontal=True, key='cic_model')
        submitted = st.form_submit_button('Classify flow', type='primary')
    if submitted:
        st.session_state['cic_results'] = {m: ui.call(api.post, '/analysis/network-traffic', json={'sample': values, 'model': m})
                                           for m in (MODELS_RUN if model == 'both' else [model])}
    results = [r for r in (st.session_state.get('cic_results') or {}).values() if r]
    if not results:
        return
    for col, res in zip(st.columns(len(results)), results):
        with col:
            st.info(f"**{res['classification']}** · {res['model']} · {res['feature_count']} features")
            if res.get('probabilities'):
                st.bar_chart(pd.DataFrame({'model output score': res['probabilities']}), height=200, color='#36bfc6')
    if st.session_state.get('cic_loaded'):
        st.caption(f"Dataset label of the loaded flow: {st.session_state['cic_loaded'].split(':')[0]}. The two models can disagree; "
                   'their test-split results are on Model Comparison.')
    st.caption(results[0]['warning'])
    ui.preview_note()


def render_model() -> None:
    ui.page_header('Network traffic AI', 'Random Forest attack detection on registered devices\' held-out dataset flows, and a '
                   'CICIoMT2024 classifier for individual flows.')
    tabs = st.tabs(['Device-linked (DMP IoMT dataset)', 'Manual flow (CICIoMT2024 model)'])
    with tabs[0]:
        device_ai()
    with tabs[1]:
        manual_ai()


render = render_model  # the combined page (used when the views are opened on their own)
