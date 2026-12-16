"""Network Traffic AI, laid out as the React page (frontend/src/NetworkDetection.tsx): the device-linked Random Forest
panel, then the manual CICIoMT2024 flow form and its classification result. The RFE + MLP model is offered alongside
the Random Forest on the manual flow."""
import html
import json

import streamlit as st

import api
import ui

PAGE = 10
# Input names of the CICIoMT2024 models (same list and order as the React form); the backend validates them.
CICIOMT_FEATURES = [
    'Header_Length', 'Protocol Type', 'Duration', 'Rate', 'Srate', 'Drate', 'fin_flag_number', 'syn_flag_number',
    'rst_flag_number', 'psh_flag_number', 'ack_flag_number', 'ece_flag_number', 'cwr_flag_number', 'ack_count',
    'syn_count', 'fin_count', 'rst_count', 'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP', 'SSH', 'IRC', 'TCP', 'UDP',
    'DHCP', 'ARP', 'ICMP', 'IGMP', 'IPv', 'LLC', 'Tot sum', 'Min', 'Max', 'AVG', 'Std', 'Tot size', 'IAT', 'Number',
    'Magnitue', 'Radius', 'Covariance', 'Variance', 'Weight',
]
MODELS = {'random_forest': 'Random Forest (45 features)', 'rfe_mlp': 'RFE + MLP (20 RFE-selected features)', 'both': 'Both models (compare)'}


def device_ai() -> None:
    """React DeviceTrafficAI panel."""
    with ui.panel('Registered device traffic (dataset records)', 'nai-device'):
        ui.muted('Flows are linked to the selected device by an exact MAC-address match (SrcMac when the device sends, DstMac when it '
                 'receives) in my_data.csv. Predictions use the DMP IoMT Random Forest (ml_model/medsecure_model.joblib) and are only '
                 'made on the held-out 20% test split, so no training record is scored. The CICIoMT2024 model below cannot be used '
                 'here: my_data.csv does not contain its 45 input features.')
        device = ui.pick_device('nai_device', only_linked=True, label='Dataset-linked device')
        if not device:
            return
        did = device['device_id']
        if st.session_state.get('nai_for') != did:
            st.session_state['nai_for'] = did
            st.session_state['nai_offset'] = 0
            st.session_state.pop('nai_batch', None)
            st.session_state.pop('nai_single', None)
        if st.button('Predict all held-out flows for this device', type='primary', icon=':material/monitor_heart:'):
            with st.spinner('Predicting…'):
                st.session_state['nai_batch'] = ui.call(api.post, f'/devices/{did}/traffic-prediction', json={})
        batch = st.session_state.get('nai_batch')
        if batch:
            ui.html_table([{'role': r['role_label'], 'held': r['held_out_records'], 'pa': r['predicted_attack'], 'pb': r['predicted_benign'],
                            'la': r['dataset_attack'], 'lb': r['dataset_benign'], 'agree': f"{r['agreement_with_labels'] * 100:.2f}%"}
                           for r in batch['roles'].values()],
                          [('role', 'Role'), ('held', 'Held-out flows'), ('pa', 'Predicted attack'), ('pb', 'Predicted benign'),
                           ('la', 'Labelled attack'), ('lb', 'Labelled benign'), ('agree', 'Agreement with labels')])
            saved = 'Preview: not saved.' if ui.read_only() else f"Recorded as event #{batch['event_id']} for {batch['device_id']}."
            ui.muted(f"{html.escape(batch.get('note') or '')} {saved}")

        offset = st.session_state.get('nai_offset', 0)
        traffic = ui.call(api.get, f'/devices/{did}/traffic', params={'split': 'test', 'limit': PAGE, 'offset': offset})
        records = (traffic or {}).get('records')
        if records:
            st.markdown(f"<div class='ms-panel-head'><h3>Held-out flows · {html.escape(records['role'])} · {records['total']:,} records</h3></div>",
                        unsafe_allow_html=True)
            rows = [{'id': r['record_index'], 'record': r['record_index'], 'src': f"{r['SrcAddr']} · {r['SrcMac']}",
                     'dst': f"{r['DstAddr']} · {r['DstMac']}", 'flags': r['Flgs'], 'pkts': r['TotPkts'], 'bytes': r['TotBytes'],
                     'rate': f"{float(r['Rate']):.2f}", 'category': r['attack_category']} for r in records['items']]
            clicked = ui.row_table('nai-flows', rows, [('record', 'Record'), ('src', 'Source'), ('dst', 'Destination'), ('flags', 'Flags'),
                                                      ('pkts', 'Packets'), ('bytes', 'Bytes'), ('rate', 'Rate'), ('category', 'Dataset category')],
                                   [0.8, 2.2, 2.2, 0.8, 0.8, 0.9, 0.9, 1.4], 'Predict')
            if clicked is not None:
                st.session_state['nai_single'] = ui.call(api.post, f'/devices/{did}/traffic-prediction', json={'record_index': int(clicked)})
            nav = st.columns([1, 1, 8])
            if nav[0].button('Previous', disabled=offset == 0, key='nai_prev'):
                st.session_state['nai_offset'] = max(0, offset - PAGE)
                st.rerun()
            if nav[1].button('Next', disabled=offset + PAGE >= records['total'], key='nai_next'):
                st.session_state['nai_offset'] = offset + PAGE
                st.rerun()
        one = st.session_state.get('nai_single')
        if one:
            scores = ', '.join(f'{k} {float(v) * 100:.1f}%' for k, v in one['probabilities'].items())
            ui.note(f"<b>Record {one['record_index']}: predicted {html.escape(one['predicted_category'])} ({html.escape(one['predicted_label'])})</b>"
                    f" · dataset category {html.escape(one['dataset_category'])} · {'matches' if one['correct'] else 'does not match'} the "
                    f"dataset label.<br>Model output scores: {scores} (not calibrated probabilities).<br>{html.escape(one['note'])}")
            ui.preview_note()


def manual_ai() -> None:
    st.markdown(f'<div class="ms-note">{ui.icon("alert")}<span><b>Manual CICIoMT2024 flow (not device-linked).</b> Research prototype. '
                'Enter values from the same feature definitions and units used during training. Zero-filled defaults are placeholders, '
                'not a real traffic sample.</span></div>', unsafe_allow_html=True)
    for f in CICIOMT_FEATURES:
        st.session_state.setdefault(f'cic_{f}', 0.0)
    with ui.panel(f'Network flow features ({len(CICIOMT_FEATURES)})', 'nai-features'):
        samples = json.loads((ui.ROOT / 'backend' / 'tests' / 'fixtures' / 'network_flow_samples.json').read_text())
        ui.muted('Optionally load a real flow from the CICIoMT2024 test split (never used in training).')
        cols = st.columns([1, 1, 1, 3])
        for i, (label, sample) in enumerate(samples.items()):
            if cols[i].button(f'Load {label.lower()} flow', key=f'cic_load_{label}', width='stretch'):
                for f in CICIOMT_FEATURES:
                    st.session_state[f'cic_{f}'] = float(sample['features'].get(f, 0.0))
                st.session_state['cic_loaded'] = f"{label}: {sample['source']}"
        if cols[len(samples)].button('Clear', key='cic_clear', width='stretch'):
            for f in CICIOMT_FEATURES:
                st.session_state[f'cic_{f}'] = 0.0
            st.session_state.pop('cic_loaded', None)
        if st.session_state.get('cic_loaded'):
            ui.muted(f"Loaded: {html.escape(st.session_state['cic_loaded'])} (dataset label shown for comparison; the model does not see it).")
        cols = st.columns(2)
        values = {f: cols[i % 2].number_input(f, format='%.6f', key=f'cic_{f}') for i, f in enumerate(CICIOMT_FEATURES)}
        model = st.radio('Model', list(MODELS), index=2, format_func=MODELS.get, horizontal=True, key='cic_model')
        if st.button('Analyze network traffic', type='primary', icon=':material/monitor_heart:'):
            runs = ('random_forest', 'rfe_mlp') if model == 'both' else (model,)
            st.session_state['cic_results'] = {m: ui.call(api.post, '/analysis/network-traffic', json={'sample': values, 'model': m}) for m in runs}
    results = [r for r in (st.session_state.get('cic_results') or {}).values() if r]
    if not results:
        return
    with ui.panel('Classification result', 'nai-result'):
        for col, res in zip(st.columns(len(results)), results):
            with col:
                ok = res['classification'] == 'Benign'
                st.markdown(f'<div class="ms-note">{ui.icon("check-circle" if ok else "alert")}<span><b>Prediction: '
                            f'{html.escape(res["classification"])}</b><br>Model: {html.escape(res["model"])}<br>Features: '
                            f'{res["feature_count"]}</span></div>', unsafe_allow_html=True)
                if res.get('probabilities'):
                    st.markdown('**Model output scores**')
                    ui.setting_rows([(k, f'{float(v) * 100:.2f}%') for k, v in res['probabilities'].items()])
        ui.muted('These scores are model outputs, not calibrated probabilities of a real attack.')
        if st.session_state.get('cic_loaded'):
            ui.muted(f"Dataset label of the loaded flow: {html.escape(st.session_state['cic_loaded'].split(':')[0])}. The two models can "
                     'disagree; their test-split results are on Model Comparison.')
        ui.muted(html.escape(results[0]['warning']))
        ui.preview_note()


def render_model() -> None:
    ui.page_header('Network traffic AI', 'Classify a numeric network-flow sample using the trained Random Forest model.',
                   'MACHINE LEARNING / NETWORK SECURITY')
    device_ai()
    manual_ai()


render = render_model  # the combined page (used when the views are opened on their own)
