"""Behavioural AI: the backend's Isolation Forest model on synthetic device telemetry (clearly labelled as simulation)."""
import streamlit as st

import api
import ui

# Centre of the model's synthetic *normal* baseline (backend/app/ml_service.py, synthetic_data). Users can change every value.
BASELINE = {'packet_rate': 40.0, 'response_ms': 35.0, 'cpu_pct': 30.0, 'memory_pct': 45.0, 'failed_requests': 0.0,
            'connection_frequency': 3.0, 'bytes_sent': 18000.0, 'session_seconds': 300.0, 'reconnections': 0.0,
            'error_frequency': 0.0}
LABELS = {'packet_rate': 'Packet rate (packets/s)', 'response_ms': 'Response time (ms)', 'cpu_pct': 'CPU (%)',
          'memory_pct': 'Memory (%)', 'failed_requests': 'Failed requests', 'connection_frequency': 'Connections per minute',
          'bytes_sent': 'Bytes sent', 'session_seconds': 'Session length (s)', 'reconnections': 'Reconnections',
          'error_frequency': 'Errors'}


def inference() -> None:
    st.subheader('Analyse device telemetry')
    presets = {'Normal baseline': BASELINE,
               'Abnormal (the Guided Demo Lab scenario C values)': {'packet_rate': 130.0, 'response_ms': 190.0, 'cpu_pct': 92.0,
                   'memory_pct': 93.0, 'failed_requests': 9.0, 'connection_frequency': 14.0, 'bytes_sent': 95000.0,
                   'session_seconds': 40.0, 'reconnections': 6.0, 'error_frequency': 8.0}}
    cols = st.columns(len(presets))
    for col, (name, values) in zip(cols, presets.items()):
        if col.button(f'Load: {name}', key=f'beh_preset_{name}', width='stretch'):
            for f, v in values.items():
                st.session_state[f'beh_{f}'] = v
    ui.note('The DMP IoMT dataset has no CPU, memory or session fields, so this model works in a <b>synthetic telemetry</b> '
            'feature space. Values are entered by you; defaults are the centre of the model\'s synthetic normal baseline. '
            'Results are recorded as <b>simulation</b> evidence.')
    device = ui.pick_device('behaviour_device', help='The result is recorded against this device and updates its risk score.')
    with st.form('behaviour'):
        cols = st.columns(5)
        for f, v in BASELINE.items():
            st.session_state.setdefault(f'beh_{f}', v)
        sample = {f: cols[i % 5].number_input(LABELS[f], min_value=0.0, key=f'beh_{f}') for i, f in enumerate(BASELINE)}
        submitted = st.form_submit_button('Run Isolation Forest', type='primary')
    if submitted:
        body = {'sample': sample, **({'device_id': device['device_id']} if device else {})}
        st.session_state['behaviour_result'] = ui.call(api.post, '/analysis/behavior', json=body)
    res = st.session_state.get('behaviour_result')
    if not res:
        return
    m = st.columns(3)
    m[0].metric('Classification', res['classification'])
    m[1].metric('Decision score', f"{res['decision_score']:.4f}", help='Below 0 means the model treats the sample as an outlier.')
    if res.get('risk'):
        m[2].metric('Device risk score', res['risk']['risk_score'])
    st.markdown(ui.severity_badge('High' if res['classification'] == 'Anomalous' else 'Info') + ui.source_badge('simulation'),
                unsafe_allow_html=True)
    if res['unusual_features']:
        st.markdown('**Features more than 2.5 standard deviations from the baseline**')
        ui.table(res['unusual_features'])
    else:
        st.caption('No feature is more than 2.5 standard deviations from the baseline.')
    st.caption(f"Model: {res['model']}")
    ui.preview_note()


def benchmark() -> None:
    st.subheader('Model benchmark')
    ui.note('Trains and tests an Isolation Forest on the project\'s synthetic telemetry generator (fixed seed). '
            'The metrics describe that generated data only, not real device traffic.')
    if st.button('Run benchmark'):
        st.session_state['behaviour_eval'] = ui.call(api.post, '/analysis/behavior/evaluate')
    res = st.session_state.get('behaviour_eval')
    if not res:
        return
    m = st.columns(4)
    m[0].metric('Precision', f"{res['precision']:.3f}")
    m[1].metric('Recall', f"{res['recall']:.3f}")
    m[2].metric('F1', f"{res['f1']:.3f}")
    m[3].metric('False positive rate', f"{res['false_positive_rate']:.3f}")
    ui.table([{'true_positive': res['true_positive'], 'false_negative': res['false_negative'],
               'true_negative': res['true_negative'], 'false_positive': res['false_positive'],
               'training_samples': res['training_samples'], 'test_samples': res['test_samples']}])
    st.caption(res['note'])


def render() -> None:
    ui.page_header('Behavioral AI Lab', 'Isolation Forest anomaly detection on device telemetry (synthetic feature space).')
    tabs = st.tabs(['Analyse telemetry', 'Model benchmark'])
    with tabs[0]:
        inference()
    with tabs[1]:
        benchmark()
