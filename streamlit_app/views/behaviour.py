"""Behavioral AI Lab, laid out as the React page (frontend/src/App.tsx, Behavior): single-sample Isolation Forest
inference next to the held-out synthetic evaluation."""
import html

import streamlit as st

import api
import ui

# The React page's default sample (also the Guided Demo Lab scenario C telemetry). Every value can be changed.
DEFAULTS = {'packet_rate': 130, 'response_ms': 190, 'cpu_pct': 92, 'memory_pct': 93, 'failed_requests': 9,
            'connection_frequency': 14, 'bytes_sent': 95000, 'session_seconds': 40, 'reconnections': 6, 'error_frequency': 8}


def inference() -> None:
    device = ui.pick_device('behaviour_device', label='Attribute result to device', none_label='No device (result not linked)')
    ui.muted('Telemetry values are entered by the user in the synthetic feature space. The dataset does not contain CPU, memory '
             'or session fields, so they are not populated from dataset records.')
    cols = st.columns(2)
    sample = {}
    for i, (field, value) in enumerate(DEFAULTS.items()):
        st.session_state.setdefault(f'beh_{field}', value)
        sample[field] = cols[i % 2].number_input(field.replace('_', ' ').capitalize(), min_value=0, step=1, key=f'beh_{field}')
    if st.button('Analyze telemetry', type='primary', icon=':material/monitor_heart:'):
        body = {'sample': {k: float(v) for k, v in sample.items()}, **({'device_id': device['device_id']} if device else {})}
        st.session_state['behaviour_result'] = ui.call(api.post, '/analysis/behavior', json=body)
    res = st.session_state.get('behaviour_result')
    if not res:
        return
    st.markdown('<div class="ms-eyebrow" style="margin-top:14px">INFERENCE RESULT</div>'
                f'<h2 style="margin:0 0 8px">{ui.severity_badge(res["classification"])}</h2>', unsafe_allow_html=True)
    st.markdown(f"Decision score: **{res['decision_score']:.4f}**")
    ui.muted('This score is not a calibrated probability.')
    if res.get('device_id'):
        risk = res.get('risk') or {}
        st.markdown(f"Linked to <b>{html.escape(res['device_id'])}</b> · risk now <b>{ui.num(risk.get('risk_score'))}</b> "
                    f"({html.escape(str(risk.get('risk_category') or '—'))})", unsafe_allow_html=True)
    ui.html_table([{'feature': f['feature'], 'value': ui.num(f['value']), 'baseline_mean': ui.num(f['baseline_mean']),
                    'deviation_sigma': ui.num(f['deviation_sigma'])} for f in res.get('unusual_features') or []],
                  [('feature', 'Feature'), ('value', 'Observed'), ('baseline_mean', 'Baseline mean'), ('deviation_sigma', 'Deviation (σ)')],
                  empty='No features exceeded the transparent 2.5σ explanation threshold.')
    st.markdown(ui.source_badge('simulation'), unsafe_allow_html=True)
    ui.preview_note()


def evaluation() -> None:
    ui.muted('Reproducible generated benchmark. Not representative of real hospital traffic.')
    ev = ui.call(api.get, '/research/evaluation')
    if not ev:
        return
    ui.metric_cards([('Precision', f"{ev['precision'] * 100:.1f}%", 'gauge', '', ''),
                     ('Recall', f"{ev['recall'] * 100:.1f}%", 'activity', '', ''),
                     ('F1 score', f"{ev['f1']:.3f}", 'brain', '', ''),
                     ('Test samples', ev['test_samples'], 'cpu', '', '')])
    fnr = ev['false_negative'] / max(1, ev['false_negative'] + ev['true_positive'])
    ui.html_table([{'metric': 'True positive', 'value': ev['true_positive']}, {'metric': 'True negative', 'value': ev['true_negative']},
                   {'metric': 'False positive', 'value': ev['false_positive']}, {'metric': 'False negative', 'value': ev['false_negative']},
                   {'metric': 'False-positive rate', 'value': f"{ev['false_positive_rate']:.3f}"},
                   {'metric': 'False-negative rate', 'value': f'{fnr:.3f}'}],
                  [('metric', 'Metric'), ('value', 'Measured value')])


def render() -> None:
    ui.page_header('Behavioral AI Lab', 'Isolation Forest identifies unusual numeric patterns in synthetic device telemetry; '
                   'the score is not an attack probability.')
    left, right = ui.two_col()
    with left:
        with ui.panel('Single-sample inference', 'beh-infer'):
            inference()
    with right:
        with ui.panel('Held-out synthetic evaluation', 'beh-eval'):
            evaluation()
