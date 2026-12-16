"""Research Evaluation and Model Comparison, laid out as the React pages (frontend/src/App.tsx: Research, ModelComparison).
Metrics come from the backend or from the stored experiment reports in the repository. Model Comparison also shows the
stored RFE + MLP and CNN results below the React page's Random Forest vs SVM sections."""
import json

import altair as alt
import pandas as pd
import streamlit as st

import api
import ui

SVM_RESULTS = ui.ROOT / 'ml_model' / 'model_comparison_results'
TABULAR = ui.ROOT / 'ml_image_detection' / 'reports' / 'tabular'
CNN_REPORTS = ui.ROOT / 'ml_image_detection' / 'reports'


def render_research() -> None:
    d = ui.call(api.get, '/research/evaluation')
    actions = ui.header_with_actions('Research evaluation', 'Measured metrics from a reproducible synthetic held-out dataset; results '
                                     'do not generalize to real deployments.', 1)
    if not d:
        return
    actions[0].download_button('Save report', json.dumps(d, indent=2), 'medsecure-research-evaluation.json', 'application/json',
                               icon=':material/download:', width='stretch', key='research_save')
    st.markdown(f'<div class="ms-note">{ui.icon("activity")}<span>Seed: {d["seed"]} · Training samples: {d["training_samples"]} · '
                f'Test samples: {d["test_samples"]} · Synthetic benchmark only.</span></div>', unsafe_allow_html=True)
    ui.metric_cards([('Precision', f"{d['precision'] * 100:.2f}%", 'gauge', '', ''),
                     ('Recall / detection rate', f"{d['recall'] * 100:.2f}%", 'activity', '', ''),
                     ('F1 score', f"{d['f1']:.4f}", 'brain', '', ''),
                     ('False positive rate', f"{d['false_positive_rate'] * 100:.2f}%", 'alert', 'amber', '')], compact=False)
    with ui.panel('Confusion matrix', 'res-cm'):
        st.markdown('<div class="ms-confusion"><div></div><div>Predicted normal</div><div>Predicted anomaly</div>'
                    f'<div>Actual normal</div><strong>{d["true_negative"]} <small>TN</small></strong>'
                    f'<strong class="fp">{d["false_positive"]} <small>FP</small></strong>'
                    f'<div>Actual anomaly</div><strong class="fn">{d["false_negative"]} <small>FN</small></strong>'
                    f'<strong>{d["true_positive"]} <small>TP</small></strong></div>', unsafe_allow_html=True)
    with ui.panel('Experimental method', 'res-method'):
        st.markdown('<ul class="ms-doc-list"><li>Isolation Forest trained on synthetic normal telemetry only.</li>'
                    '<li>Held-out normal samples are evaluated alongside separately generated anomalous samples.</li>'
                    '<li>Precision = TP / (TP + FP); recall = TP / (TP + FN); F1 = harmonic mean of precision and recall.</li>'
                    '<li>False-positive rate = FP / (FP + TN); false-negative rate = FN / (FN + TP).</li>'
                    '<li>Generated labels and patterns are simplified and do not represent validated healthcare threat distributions.</li>'
                    '</ul>', unsafe_allow_html=True)
        st.download_button('Export JSON results', json.dumps(d, indent=2), 'medsecure-research-evaluation.json', 'application/json',
                           icon=':material/download:')


def _bars(df: pd.DataFrame, models: list[str], colours: list[str], height: int = 340) -> None:
    long = df.melt('metric', models, var_name='model', value_name='value')
    st.altair_chart(alt.Chart(long).mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5).encode(
        x=alt.X('metric:N', title=None, sort=list(df['metric']), axis=alt.Axis(labelAngle=0)), xOffset='model:N',
        y=alt.Y('value:Q', title=None, scale=alt.Scale(domain=[0, 100]), axis=alt.Axis(values=[0, 20, 40, 60, 80, 100], format='~s',
                labelExpr="datum.value + '%'", gridDash=[4, 4])),
        color=alt.Color('model:N', scale=alt.Scale(domain=models, range=colours), legend=alt.Legend(orient='bottom', title=None)),
        tooltip=['model', 'metric', alt.Tooltip('value:Q', format='.2f')]).properties(height=height), width='stretch')


def render_comparison() -> None:
    rows = json.loads((SVM_RESULTS / 'random_forest_vs_svm_metrics.json').read_text())
    by = {r['Model']: r for r in rows}
    metrics = ['Accuracy', 'Precision', 'Recall', 'F1 Score']
    rf = {m: by['Random Forest'][m] * 100 for m in metrics}
    svm = {m: by['SVM'][m] * 100 for m in metrics}
    actions = ui.header_with_actions('Model comparison', 'Comparison of Random Forest and Support Vector Machine (SVM) on the same '
                                     'held-out dataset split.', 1)
    export = {'note': 'Weighted metrics from the model training experiment; synthetic dataset only.',
              'results': [{'metric': m, 'randomForest': round(rf[m], 2), 'svm': round(svm[m], 2)} for m in metrics]}
    actions[0].download_button('Export results', json.dumps(export, indent=2), 'random-forest-vs-svm-comparison.json', 'application/json',
                               icon=':material/download:', width='stretch')
    st.markdown(f'<div class="ms-note">{ui.icon("activity")}<span>Values are weighted metrics from the completed training experiment. '
                'They describe this dataset split and are not evidence of real-world clinical performance.</span></div>', unsafe_allow_html=True)
    ui.metric_cards([('Best overall model', 'Random Forest', 'shield', 'green', 'Higher on all four weighted metrics'),
                     ('Random Forest accuracy', f"{rf['Accuracy']:.2f}%", 'gauge', '', ''),
                     ('SVM accuracy', f"{svm['Accuracy']:.2f}%", 'activity', 'amber', ''),
                     ('Random Forest F1 score', f"{rf['F1 Score']:.2f}%", 'brain', 'green', '')], compact=False)
    with ui.panel('Performance comparison (%)', 'cmp-chart'):
        _bars(pd.DataFrame({'metric': metrics, 'Random Forest': [rf[m] for m in metrics], 'SVM': [svm[m] for m in metrics]}),
              ['Random Forest', 'SVM'], ['#22D3EE', '#A78BFA'])
    with ui.panel('Random Forest vs SVM comparison table', 'cmp-table'):
        ui.html_table([{'metric': m, 'rf': f'{rf[m]:.2f}%', 'svm': f'{svm[m]:.2f}%',
                        'winner': 'Random Forest' if rf[m] > svm[m] else 'SVM' if svm[m] > rf[m] else 'Tie'} for m in metrics],
                      [('metric', 'Evaluation metric'), ('rf', 'Random Forest'), ('svm', 'SVM'), ('winner', 'Higher result')])
    with ui.panel('Conclusion and research note', 'cmp-conclusion'):
        ui.result_header('Random Forest performs better on the overall weighted metrics in this experiment.',
                         f"It achieved {rf['Accuracy']:.2f}% accuracy and a {rf['F1 Score']:.2f}% weighted F1 score, compared with "
                         f"{svm['Accuracy']:.2f}% accuracy and a {svm['F1 Score']:.2f}% weighted F1 score for SVM.")
        st.markdown(f'<div class="ms-note">{ui.icon("alert")}<span>Important: the class-wise results showed that Random Forest detected '
                    'only about 12% of the Spoofing test examples, while SVM detected about 71%. Because the dataset is imbalanced, '
                    'overall weighted metrics alone do not tell the whole story. Discuss this limitation during the demo.</span></div>',
                    unsafe_allow_html=True)
        st.markdown('<ul class="ms-doc-list"><li>Both algorithms were evaluated using the same train/test split (80% training, 20% '
                    'testing; random state 42).</li><li>Precision, recall, and F1 shown here are weighted averages across the three '
                    'target classes.</li><li>Results are based on the current dataset and experiment configuration; they are not '
                    'validated real-world healthcare security results.</li></ul>', unsafe_allow_html=True)
    rfe_mlp()
    cnn()


def rfe_mlp() -> None:
    summary = json.loads((TABULAR / 'experiment_summary.json').read_text())
    models = {m['model']: m for m in summary['models']}
    metrics = [('accuracy', 'Accuracy'), ('precision_macro', 'Precision (macro)'), ('recall_macro', 'Recall (macro)'), ('f1_macro', 'F1 (macro)')]
    names = list(models)
    with ui.panel('Random Forest vs RFE + MLP (CICIoMT2024)', 'cmp-rfe'):
        ui.muted(f"{summary['dataset']} · {summary['training_samples']:,} training and {summary['testing_samples']:,} test flows · random "
                 f"state {summary['random_state']}. RFE selected {summary['rfe_selected_feature_count']} of "
                 f"{summary['original_numeric_feature_count']} features for the MLP. " + ' '.join(summary['notes']))
        _bars(pd.DataFrame({'metric': [l for _, l in metrics], **{n: [models[n][k] * 100 for k, _ in metrics] for n in names}}),
              names, ['#22D3EE', '#A78BFA'], height=280)
        ui.html_table([{'metric': l, **{n: f"{models[n][k] * 100:.2f}%" for n in names}} for k, l in metrics],
                      [('metric', 'Evaluation metric')] + [(n, n) for n in names])
        ui.muted('Both saved models from this experiment run live on Network Traffic AI, where real test-split flows can be loaded.')


def cnn() -> None:
    report = json.loads((CNN_REPORTS / 'classification_report.json').read_text())
    with ui.panel('CNN image detection (CICIoMT2024)', 'cmp-cnn'):
        ui.muted('CNN on 8×8 grayscale images generated from CICIoMT2024 flows (ml_image_detection/train_cnn.py), evaluated on its '
                 f"held-out test images. Accuracy {report['accuracy'] * 100:.2f}%.")
        ui.html_table([{'cls': c, 'precision': f"{r['precision'] * 100:.2f}%", 'recall': f"{r['recall'] * 100:.2f}%",
                        'f1': f"{r['f1-score'] * 100:.2f}%", 'support': f"{int(r['support']):,}"} for c, r in report.items() if isinstance(r, dict)],
                      [('cls', 'Class / average'), ('precision', 'Precision'), ('recall', 'Recall'), ('f1', 'F1'), ('support', 'Test images')])
        ui.muted('Results from different datasets and splits are not directly comparable with each other.')
