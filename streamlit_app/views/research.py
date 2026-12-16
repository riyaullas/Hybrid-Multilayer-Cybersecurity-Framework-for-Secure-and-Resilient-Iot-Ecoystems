"""Research Evaluation and Model Comparison. All metrics are read from the backend or from the stored experiment reports in
the repository; nothing here is typed in or recomputed differently."""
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
    ui.page_header('Research evaluation', 'Measured metrics from a reproducible synthetic held-out dataset; results do not generalise to real deployments.')
    d = ui.call(api.get, '/research/evaluation')
    if not d:
        return
    ui.note(f"Seed: {d['seed']} · Training samples: {d['training_samples']} · Test samples: {d['test_samples']} · Synthetic benchmark only "
            '(Behavioral AI Isolation Forest).')
    ui.metric_cards([('Precision', f"{d['precision']:.2%}", 'gauge', '', 'TP / (TP + FP)'),
                     ('Recall / detection rate', f"{d['recall']:.2%}", 'activity', 'green', 'TP / (TP + FN)'),
                     ('F1 score', f"{d['f1']:.4f}", 'check', '', 'Harmonic mean'),
                     ('False positive rate', f"{d['false_positive_rate']:.2%}", 'alert', 'amber', 'FP / (FP + TN)')])
    left, right = st.columns(2, gap='medium')
    with left, ui.panel('Confusion matrix', 'cm'):
        ui.html_table([{'a': 'Actual normal', 'n': f"{d['true_negative']} TN", 'x': f"{d['false_positive']} FP"},
                       {'a': 'Actual anomaly', 'n': f"{d['false_negative']} FN", 'x': f"{d['true_positive']} TP"}],
                      [('a', ''), ('n', 'Predicted normal'), ('x', 'Predicted anomaly')])
    with right, ui.panel('Experimental method', 'method'):
        st.markdown('- Isolation Forest trained on synthetic normal telemetry only.\n'
                    '- Held-out normal samples are evaluated alongside separately generated anomalous samples.\n'
                    '- Precision = TP / (TP + FP); recall = TP / (TP + FN); F1 = harmonic mean of precision and recall.\n'
                    '- False-positive rate = FP / (FP + TN); false-negative rate = FN / (FN + TP).\n'
                    '- Generated labels and patterns are simplified and do not represent validated healthcare threat distributions.')
    st.download_button('Export JSON results', json.dumps(d, indent=2), 'medsecure-research-evaluation.json', 'application/json')


def _bars(df: pd.DataFrame, models: list[str], colours: list[str]) -> None:
    long = df.melt('metric', models, var_name='model', value_name='value')
    st.altair_chart(alt.Chart(long).mark_bar(cornerRadiusTopLeft=3, cornerRadiusTopRight=3).encode(
        x=alt.X('metric:N', title=None, sort=list(df['metric']), axis=alt.Axis(labelAngle=0)), xOffset='model:N',
        y=alt.Y('value:Q', title='%', scale=alt.Scale(domain=[0, 100])),
        color=alt.Color('model:N', scale=alt.Scale(domain=models, range=colours), legend=alt.Legend(orient='bottom', title=None)),
        tooltip=['model', 'metric', alt.Tooltip('value:Q', format='.2f')]).properties(height=260), width='stretch')


def rf_vs_svm() -> None:
    rows = json.loads((SVM_RESULTS / 'random_forest_vs_svm_metrics.json').read_text())
    by = {r['Model']: r for r in rows}
    metrics = ['Accuracy', 'Precision', 'Recall', 'F1 Score']
    df = pd.DataFrame({'metric': metrics, 'Random Forest': [by['Random Forest'][m] * 100 for m in metrics],
                       'SVM': [by['SVM'][m] * 100 for m in metrics]})
    ui.note('DMP IoMT dataset (my_data.csv), three target classes. Values are weighted metrics from ml_model/train_model.py on the '
            'same held-out split (80 % training, 20 % testing; random state 42). They describe this dataset split, not real-world clinical performance.')
    _bars(df, ['Random Forest', 'SVM'], ['#36bfc6', '#f2b75b'])
    ui.html_table([{'metric': m, 'rf': f"{rf:.2f}%", 'svm': f"{svm:.2f}%", 'winner': 'Random Forest' if rf > svm else 'SVM' if svm > rf else 'Tie'}
                   for m, rf, svm in zip(metrics, df['Random Forest'], df['SVM'])],
                  [('metric', 'Evaluation metric'), ('rf', 'Random Forest'), ('svm', 'SVM'), ('winner', 'Higher result')])
    st.warning('Important: the class-wise results showed that Random Forest detected only about 12% of the Spoofing test examples, '
               'while SVM detected about 71%. Because the dataset is imbalanced, overall weighted metrics alone do not tell the whole story.')
    if (SVM_RESULTS / 'random_forest_vs_svm_comparison.png').exists():
        with st.expander('Stored comparison chart'):
            st.image(str(SVM_RESULTS / 'random_forest_vs_svm_comparison.png'), width='stretch')


def rf_vs_rfe_mlp() -> None:
    summary = json.loads((TABULAR / 'experiment_summary.json').read_text())
    models = {m['model']: m for m in summary['models']}
    metrics = [('accuracy', 'Accuracy'), ('precision_macro', 'Precision (macro)'), ('recall_macro', 'Recall (macro)'), ('f1_macro', 'F1 (macro)')]
    ui.note(f"{summary['dataset']} · {summary['training_samples']:,} training and {summary['testing_samples']:,} test flows · "
            f"random state {summary['random_state']}. RFE selected <b>{summary['rfe_selected_feature_count']}</b> of "
            f"{summary['original_numeric_feature_count']} features for the MLP. " + ' '.join(summary['notes']))
    names = list(models)
    df = pd.DataFrame({'metric': [l for _, l in metrics], **{n: [models[n][k] * 100 for k, _ in metrics] for n in names}})
    _bars(df, names, ['#36bfc6', '#a5b4fc'])
    ui.html_table([{'metric': l, **{n: f"{models[n][k]:.2%}" for n in names}} for k, l in metrics],
                  [('metric', 'Evaluation metric')] + [(n, n) for n in names])
    reports = {'Random Forest': 'random_forest_metrics.json', 'RFE + MLP': 'rfe_plus_mlp_metrics.json'}
    rows = []
    for name, file in reports.items():
        rep = json.loads((TABULAR / file).read_text())['classification_report']
        rows += [{'model': name, 'cls': c, 'precision': f"{rep[c]['precision']:.2%}", 'recall': f"{rep[c]['recall']:.2%}",
                  'f1': f"{rep[c]['f1-score']:.2%}", 'support': f"{int(rep[c]['support']):,}"} for c in summary['classes']]
    st.markdown('**Per-class results**')
    ui.html_table(rows, [('model', 'Model'), ('cls', 'Class'), ('precision', 'Precision'), ('recall', 'Recall'), ('f1', 'F1'), ('support', 'Test flows')])
    c1, c2, c3 = st.columns(3)
    for col, file, caption in ((c1, 'random_forest_confusion_matrix.png', 'Random Forest confusion matrix'),
                               (c2, 'rfe_plus_mlp_confusion_matrix.png', 'RFE + MLP confusion matrix'),
                               (c3, 'precision_recall_f1_comparison.png', 'Precision / recall / F1 comparison')):
        if (TABULAR / file).exists():
            col.image(str(TABULAR / file), caption=caption, width='stretch')
    with st.expander(f"The {summary['rfe_selected_feature_count']} features selected by RFE"):
        st.write(', '.join(summary['selected_features']))
    st.caption('Both saved models from this experiment run live on Network Traffic AI → Manual flow, where real test-split flows can be loaded.')


def cnn() -> None:
    report = json.loads((CNN_REPORTS / 'classification_report.json').read_text())
    ui.note('CNN on 8×8 grayscale images generated from CICIoMT2024 flows (ml_image_detection/train_cnn.py), evaluated on its held-out test images.')
    ui.html_table([{'cls': c, 'precision': f"{r['precision']:.2%}", 'recall': f"{r['recall']:.2%}", 'f1': f"{r['f1-score']:.2%}",
                    'support': f"{int(r['support']):,}"} for c, r in report.items() if isinstance(r, dict)],
                  [('cls', 'Class / average'), ('precision', 'Precision'), ('recall', 'Recall'), ('f1', 'F1'), ('support', 'Test images')])
    st.caption(f"Accuracy: {report['accuracy']:.2%}. Try the model live on Image-Based Detection.")
    if (CNN_REPORTS / 'confusion_matrix.png').exists():
        st.image(str(CNN_REPORTS / 'confusion_matrix.png'), caption='CNN confusion matrix', width=420)


def render_comparison() -> None:
    ui.page_header('Model comparison', 'Stored results of every trained model in the project, each on its own held-out test split.')
    tabs = st.tabs(['Random Forest vs SVM (DMP IoMT)', 'Random Forest vs RFE + MLP (CICIoMT2024)', 'CNN image detection (CICIoMT2024)'])
    with tabs[0]:
        rf_vs_svm()
    with tabs[1]:
        rf_vs_rfe_mlp()
    with tabs[2]:
        cnn()
    st.caption('Results from different datasets and splits are not directly comparable with each other.')
