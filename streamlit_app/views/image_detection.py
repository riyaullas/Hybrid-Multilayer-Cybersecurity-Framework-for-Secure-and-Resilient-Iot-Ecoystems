"""Image Detection: CNN classification of 8x8 CICIoMT2024 traffic-representation images (backend model)."""
import json

import pandas as pd
import streamlit as st

import api
import ui

MAX_BYTES = 2 * 1024 * 1024
# Real images generated from the CICIoMT2024 test split by ml_image_detection/generate_images.py (not used in training).
SAMPLES = {'Attack': ui.ROOT / 'backend' / 'tests' / 'fixtures' / 'cnn_attack_sample.png',
           'Benign': ui.ROOT / 'backend' / 'tests' / 'fixtures' / 'cnn_benign_sample.png'}
REPORTS = ui.ROOT / 'ml_image_detection' / 'reports'


def classify() -> None:
    st.markdown('**Use a real test-split image**, or upload your own.')
    cols = st.columns(len(SAMPLES))
    for col, (label, path) in zip(cols, SAMPLES.items()):
        if col.button(f'Use the {label.lower()} sample', key=f'img_sample_{label}', width='stretch'):
            st.session_state['img_input'] = (f'{label.lower()}_test_sample.png', path.read_bytes(), 'image/png',
                                             f'Real CICIoMT2024 test-split image; dataset label: {label}')
            st.session_state.pop('img_result', None)
    upload = st.file_uploader('Traffic image (PNG or JPEG, under 2 MB)', type=['png', 'jpg', 'jpeg'])
    if upload is not None:
        data = upload.getvalue()
        if len(data) > MAX_BYTES:
            st.error('Image must be under 2 MB.')
            return
        mime = 'image/png' if upload.name.lower().endswith('.png') else 'image/jpeg'
        if (st.session_state.get('img_input') or ('',))[0] != upload.name:
            st.session_state['img_input'] = (upload.name, data, mime, 'Uploaded image')
            st.session_state.pop('img_result', None)
    chosen = st.session_state.get('img_input')
    if not chosen:
        return
    name, data, mime, origin = chosen
    left, right = st.columns([1, 2], gap='large')
    left.image(data, caption=f'{name} · {origin}', width=160)
    with right:
        if st.button('Classify image', type='primary'):
            st.session_state['img_result'] = ui.call(api.post, '/image-detection/predict', files={'file': (name, data, mime)})
        res = st.session_state.get('img_result')
        if res:
            st.info(f"Prediction: **{res['prediction']}** (model output score {res['confidence']:.2f}%)")
            st.bar_chart(pd.DataFrame({'model output score': res['probabilities']}), height=200, color='#36bfc6')
            extra = {k: v for k, v in res.items() if k not in ('prediction', 'confidence', 'probabilities')}
            if extra:
                st.json(extra, expanded=False)
            ui.preview_note()


def evaluation() -> None:
    report = json.loads((REPORTS / 'classification_report.json').read_text())
    acc = report['accuracy']
    macro = report['macro avg']
    ui.metric_cards([('Accuracy', f'{acc:.2%}', 'check', 'green', f"{int(macro['support']):,} held-out test images"),
                     ('Macro precision', f"{macro['precision']:.2%}", 'gauge', '', 'Attack and Benign averaged'),
                     ('Macro recall', f"{macro['recall']:.2%}", 'activity', '', 'Attack and Benign averaged'),
                     ('Macro F1', f"{macro['f1-score']:.2%}", 'shield', '', 'Attack and Benign averaged')])
    ui.html_table([{'cls': c, 'precision': f"{r['precision']:.2%}", 'recall': f"{r['recall']:.2%}", 'f1': f"{r['f1-score']:.2%}",
                    'support': f"{int(r['support']):,}"} for c, r in report.items() if c in ('Attack', 'Benign')],
                  [('cls', 'Class'), ('precision', 'Precision'), ('recall', 'Recall'), ('f1', 'F1'), ('support', 'Test images')])
    c1, c2 = st.columns(2)
    if (REPORTS / 'confusion_matrix.png').exists():
        c1.image(str(REPORTS / 'confusion_matrix.png'), caption='CNN confusion matrix (test split)', width='stretch')
    if (REPORTS / 'simulation_results_table.png').exists():
        c2.image(str(REPORTS / 'simulation_results_table.png'), caption='Simulation results table (generate_simulation_table.py)', width='stretch')
    st.caption('Stored results of ml_image_detection/train_cnn.py on its held-out test images; read from the repository.')


def render() -> None:
    ui.page_header('Image-based detection', 'Convolutional neural network on 8×8 grayscale traffic-representation images (CICIoMT2024).')
    ui.note('<b>Not device-linked.</b> Images are generated from CICIoMT2024 flows, which have no device identifiers, so results '
            'are not associated with a registered device and do not change any risk score.')
    tabs = st.tabs(['Classify an image', 'Model evaluation'])
    with tabs[0]:
        classify()
    with tabs[1]:
        evaluation()
