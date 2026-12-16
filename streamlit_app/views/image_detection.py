"""Image Detection: CNN classification of 8x8 CICIoMT2024 traffic-representation images (backend model)."""
import base64
import html
import json
from io import BytesIO

import streamlit as st

import api
import ui

MAX_BYTES = 2 * 1024 * 1024
# Real images generated from the CICIoMT2024 test split by ml_image_detection/generate_images.py (not used in training).
SAMPLES = {'Attack': ui.ROOT / 'backend' / 'tests' / 'fixtures' / 'cnn_attack_sample.png',
           'Benign': ui.ROOT / 'backend' / 'tests' / 'fixtures' / 'cnn_benign_sample.png'}
REPORTS = ui.ROOT / 'ml_image_detection' / 'reports'
SCORE_COLOURS = {'Attack': '#d97757', 'Benign': '#2a9d78'}  # as in the React page


def _image_size(data: bytes) -> tuple[int, int] | None:
    try:
        from PIL import Image
        with Image.open(BytesIO(data)) as image:
            return image.size
    except Exception:
        return None


def _preview(data: bytes, mime: str, caption: str) -> None:
    """The 8x8 image enlarged with sharp pixels, as in the React page (a plain enlargement blurs it)."""
    src = f'data:{mime};base64,{base64.b64encode(data).decode()}'
    st.markdown(f'<p><b>Image preview</b></p><img src="{src}" alt="Selected traffic representation" width="160" height="160" '
                f'style="image-rendering:pixelated;border:1px solid var(--line);border-radius:8px">'
                f'<p style="color:var(--muted)">{html.escape(caption)}</p>', unsafe_allow_html=True)


def _scores(probabilities: dict) -> None:
    rows = []
    for label, score in probabilities.items():
        width = max(0.0, min(100.0, float(score)))
        colour = SCORE_COLOURS.get(label, '#36bfc6')
        rows.append(f'<div class="ms-risk-row"><div><b>{html.escape(label)}</b><span>{float(score):.2f}%</span></div>'
                    f'<div class="ms-track"><div class="ms-fill" style="width:{width:.2f}%;background:{colour}"></div></div></div>')
    st.markdown(''.join(rows), unsafe_allow_html=True)


def classify() -> None:
    with ui.panel('Select a traffic image', 'img-select'):
        st.markdown('Use a real test-split image, or upload your own.')
        cols = st.columns(len(SAMPLES))
        for col, (label, path) in zip(cols, SAMPLES.items()):
            if col.button(f'Use the {label.lower()} sample', key=f'img_sample_{label}', width='stretch'):
                st.session_state['img_input'] = (f'{label.lower()}_test_sample.png', path.read_bytes(), 'image/png',
                                                 f'Real CICIoMT2024 test-split image; dataset label: {label}')
                st.session_state.pop('img_result', None)
        upload = st.file_uploader('PNG or JPEG image (8×8 pixels)', type=['png', 'jpg', 'jpeg'])
        if upload is not None:
            data = upload.getvalue()
            size = _image_size(data)
            if len(data) > MAX_BYTES:
                st.error('The image must be smaller than 2 MB.')
                return
            if size is None:
                st.error('Could not read this image.')
                return
            if size != (8, 8):
                st.error(f'Please choose a generated 8×8 traffic-representation image (this one is {size[0]}×{size[1]}).')
                return
            mime = 'image/png' if upload.name.lower().endswith('.png') else 'image/jpeg'
            if (st.session_state.get('img_input') or ('',))[0] != upload.name:
                st.session_state['img_input'] = (upload.name, data, mime, 'Uploaded image')
                st.session_state.pop('img_result', None)
        chosen = st.session_state.get('img_input')
        if not chosen:
            return
        name, data, mime, origin = chosen
        _preview(data, mime, f'{name} · 8×8 pixels · {origin}')
        if st.button('Classify image', type='primary'):
            st.session_state['img_result'] = ui.call(api.post, '/image-detection/predict', files={'file': (name, data, mime)})
    res = st.session_state.get('img_result')
    if not res:
        return
    with ui.panel('Classification result', 'img-result'):
        icon = 'check' if res['prediction'] == 'Benign' else 'alert'
        st.markdown(f'<div class="ms-note">{ui.icon(icon)}<span><b>Prediction: {html.escape(res["prediction"])}</b>'
                    f' (model output score {res["confidence"]:.2f}%)<br>Model: {html.escape(str(res.get("model", "")))}'
                    f'<br>Input size: {html.escape(str(res.get("image_size", "")))}</span></div>', unsafe_allow_html=True)
        st.markdown('**Model output scores**')
        _scores(res['probabilities'])
        st.caption(f"Top-class confidence: {res['confidence']:.2f}%.")
        if res.get('note'):
            st.caption(res['note'])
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
    ui.note('This experimental CNN expects an 8×8 grayscale traffic image. It does not classify arbitrary photographs. '
            'Results are research predictions, not proof of a real cyberattack.')
    tabs = st.tabs(['Classify an image', 'Model evaluation'])
    with tabs[0]:
        classify()
    with tabs[1]:
        evaluation()
