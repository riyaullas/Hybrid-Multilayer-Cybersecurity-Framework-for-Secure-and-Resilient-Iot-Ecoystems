"""Image Detection: CNN classification of 8x8 CICIoMT2024 traffic-representation images (backend model)."""
import pandas as pd
import streamlit as st

import api
import ui

MAX_BYTES = 2 * 1024 * 1024


def render() -> None:
    ui.page_header('Image-based Traffic Detection', 'Convolutional neural network on 8×8 grayscale traffic-representation images (CICIoMT2024).')
    ui.note('<b>Not device-linked.</b> Images are generated from CICIoMT2024 flows, which have no device identifiers, so results '
            'are not associated with a registered device and do not change any risk score. PNG or JPEG, under 2 MB.')
    if ui.read_only():
        ui.public_notice('Uploading and classifying images')
        return
    upload = st.file_uploader('Traffic image', type=['png', 'jpg', 'jpeg'])
    if not upload:
        return
    data = upload.getvalue()
    if len(data) > MAX_BYTES:
        st.error('Image must be under 2 MB.')
        return
    left, right = st.columns([1, 2], gap='large')
    left.image(data, caption=upload.name, width=160)
    with right:
        if st.button('Classify image', type='primary'):
            mime = 'image/png' if upload.name.lower().endswith('.png') else 'image/jpeg'
            res = ui.call(api.post, '/image-detection/predict', files={'file': (upload.name, data, mime)})
            if res:
                st.info(f"Prediction: **{res['prediction']}** (model output score {res['confidence']:.2f}%)")
                st.bar_chart(pd.DataFrame({'model output score': res['probabilities']}), height=220, color='#6d28d9')
                extra = {k: v for k, v in res.items() if k not in ('prediction', 'confidence', 'probabilities')}
                if extra:
                    st.json(extra, expanded=False)
