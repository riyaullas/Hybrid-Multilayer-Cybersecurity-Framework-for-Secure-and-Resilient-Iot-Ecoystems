"""MedSecure Sentinel — Streamlit frontend (Core Demo).

A separate presentation layer over the existing FastAPI backend. All security logic, ML models,
device registration and authentication stay in the backend; this app only calls its REST API.
Run locally:  streamlit run streamlit_app/streamlit_app.py   (BACKEND_URL points at a running API; without it the
backend is started inside this app, as on free Streamlit Community Cloud)
"""
import streamlit as st

import api
import embedded_backend
import ui
from views import accounts, authentication, behaviour, communication, devices, image_detection, incidents, network_ai, overview

st.set_page_config(page_title='MedSecure Sentinel', page_icon='🛡️', layout='wide', initial_sidebar_state='expanded')
embedded_backend.ensure_backend()  # free Streamlit Community Cloud: runs the unchanged backend in this app


def login_page() -> None:
    ui.page_header('MedSecure Sentinel', 'Healthcare IoT security monitoring — research prototype')
    if api.public_demo() and st.button('← Back to the public demonstration'):
        st.session_state.pop('admin_login', None)
        st.rerun()
    left, right = st.columns([1, 1.2], gap='large')
    with left:
        with st.form('login'):
            st.subheader('Sign in')
            username = st.text_input('Username', autocomplete='username')
            password = st.text_input('Password', type='password', autocomplete='current-password')
            submitted = st.form_submit_button('Sign in', type='primary', width='stretch')
        if submitted:
            try:
                api.login(username.strip(), password)
                st.session_state.pop('admin_login', None)
                st.rerun()
            except api.ApiError as exc:
                st.error(exc.detail)
        st.caption('Accounts are created by a MedSecure Sentinel administrator. Public sign-up is disabled on the hosted demo.')
    with right:
        st.markdown('#### About this demonstration')
        st.markdown(
            '- **Device identity** — devices are registered from MAC addresses in the DMP IoMT dataset (`my_data.csv`).\n'
            '- **Device authentication** — RSA-PSS challenge–response with replay protection.\n'
            '- **Communication security** — rule-based indicators from each device\'s dataset flows.\n'
            '- **Behavioural AI** — Isolation Forest on synthetic device telemetry (labelled as simulation).\n'
            '- **Network traffic AI** — Random Forest on held-out dataset flows; CICIoMT2024 manual model.\n'
            '- **Image detection** — CNN on 8×8 traffic-representation images.\n'
            '- **Incidents & audit** — every action is recorded with its data source.'
        )
        ui.note('Research prototype. Results come from historical datasets, in-app operations or clearly labelled '
                'simulations. Model outputs are predictions, not confirmed real-world attacks.')
        st.caption(ui.backend_status())


def sidebar() -> None:
    user = st.session_state.get('user') or {}
    with st.sidebar:
        st.markdown('### 🛡️ MedSecure Sentinel')
        st.caption('Healthcare IoT security · research prototype')
        if ui.read_only():
            st.markdown('**Public demonstration**  \nRead-only: browse every section; nothing can be changed.')
            if st.button('Administrator sign-in', width='stretch'):
                st.session_state['admin_login'] = True
                st.rerun()
        else:
            st.markdown(f"Signed in as **{user.get('username', '?')}**  \nRole: {user.get('role', '?')}")
            if st.button('Sign out', width='stretch'):
                api.logout()
                st.rerun()
        st.divider()
        st.caption(ui.backend_status())
        st.caption('Data shown comes only from the MedSecure Sentinel API.')


if api.public_demo() and not st.session_state.get('token') and not st.session_state.get('admin_login'):
    try:
        api.start_viewer_session()
    except api.ApiError:
        pass  # backend offline: the sign-in page reports it
if st.session_state.get('admin_login') or not st.session_state.get('token'):
    st.navigation([st.Page(login_page, title='Sign in', icon='🔐')], position='hidden').run()
else:
    sidebar()
    admin_pages = [st.Page(accounts.render, title='User Accounts', icon='👥', url_path='accounts')] if ui.is_admin() else []
    pages = {
        'Monitoring': [
            st.Page(overview.render, title='Overview', icon='📊', url_path='overview', default=True),
            st.Page(devices.render, title='Device Inventory', icon='🩺', url_path='devices'),
        ],
        'Security modules': [
            st.Page(authentication.render, title='Device Authentication', icon='🔑', url_path='authentication'),
            st.Page(communication.render, title='Communication Security', icon='📡', url_path='communication'),
            st.Page(behaviour.render, title='Behavioural AI', icon='📈', url_path='behavioural-ai'),
            st.Page(network_ai.render, title='Network Traffic AI', icon='🧠', url_path='network-ai'),
            st.Page(image_detection.render, title='Image Detection', icon='🖼️', url_path='image-detection'),
        ],
        'Response': [
            st.Page(incidents.render, title='Risk, Incidents & Audit', icon='🚨', url_path='incidents'),
        ] + admin_pages,
    }
    st.navigation(pages).run()
