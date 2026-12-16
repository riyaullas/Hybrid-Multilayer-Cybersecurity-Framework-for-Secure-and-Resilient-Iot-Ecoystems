"""MedSecure Sentinel — Streamlit frontend (Core Demo).

A separate presentation layer over the existing FastAPI backend. All security logic, ML models,
device registration and authentication stay in the backend; this app only calls its REST API.
Run locally:  streamlit run streamlit_app/streamlit_app.py   (BACKEND_URL points at a running API; without it the
backend is started inside this app, as on free Streamlit Community Cloud)
"""
import os
import sys
import threading

import streamlit as st

# After a push, Streamlit Community Cloud re-runs this script but keeps the modules imported by the previous version, so a
# new page could meet an old ui.py. When any of this app's own modules changed on disk since it was imported, all of them
# are imported afresh (they hold only constants; the embedded backend's state lives in the environment and Streamlit's
# resource cache, and it restarts itself when the backend code changes). Sessions run in parallel threads, so the check
# and the imports run under one process-wide lock, and nothing is reloaded unless a file actually changed.
_RELOAD_LOCK = sys.__dict__.setdefault('_medsecure_reload_lock', threading.RLock())


def _app_modules() -> list[str]:
    return [n for n in sys.modules if n in ('api', 'ui', 'views', 'embedded_backend') or n.startswith('views.')]


def _changed(name: str) -> bool:
    module = sys.modules.get(name)
    try:
        return getattr(module, '_medsecure_mtime', None) != os.stat(module.__file__).st_mtime_ns
    except (AttributeError, TypeError, OSError):
        return True


with _RELOAD_LOCK:
    if any(_changed(n) for n in _app_modules()):
        for _name in _app_modules():
            sys.modules.pop(_name, None)
    import api
    import embedded_backend
    import ui
    from views import (accounts, authentication, behaviour, communication, devices, image_detection, incidents, network_ai,
                       overview, project, research, scenarios, traffic_analysis)
    for _name in _app_modules():
        _module = sys.modules[_name]
        if getattr(_module, '__file__', None):
            _module._medsecure_mtime = os.stat(_module.__file__).st_mtime_ns

st.set_page_config(page_title='MedSecure Sentinel', page_icon=':material/shield:', layout='wide', initial_sidebar_state='expanded')
embedded_backend.ensure_backend()  # free Streamlit Community Cloud: runs the unchanged backend in this app


def login_page() -> None:
    ui.inject_css()
    st.markdown('<style>[data-testid="stSidebar"],[data-testid="stSidebarCollapsedControl"]{display:none}</style>', unsafe_allow_html=True)
    st.markdown(f'<div class="ms-brand" style="padding:0 0 10px"><div class="ms-brand-mark">{ui.icon("shield", 26)}</div><div>'
                '<b>MedSecure <span>Sentinel</span></b><small>INTELLIGENT SECURITY FOR RESILIENT IOT ECOSYSTEMS</small></div></div>',
                unsafe_allow_html=True)
    if api.public_demo() and st.button('← Back to the public demonstration'):
        st.session_state.pop('admin_login', None)
        st.rerun()
    left, right = st.columns([1.15, 0.85], gap='large', vertical_alignment='center')
    with left:
        st.markdown(
            '<div class="ms-login-copy"><div class="ms-eyebrow"><span class="ms-dot"></span>&nbsp; CYBERSECURITY RESEARCH PLATFORM</div>'
            '<h1>Protecting connected care through <em>layered intelligence.</em></h1>'
            '<p>A hybrid multilayer cybersecurity framework for secure and resilient IoT ecosystems.</p>'
            f'<div class="ms-login-points"><span>{ui.icon("check")} Cryptographic device identity</span>'
            f'<span>{ui.icon("check")} Behavioral anomaly detection</span><span>{ui.icon("check")} Explainable risk assessment</span></div></div>',
            unsafe_allow_html=True)
    with right:
        with st.form('login'):
            st.markdown('#### Welcome back')
            st.caption('Sign in to your security operations workspace.')
            username = st.text_input('Username', autocomplete='username')
            password = st.text_input('Password', type='password', autocomplete='current-password')
            submitted = st.form_submit_button('Sign in securely', type='primary', width='stretch')
            st.caption('Accounts are created by a MedSecure Sentinel administrator. Public sign-up is disabled.')
        if submitted:
            try:
                api.login(username.strip(), password)
                st.session_state.pop('admin_login', None)
                st.rerun()
            except api.ApiError as exc:
                st.error(exc.detail)
        st.caption(ui.backend_status())
    ui.footer()


# Same sections, order and names as the React frontend's sidebar.
PAGES = [
    (overview.render, 'Overview', ':material/dashboard:', 'overview'),
    (devices.render, 'Device Inventory', ':material/memory:', 'devices'),
    (authentication.render, 'Device Authentication', ':material/fingerprint:', 'authentication'),
    (behaviour.render, 'Behavioral AI Lab', ':material/monitor_heart:', 'behavioral-ai'),
    (communication.render, 'Communication Security', ':material/cell_tower:', 'communication'),
    (traffic_analysis.render, 'Network Traffic Analysis', ':material/wifi:', 'network-traffic'),
    (network_ai.render_model, 'Network Traffic AI', ':material/neurology:', 'network-ai'),
    (image_detection.render, 'Image-Based Detection', ':material/image:', 'image-detection'),
    (scenarios.render_credentials, 'Credential Monitoring', ':material/key:', 'credentials'),
    (scenarios.render_firmware, 'Firmware Integrity', ':material/verified:', 'firmware'),
    (incidents.render_risk, 'Trust & Risk Engine', ':material/speed:', 'risk'),
    (incidents.render_incidents, 'Security Incidents', ':material/e911_emergency:', 'incidents'),
    (project.render_topology, 'Network Topology', ':material/hub:', 'topology'),
    (scenarios.render_demo_lab, 'Guided Demo Lab', ':material/science:', 'demo-lab'),
    (scenarios.render_simulation_table, 'Simulation Table', ':material/table_chart:', 'simulation-table'),
    (research.render_research, 'Research Evaluation', ':material/query_stats:', 'research'),
    (research.render_comparison, 'Model Comparison', ':material/compare:', 'model-comparison'),
    (incidents.render_audit, 'Audit Logs', ':material/receipt_long:', 'audit'),
    (project.render_settings, 'Settings', ':material/settings:', 'settings'),
    (project.render_about, 'About Project', ':material/info:', 'about'),
]


def sidebar(pages: list) -> None:
    user = st.session_state.get('user') or {}
    with st.sidebar:
        ui.sidebar_brand()
        for page in pages:
            st.page_link(page)
        ui.sidebar_status()
        if ui.read_only():
            if st.button('Administrator sign-in', icon=':material/login:', width='stretch'):
                st.session_state['admin_login'] = True
                st.rerun()
        else:
            st.caption(f"Signed in as **{user.get('username', '?')}** · {user.get('role', '?')}")
            if st.button('Sign out', icon=':material/logout:', width='stretch'):
                api.logout()
                st.rerun()


if api.public_demo() and not st.session_state.get('token') and not st.session_state.get('admin_login'):
    try:
        api.start_viewer_session()
    except api.ApiError:
        pass  # backend offline: the sign-in page reports it
if st.session_state.get('admin_login') or not st.session_state.get('token'):
    st.navigation([st.Page(login_page, title='Sign in', icon=':material/lock:')], position='hidden').run()
else:
    pages = [st.Page(fn, title=title, icon=ic, url_path=path, default=(path == 'overview')) for fn, title, ic, path in PAGES]
    if ui.is_admin():
        pages.append(st.Page(accounts.render, title='User Accounts', icon=':material/group:', url_path='accounts'))
    ui.PAGE_REGISTRY.clear()
    ui.PAGE_REGISTRY.update({p.url_path: p for p in pages})
    current = st.navigation(pages, position='hidden')
    sidebar(pages)
    current.run()
    ui.footer()
