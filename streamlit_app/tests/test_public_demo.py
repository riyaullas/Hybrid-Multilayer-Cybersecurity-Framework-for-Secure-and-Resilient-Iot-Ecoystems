"""Public read-only demonstration on free Streamlit Community Cloud (PUBLIC_DEMO=true, no BACKEND_URL).

Visitors open the app without signing in, every section renders, no action that changes data is offered, browsing
leaves the database unchanged, and the administrator can still sign in.
"""
import json
import os
import secrets
import subprocess
import sys

import pytest

from conftest import APP_DIR

pytest.importorskip('fastapi', reason='backend packages are not installed in this environment (see requirements.txt)')

# Every page in the public sidebar (module:function), in sidebar order, plus the combined view the pages are built from.
VIEWS = ['overview:render', 'devices:render', 'authentication:render', 'behaviour:render', 'communication:render',
         'traffic_analysis:render', 'network_ai:render_model', 'image_detection:render', 'scenarios:render_credentials',
         'scenarios:render_firmware', 'incidents:render_risk', 'incidents:render_incidents', 'project:render_topology',
         'scenarios:render_demo_lab', 'scenarios:render_simulation_table', 'research:render_research', 'research:render_comparison',
         'incidents:render_audit', 'project:render_settings', 'project:render_about', 'incidents:render']
# Actions that change saved records: never offered to visitors (the backend refuses them too).
SAVED_WRITE_ACTIONS = {'Register device', 'Generate challenge', 'Sign challenge (simulated device)', 'Verify signature', 'Save',
                       'Create account'}
# Demonstrations visitors can run: the real backend code runs as a preview and nothing is saved.
# Each step is a button label, or key:<widget key> for buttons whose label repeats.
PREVIEWS = {
    'authentication:render': ['Run authentication'],
    'communication:render': ['Analyse communication', 'Run simulated scenario'],
    'network_ai:render_model': ['Predict all held-out flows', 'Predict this record', 'Load attack flow', 'Classify flow'],
    'image_detection:render': ['Use the attack sample', 'Classify image'],
    'behaviour:render': ['key:beh_preset_Abnormal (the Guided Demo Lab scenario C values)', 'Run Isolation Forest'],
    'incidents:render_risk': ['Recalculate risk'],
    'scenarios:render_credentials': ['Run simulation'],
    'scenarios:render_demo_lab': ['Run scenario'],
    'scenarios:render_simulation_table': ['key:simtable_run'],
}

SCRIPT = r'''
import json, os, sqlite3, sys
from streamlit.testing.v1 import AppTest
app_dir, admin, password, views, previews = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split(','), json.loads(sys.argv[5])
out = {}
# As on Streamlit Community Cloud after a push: modules from the previous version are still imported.
import types
sys.modules['ui'] = types.ModuleType('ui')
sys.modules['views.research'] = types.ModuleType('views.research')
at = AppTest.from_file(os.path.join(app_dir, 'streamlit_app.py'), default_timeout=300).run()
out['main_exceptions'] = [e.value for e in at.exception]
out['main_inputs'] = [t.label for t in at.text_input]
out['user'] = at.session_state['user'] if 'user' in at.session_state else None
out['main_text'] = ' '.join(str(m.value) for m in list(at.markdown) + list(at.subheader) + list(at.caption))
token, user = at.session_state['token'], at.session_state['user']
db = os.environ['DATABASE_URL'].replace('sqlite:///', '')
def counts():
    with sqlite3.connect(db) as con:
        c = {t: con.execute(f'select count(*) from {t}').fetchone()[0] for t in ('users', 'devices', 'events', 'incidents', 'audit_logs', 'challenges')}
        c['device_state'] = con.execute('select group_concat(device_id || risk_score || trust_score || risk_category, ";") from devices').fetchone()[0]
        return c
before = counts(); out['pages'] = {}
out['sidebar_links'] = [str(link.label) for link in at.get('page_link')]
for v in views:
    mod, fn = v.split(':')
    p = AppTest.from_string(f'import sys\nsys.path.insert(0, {app_dir!r})\nfrom views import {mod}\n{mod}.{fn}()\n', default_timeout=300)
    p.session_state['token'] = token; p.session_state['user'] = user
    p.run()
    info = {'exceptions': [e.value for e in p.exception], 'errors': [e.value for e in p.error], 'buttons': [b.label for b in p.button],
            'uploaders': len(p.get('file_uploader')), 'metrics': [str(m.value) for m in p.metric], 'tables': len(p.dataframe),
            'info': [str(i.value) for i in p.info], 'text': ' '.join(str(m.value) for m in p.markdown)}
    if v == 'behaviour:render':
        next(b for b in p.button if b.label == 'Run benchmark').click().run()
        info['benchmark_metrics'] = [m.label for m in p.metric]
    if v in ('incidents:render', 'incidents:render_audit'):
        info['audit_columns'] = list(p.dataframe[-1].value.columns)
    steps = []
    for step in previews.get(v, []):
        if step.startswith('key:'):
            p.button(key=step[4:]).click().run()
        else:
            next(b for b in p.button if b.label == step).click().run()
        steps.append({'step': step, 'exceptions': [e.value for e in p.exception], 'errors': [e.value for e in p.error]})
    if steps:
        info['previews'] = steps
        info['preview_text'] = ' '.join(str(m.value) for m in list(p.markdown) + list(p.info) + list(p.success))
    out['pages'][v] = info
out['counts_unchanged'] = counts() == before
out['counts'] = before
# Administrator access still works from the public app.
next(b for b in at.button if b.label == 'Administrator sign-in').click().run()
out['admin_inputs'] = [t.label for t in at.text_input]
at.text_input[0].input(admin); at.text_input[1].input(password)
next(b for b in at.button if b.label == 'Sign in securely').click().run()
out['admin_user'] = at.session_state['user']
next(b for b in at.button if b.label == 'Sign out').click().run()
out['after_sign_out'] = at.session_state['user']
print(json.dumps(out, default=str))
'''


@pytest.fixture(scope='module')
def public_app(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('public')
    password = secrets.token_urlsafe(18)
    env = {k: v for k, v in os.environ.items() if k not in ('BACKEND_URL', 'JWT_SECRET', 'FRONTEND_PROXY_KEY', 'DATABASE_URL',
                                                         'DEVICE_KEY_DIR', 'DEPLOYMENT_MODE', 'ADMIN_PASSWORD_RESET')}
    env.update({'MEDSECURE_DATA_DIR': str(tmp / 'data'), 'PUBLIC_DEMO': 'true',
                'BOOTSTRAP_ADMIN_USERNAME': 'demo_owner', 'BOOTSTRAP_ADMIN_PASSWORD': password})
    r = subprocess.run([sys.executable, '-c', SCRIPT, str(APP_DIR), 'demo_owner', password, ','.join(VIEWS), json.dumps(PREVIEWS)],
                       cwd=tmp, env=env, capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stderr[-4000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_opens_without_sign_in_as_a_read_only_viewer(public_app):
    assert public_app['main_exceptions'] == []
    assert 'Password' not in public_app['main_inputs']
    assert public_app['user'] == {'username': 'public_viewer', 'role': 'viewer'}
    assert 'Public demonstration' in public_app['main_text']


@pytest.mark.parametrize('view', VIEWS)
def test_every_section_renders_without_errors_or_saved_write_actions(public_app, view):
    page = public_app['pages'][view]
    assert page['exceptions'] == [] and page['errors'] == [], page
    assert not set(page['buttons']) & SAVED_WRITE_ACTIONS, page['buttons']


@pytest.mark.parametrize('view', list(PREVIEWS))
def test_visitors_can_run_demonstrations_as_previews(public_app, view):
    page = public_app['pages'][view]
    for step in page['previews']:
        assert step['exceptions'] == [] and step['errors'] == [], step
    assert 'Preview: not saved' in page['preview_text'] or 'Preview: nothing saved' in page['preview_text']


def test_sections_show_real_dataset_results_recorded_at_start_up(public_app):
    pages = public_app['pages']
    assert public_app['counts']['devices'] == 2  # the two legitimate dataset devices
    overview = pages['overview:render']['text']
    assert '84:3a:4b:0f:5b:94' in overview and 'b8:ca:3a:cf:0b:87' in overview  # the two real dataset devices
    assert 'Held-out flows' in overview  # recorded held-out predictions
    assert pages['behaviour:render']['benchmark_metrics'][:3] == ['Precision', 'Recall', 'F1']
    assert '16,318' in pages['traffic_analysis:render']['text']  # every row of datasets/my_data.csv
    comparison = pages['research:render_comparison']['text']
    assert '93.93%' in comparison and '69.30%' in comparison  # stored Random Forest vs SVM results
    assert '98.67%' in comparison and '96.09%' in comparison  # stored Random Forest vs RFE + MLP results
    assert 'RFE+MLP-CICIoMT2024' in pages['network_ai:render_model']['preview_text']  # both saved models ran


def test_browsing_and_previews_change_nothing_and_the_audit_view_is_redacted(public_app):
    assert public_app['counts_unchanged']
    for view in ('incidents:render', 'incidents:render_audit'):
        assert public_app['pages'][view]['audit_columns'] == ['id', 'time', 'action', 'resource', 'outcome']


def test_sidebar_lists_every_section_in_the_original_order(public_app):
    assert public_app['sidebar_links'] == ['Overview', 'Device Inventory', 'Device Authentication', 'Behavioral AI Lab',
                                           'Communication Security', 'Network Traffic Analysis', 'Network Traffic AI',
                                           'Image-Based Detection', 'Credential Monitoring', 'Firmware Integrity',
                                           'Trust & Risk Engine', 'Security Incidents', 'Network Topology', 'Guided Demo Lab',
                                           'Simulation Table', 'Research Evaluation', 'Model Comparison', 'Audit Logs',
                                           'Settings', 'About Project']


def test_administrator_can_still_sign_in_and_sign_out_returns_to_the_public_view(public_app):
    assert 'Password' in public_app['admin_inputs']
    assert public_app['admin_user'] == {'username': 'demo_owner', 'role': 'administrator'}
    assert public_app['after_sign_out'] == {'username': 'public_viewer', 'role': 'viewer'}
