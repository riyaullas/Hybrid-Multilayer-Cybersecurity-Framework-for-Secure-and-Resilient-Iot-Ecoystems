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

# Every page in the public sidebar (module:function), in sidebar order, plus the combined views the pages are built from.
VIEWS = ['overview:render', 'devices:render', 'authentication:render', 'behaviour:render', 'communication:render',
         'network_ai:render_dataset', 'network_ai:render_model', 'image_detection:render', 'incidents:render_risk',
         'incidents:render_incidents', 'incidents:render_audit', 'network_ai:render', 'incidents:render']
WRITE_ACTIONS = {'Register device', 'Generate challenge', 'Sign challenge (simulated device)', 'Verify signature',
                 'Analyse communication', 'Run simulated scenario', 'Predict all held-out flows', 'Predict this record',
                 'Classify flow', 'Run Isolation Forest', 'Classify image', 'Save', 'Recalculate risk', 'Create account'}

SCRIPT = r'''
import json, os, sqlite3, sys
from streamlit.testing.v1 import AppTest
app_dir, admin, password, views = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].split(',')
out = {}
at = AppTest.from_file(os.path.join(app_dir, 'streamlit_app.py'), default_timeout=300).run()
out['main_exceptions'] = [e.value for e in at.exception]
out['main_inputs'] = [t.label for t in at.text_input]
out['user'] = at.session_state['user'] if 'user' in at.session_state else None
out['main_text'] = ' '.join(str(m.value) for m in list(at.markdown) + list(at.subheader) + list(at.caption))
token, user = at.session_state['token'], at.session_state['user']
db = os.environ['DATABASE_URL'].replace('sqlite:///', '')
def counts():
    with sqlite3.connect(db) as con:
        return {t: con.execute(f'select count(*) from {t}').fetchone()[0] for t in ('users', 'devices', 'events', 'incidents', 'audit_logs')}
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
    r = subprocess.run([sys.executable, '-c', SCRIPT, str(APP_DIR), 'demo_owner', password, ','.join(VIEWS)],
                       cwd=tmp, env=env, capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stderr[-4000:]
    return json.loads(r.stdout.strip().splitlines()[-1])


def test_opens_without_sign_in_as_a_read_only_viewer(public_app):
    assert public_app['main_exceptions'] == []
    assert 'Password' not in public_app['main_inputs']
    assert public_app['user'] == {'username': 'public_viewer', 'role': 'viewer'}
    assert 'Public demonstration' in public_app['main_text']


@pytest.mark.parametrize('view', VIEWS)
def test_every_section_renders_without_errors_or_write_actions(public_app, view):
    page = public_app['pages'][view]
    assert page['exceptions'] == [] and page['errors'] == [], page
    assert not set(page['buttons']) & WRITE_ACTIONS, page['buttons']
    assert page['uploaders'] == 0


def test_sections_show_real_dataset_results_recorded_at_start_up(public_app):
    pages = public_app['pages']
    assert public_app['counts']['devices'] == 2  # the two legitimate dataset devices
    assert pages['communication:render']['metrics'][0] in ('High', 'Medium', 'Low', 'Info')  # recorded dataset analysis
    assert pages['network_ai:render_dataset']['tables'] >= 3  # profile, recorded held-out run, records
    overview = pages['overview:render']['text']
    assert '84:3a:4b:0f:5b:94' in overview and 'b8:ca:3a:cf:0b:87' in overview  # the two real dataset devices
    assert 'Held-out flows' in overview  # recorded held-out predictions
    assert pages['behaviour:render']['benchmark_metrics'][:3] == ['Precision', 'Recall', 'F1']
    for view in ('authentication:render', 'image_detection:render', 'behaviour:render', 'network_ai:render_model'):
        assert 'public read-only demonstration' in pages[view]['text'], view


def test_browsing_changes_nothing_and_the_audit_view_is_redacted(public_app):
    assert public_app['counts_unchanged']
    for view in ('incidents:render', 'incidents:render_audit'):
        assert public_app['pages'][view]['audit_columns'] == ['id', 'time', 'action', 'resource', 'outcome']


def test_sidebar_lists_the_ten_sections_in_the_original_order(public_app):
    assert public_app['sidebar_links'] == ['Overview', 'Device Inventory', 'Device Authentication', 'Behavioral AI Lab',
                                           'Communication Security', 'Network Traffic Analysis', 'Network Traffic AI',
                                           'Image-Based Detection', 'Trust & Risk Engine', 'Security Incidents', 'Audit Logs']


def test_administrator_can_still_sign_in_and_sign_out_returns_to_the_public_view(public_app):
    assert 'Password' in public_app['admin_inputs']
    assert public_app['admin_user'] == {'username': 'demo_owner', 'role': 'administrator'}
    assert public_app['after_sign_out'] == {'username': 'public_viewer', 'role': 'viewer'}
