"""Trust & Risk Engine, Security Incidents and Audit Logs, laid out as the React pages (frontend/src/App.tsx: Risk,
Incidents, AuditPage)."""
import json

import streamlit as st

import api
import ui
from views import scenarios

STATUSES = ['Open', 'Acknowledged', 'Investigating', 'Resolved']
BANDS = [('Low', '0–24', 'Routine monitoring'), ('Medium', '25–49', 'Review evidence'), ('High', '50–74', 'Investigate promptly'),
         ('Critical', '75–100', 'Prioritize incident response')]


def render_risk() -> None:
    ui.page_header('Trust & risk engine', 'Weighted multilayer evidence aggregation with explicit coverage and unevaluated layers.')
    st.markdown(f'<div class="ms-note">{ui.icon("gauge")}<span>Prototype weights: authentication 25%, behavioral AI 20%, communication '
                '20%, credential misuse 15%, firmware integrity 20%. These are assumptions, not validated constants.</span></div>',
                unsafe_allow_html=True)
    data = ui.call(api.get, '/devices')
    if data is None:
        return
    with ui.panel('Device risk assessment', 'risk-assess'):
        c = st.columns([2, 1, 3], vertical_alignment='bottom')
        with c[0]:
            device = ui.pick_device('risk_device')
        if c[1].button('Recalculate', type='primary', icon=':material/refresh:', disabled=not device, width='stretch'):
            st.session_state['risk_result'] = ui.call(api.post, f"/risk/{device['device_id']}/recalculate")
        ui.html_table([{'name': d['name'], 'risk_score': ui.num(d['risk_score']), 'trust_score': ui.num(d['trust_score']),
                        'risk_category': d['risk_category']} for d in data['items']],
                      [('name', 'Device'), ('risk_score', 'Risk score'), ('trust_score', 'Trust score'), ('risk_category', 'Category')])
    res = st.session_state.get('risk_result')
    if res:
        scenarios.result_card({'scenario': 'risk-recalculation', 'device_id': res['device_id'], 'before': {}, 'after': res,
                               'results': [], 'risk_assessment': res})
    with ui.panel('Risk bands', 'risk-bands'):
        st.markdown('<div class="ms-band-grid">' + ''.join(f'<div class="ms-band">{ui.severity_badge(a)}<b>{b}</b><small>{c}</small></div>'
                                                             for a, b, c in BANDS) + '</div>', unsafe_allow_html=True)


def render_incidents() -> None:
    actions = ui.header_with_actions('Security incidents', 'Investigate detection events and record incident lifecycle transitions.', 1)
    actions[0].button('Refresh', icon=':material/refresh:', key='inc_refresh', width='stretch')
    f = st.columns([1, 1.4, 5], vertical_alignment='center')
    f[0].markdown('<div class="ms-muted">Filter by status</div>', unsafe_allow_html=True)
    status = f[1].selectbox('Status', ['All statuses'] + STATUSES, key='inc_status', label_visibility='collapsed')
    data = ui.call(api.get, '/incidents', params={} if status == 'All statuses' else {'status': status})
    if data is None:
        return
    items = data['items']
    with ui.panel(f'{len(items)} incidents', 'inc-table'):
        rows = [{'id': i['id'], 'created_at': ui.fmt_time(i['created_at']), 'title': i['title'], 'device_id': i['device_id'],
                 'category': i['category'], 'severity': i['severity'], 'status': ui.status_pills([i['status']])} for i in items]
        columns = [('created_at', 'Created'), ('title', 'Incident'), ('device_id', 'Device'), ('category', 'Source'),
                   ('severity', 'Severity'), ('status', 'Status')]
        if ui.read_only() or not items:
            ui.html_table(rows, columns, empty='No incidents.', html_cols=('status',))
        else:
            # React: a status select in the Actions column of every row.
            widths = [1.4, 3, 1.6, 1.4, 0.9, 1.2, 1.5]
            with st.container(key='rowtable-incidents'):
                for col, (_, label) in zip(st.columns(widths), columns + [('', 'Actions')]):
                    col.markdown(f'<div class="ms-th">{label}</div>', unsafe_allow_html=True)
                for r, inc in zip(rows, items):
                    cols = st.columns(widths)
                    for col, (k, _) in zip(cols, columns):
                        v = r[k]
                        cell = ui.severity_badge(v) if k == 'severity' else v if k == 'status' else ui.html.escape(str(v or '—'))
                        col.markdown(f'<div class="ms-td">{cell}</div>', unsafe_allow_html=True)
                    current = inc['status'] if inc['status'] in STATUSES else STATUSES[0]
                    new = cols[-1].selectbox('Update incident status', STATUSES, index=STATUSES.index(current),
                                             key=f"inc_set_{inc['id']}", label_visibility='collapsed')
                    if new != current and ui.call(api.patch, f"/incidents/{inc['id']}", json={'status': new}):
                        st.rerun()
    if ui.read_only() and items:
        ui.public_notice("Changing an incident's status")


def render_audit() -> None:
    data = ui.call(api.get, '/audit')
    actions = ui.header_with_actions('Audit logs', 'Append-oriented application records for authentication, simulations, and '
                                     'configuration changes.', 1)
    if data is None:
        return
    actions[0].download_button('Export JSON', json.dumps(data, indent=2, default=str), 'medsecure-audit-log.json', 'application/json',
                               icon=':material/download:', width='stretch')
    st.markdown(f'<div class="ms-note">{ui.icon("scroll")}<span>These records are stored in the application database but are not '
                'cryptographically immutable or tamper-proof.</span></div>', unsafe_allow_html=True)
    if data.get('redacted'):
        ui.muted('Public view: account names, sign-in records and request details are hidden.')
    rows = [{'created_at': ui.fmt_time(a['created_at']), 'actor': a.get('actor') or 'hidden', 'action': a['action'],
             'resource': a['resource'], 'severity': 'Low' if a['outcome'] == 'success' else 'High', 'outcome': a['outcome']}
            for a in data['items']]
    with ui.panel(f"{len(rows)} recent records", 'audit-table'):
        ui.html_table([{**r, 'outcome': f"<span class='ms-pill ms-sev-{r['severity'].lower()}'>{ui.html.escape(r['outcome'])}</span>"}
                       for r in rows],
                      [('created_at', 'Timestamp'), ('actor', 'Actor'), ('action', 'Action'), ('resource', 'Resource'), ('outcome', 'Outcome')],
                      empty='No audit records.', html_cols=('outcome',))


render = render_incidents
