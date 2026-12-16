"""Incidents & Audit: incident workflow, the event log with data sources, and the audit trail."""
import streamlit as st

import api
import ui

STATUSES = ['Open', 'Acknowledged', 'Investigating', 'Resolved']


def incidents() -> None:
    status = st.selectbox('Status filter', ['All'] + STATUSES, key='inc_status')
    data = ui.call(api.get, '/incidents', params={} if status == 'All' else {'status': status})
    if not data:
        return
    items = data['items']
    ui.table([{'id': i['id'], 'created': ui.fmt_time(i['created_at']), 'severity': i['severity'], 'category': i['category'],
               'device_id': i['device_id'], 'title': i['title'], 'status': i['status'], 'assigned_to': i['assigned_to'],
               'source': (i.get('evidence') or {}).get('source') or ''} for i in items])
    if not items:
        return
    if ui.read_only():
        by_id = {f"#{i['id']} · {i['title']} ({i['status']})": i for i in items}
        inc = by_id[st.selectbox('Incident', list(by_id), key='inc_view')]
        ui.html_table([{'k': k, 'v': v} for k, v in (('Severity', inc['severity']), ('Category', inc['category']),
                                                     ('Device', inc['device_id']), ('Status', inc['status']),
                                                     ('Description', inc.get('description')))], [('k', 'Field'), ('v', 'Value')])
        with st.expander('Evidence'):
            st.json(inc['evidence'] or {}, expanded=True)
        ui.public_notice('Changing an incident\'s status')
        return
    st.markdown('**Update an incident**')
    by_id = {f"#{i['id']} · {i['title']} ({i['status']})": i for i in items}
    with st.form('inc_update'):
        inc = by_id[st.selectbox('Incident', list(by_id))]
        c1, c2 = st.columns(2)
        new_status = c1.selectbox('New status', STATUSES, index=STATUSES.index(inc['status']) if inc['status'] in STATUSES else 0)
        assigned = c2.text_input('Assigned to', value=inc['assigned_to'] or '', max_chars=80)
        notes = st.text_area('Resolution notes', value=inc['resolution_notes'] or '', max_chars=2000)
        if st.form_submit_button('Save', type='primary'):
            body = {'status': new_status, 'assigned_to': assigned or None, 'resolution_notes': notes or None}
            if ui.call(api.patch, f"/incidents/{inc['id']}", json=body):
                st.success(f"Incident #{inc['id']} updated. The change is recorded in the audit trail.")
    with st.expander('Evidence of the selected incident'):
        st.json(inc['evidence'] or {}, expanded=False)


def events() -> None:
    data = ui.call(api.get, '/events')
    if not data:
        return
    ui.provenance_legend()
    ui.table([{'id': e['id'], 'time': ui.fmt_time(e['created_at']),
               'source': (e.get('evidence') or {}).get('source') or ('simulation' if e['simulated'] else 'application'),
               'simulated': e['simulated'], 'severity': e['severity'], 'category': e['category'], 'device_id': e['device_id'],
               'title': e['title']} for e in data['items']])
    st.caption('Latest 500 events.')


def audit() -> None:
    data = ui.call(api.get, '/audit')
    if not data:
        return
    if data.get('redacted'):
        st.caption('Public view: account names, sign-in records and request details are hidden.')
        ui.table([{'id': a['id'], 'time': ui.fmt_time(a['created_at']), 'action': a['action'], 'resource': a['resource'],
                   'outcome': a['outcome']} for a in data['items']])
    else:
        ui.table([{'id': a['id'], 'time': ui.fmt_time(a['created_at']), 'actor': a['actor'], 'action': a['action'],
                   'resource': a['resource'], 'outcome': a['outcome']} for a in data['items']])
    st.caption('Latest 500 audit entries. Stored in the application database; not cryptographically tamper-proof.')


def risk_assessment() -> None:
    ui.note('The backend risk engine combines the latest evidence from each security layer (authentication, behaviour, '
            'communication, credentials, firmware) using the configured weights. It is a research score, not a calibrated '
            'probability of compromise.')
    device = ui.pick_device('risk_device')
    if not device:
        return
    if st.button('Recalculate risk', type='primary'):
        st.session_state['risk_result'] = ui.call(api.post, f"/risk/{device['device_id']}/recalculate")
    res = st.session_state.get('risk_result')
    fresh = bool(res and res['device_id'] == device['device_id'])
    if not fresh:  # until recalculated: the stored result of the latest calculation
        e = ui.latest_event(device['device_id'], 'Risk assessment', require='scores')
        if not e:
            st.info('No risk calculation has been recorded for this device yet.')
            return
        res = {'device_id': device['device_id'], 'risk_score': device['risk_score'], 'trust_score': device['trust_score'],
               'risk_category': device['risk_category'], 'coverage_pct': e['evidence']['coverage_pct'], 'layer_scores': e['evidence']['scores'],
               'layer_evidence': {}, 'unevaluated_layers': e['evidence'].get('unevaluated', []),
               'note': f"Latest recorded calculation ({ui.fmt_time(e['created_at'])})."}
    m = st.columns(4)
    m[0].metric('Risk score', res['risk_score'])
    m[1].metric('Trust score', res['trust_score'])
    m[2].metric('Risk category', res['risk_category'])
    m[3].metric('Layer coverage', f"{res['coverage_pct']}%")
    st.markdown(ui.source_badge('risk engine'), unsafe_allow_html=True)
    rows = []
    for layer, score in res['layer_scores'].items():
        latest = (res['layer_evidence'].get(layer) or [{}])[0]
        rows.append({'layer': layer, 'score': score, 'latest_evidence': latest.get('title', '—'),
                     'severity': latest.get('severity', '—'), 'source': latest.get('source', '—')})
    ui.table(rows)
    if res.get('unevaluated_layers'):
        st.caption('Layers without evidence yet: ' + ', '.join(map(str, res['unevaluated_layers'])) + '.')
    st.caption(res.get('note', ''))
    if fresh:
        ui.preview_note()
    weights = (ui.call(api.get, '/settings', quiet=True) or {}).get('risk_weights') or {}
    if weights:
        with st.expander('Configured layer weights'):
            ui.html_table([{'layer': k, 'weight': f'{v}%'} for k, v in weights.items()], [('layer', 'Security layer'), ('weight', 'Weight')])


def render_risk() -> None:
    ui.page_header('Trust & risk engine', 'Explainable device risk: the latest evidence from each security layer, combined with configured weights.')
    risk_assessment()


def render_incidents() -> None:
    ui.page_header('Security incidents', 'Incident response workflow and the security event log, each entry labelled by its data source.')
    tabs = st.tabs(['Incidents', 'Event log'])
    with tabs[0]:
        incidents()
    with tabs[1]:
        events()


def render_audit() -> None:
    ui.page_header('Audit logs', 'Who did what and when: every security-relevant action recorded by the application.')
    audit()


def render() -> None:
    ui.page_header('Risk, Incidents & Audit', 'Risk assessment, incident response, the security event log and the audit trail.')
    tabs = st.tabs(['Risk assessment', 'Incidents', 'Event log', 'Audit trail'])
    with tabs[0]:
        risk_assessment()
    with tabs[1]:
        incidents()
    with tabs[2]:
        events()
    with tabs[3]:
        audit()
