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
    ui.table([{'id': a['id'], 'time': ui.fmt_time(a['created_at']), 'actor': a['actor'], 'action': a['action'],
               'resource': a['resource'], 'outcome': a['outcome']} for a in data['items']])
    st.caption('Latest 500 audit entries. Stored in the application database; not cryptographically tamper-proof.')


def render() -> None:
    ui.page_header('Incidents & Audit', 'Incident response workflow, the security event log and the audit trail.')
    tabs = st.tabs(['Incidents', 'Event log', 'Audit trail'])
    with tabs[0]:
        incidents()
    with tabs[1]:
        events()
    with tabs[2]:
        audit()
