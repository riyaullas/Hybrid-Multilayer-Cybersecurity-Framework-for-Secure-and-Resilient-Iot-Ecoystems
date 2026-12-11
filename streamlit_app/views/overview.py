"""Overview: the backend dashboard, with every figure labelled by its data source."""
import pandas as pd
import streamlit as st

import api
import ui


def render() -> None:
    ui.page_header('Security Overview', 'Live state of registered devices, detections and incidents from the MedSecure Sentinel API.')
    d = ui.call(api.get, '/dashboard')
    if not d:
        return
    ui.note('Counts combine three kinds of evidence: <b>dataset</b> records (historical DMP IoMT flows), '
            '<b>application</b> operations run in this system, and <b>simulation</b> scenarios. Each is labelled below.')

    c = st.columns(3) + st.columns(3)
    c[0].metric('Registered devices', d['total_devices'])
    c[1].metric('Dataset-linked', d['dataset_linked_devices'])
    c[2].metric('High / critical risk', d['high_critical'])
    c[3].metric('Open incidents', d['open_incidents'])
    c[4].metric('Authentication failures', d['authentication_failures'])
    c[5].metric('Behavioral anomalies', d['behavioral_anomalies'])

    left, right = st.columns(2, gap='large')
    with left:
        st.subheader('Risk distribution')
        ui.ordered_bar(d['risk_distribution'], ['Low', 'Medium', 'High', 'Critical'], ui.SEVERITY_COLOURS)
    with right:
        st.subheader('Events by data source')
        src = d.get('events_by_source') or {}
        if src:
            st.bar_chart(pd.DataFrame({'events': src}), color='#1d4ed8', height=230)
        else:
            st.caption('No events recorded yet.')
        ui.provenance_legend()

    st.subheader('Registered devices')
    ui.table([{**x, 'dataset_roles': ', '.join(x.get('dataset_roles') or []), 'last_seen': ui.fmt_time(x.get('last_seen'))} for x in d['devices']],
             ['device_id', 'name', 'device_type', 'ip_address', 'dataset_linked', 'dataset_roles', 'risk_score', 'trust_score', 'risk_category', 'last_seen'])

    traffic = d.get('dataset_traffic')
    if traffic:
        st.subheader('Dataset traffic (DMP IoMT, historical)')
        t = st.columns(4)
        t[0].metric('Dataset records', f"{traffic['records']:,}")
        t[1].metric('Linked to registered devices', f"{traffic['records_linked_to_registered_devices']:,}")
        t[2].metric('Labelled attack', f"{traffic['attack_records']:,}")
        t[3].metric('Labelled benign', f"{traffic['benign_records']:,}")
        ui.table([{**r, 'categories': ', '.join(f'{k}: {v:,}' for k, v in r['categories'].items())} for r in traffic['registered_devices']],
                 ['device_id', 'role_label', 'records', 'benign_records', 'attack_records', 'categories'])
        st.caption(traffic['note'] + ' Label counts come from the dataset, not from a model.')

    preds = d.get('traffic_predictions') or []
    if preds:
        st.subheader('Latest Network Traffic AI runs (held-out dataset flows)')
        rows = []
        for p in preds:
            for role, r in p['roles'].items():
                rows.append({'device_id': p['device_id'], 'role': r.get('role_label', role), 'held_out_records': r['held_out_records'],
                             'predicted_attack': r['predicted_attack'], 'dataset_attack': r['dataset_attack'],
                             'agreement_with_labels': f"{r['agreement_with_labels']:.2%}", 'run_at': ui.fmt_time(p['created_at'])})
        ui.table(rows)
        st.caption('Model predictions on historical records; not confirmed attacks. Predictions do not feed the risk score.')

    left, right = st.columns([1.4, 1], gap='large')
    with left:
        st.subheader('Recent events')
        ui.table([{'time': ui.fmt_time(e['created_at']), 'source': e['source'], 'severity': e['severity'], 'category': e['category'],
                   'device_id': e['device_id'], 'title': e['title']} for e in d['recent_events']])
    with right:
        st.subheader('Open incidents')
        ui.table([{'id': i['id'], 'severity': i['severity'], 'device_id': i['device_id'], 'title': i['title'], 'status': i['status']}
                  for i in d['recent_incidents']])
