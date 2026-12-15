"""Overview: the backend dashboard, laid out as in the original React frontend, with every figure labelled by its data source."""
import streamlit as st

import api
import ui


def render() -> None:
    ui.page_header('Security overview', 'A unified view of registered devices, their dataset traffic, and recorded security events.')
    d = ui.call(api.get, '/dashboard')
    if not d:
        return
    ui.note('<b>Data provenance</b>&nbsp; Events are tagged by source: <b>dataset</b> (derived from records in my_data.csv), '
            '<b>application</b> (in-app operations such as signature verification) or <b>simulation</b> (scenario runner and '
            'synthetic telemetry). Simulated events are not observed traffic.')

    traffic = d.get('dataset_traffic')
    sources = d.get('events_by_source') or {}
    ui.metric_cards([
        ('Registered devices', d['total_devices'], 'cpu', '', f"{d['dataset_linked_devices']} linked to dataset records"),
        ('Low risk', d['low_risk'], 'shield', 'green', 'From persisted risk assessments'),
        ('Needs attention', d['attention'], 'alert', 'amber', 'Medium or high risk'),
        ('High / critical', d['high_critical'], 'siren', 'red', 'From persisted risk assessments'),
        ('Auth failures', d['authentication_failures'], 'fingerprint', 'amber', 'Rejected device signatures'),
        ('Open incidents', d['open_incidents'], 'bell', 'red', 'Not yet resolved'),
        ('Behavioral anomalies', d['behavioral_anomalies'], 'activity', 'amber', 'High-severity Behavioral AI events'),
        ('Dataset attack flows', f"{traffic['attack_records']:,}" if traffic else '—', 'wifi', 'amber',
         f"of {traffic['records']:,} labelled flows in {traffic['dataset']}" if traffic else 'Dataset unavailable'),
        ('Event sources', sum(sources.values()), 'scroll', '', ' · '.join(f'{k}: {v}' for k, v in sources.items()) or 'No events'),
    ])

    left, right = st.columns(2, gap='medium')
    with left, ui.panel('Dataset traffic of registered devices', 'traffic'):
        ui.html_table([{**r, 'records': f"{r['records']:,}", 'benign_records': f"{r['benign_records']:,}",
                        'attack_records': f"{r['attack_records']:,}"} for r in (traffic or {}).get('registered_devices', [])],
                      [('device_id', 'Device'), ('role_label', 'Role'), ('records', 'Flows'), ('benign_records', 'Labelled benign'),
                       ('attack_records', 'Labelled attack')], empty='No registered device is linked to dataset records.')
        ui.foot("Counts use the dataset's own labels. A flow is counted once per role it links to.")
    with right, ui.panel('Authentication activity', 'auth'):
        auth = d.get('authentication_activity') or {}
        ui.html_table([{'source': k, **v} for k, v in auth.items()],
                      [('source', 'Source'), ('succeeded', 'Succeeded'), ('failed', 'Failed / rejected')],
                      empty='No authentication events recorded.')
        ui.foot('Device challenge–response results, by data source.')

    with ui.panel('Network traffic AI predictions on held-out dataset flows', 'predictions'):
        rows = []
        for p in d.get('traffic_predictions') or []:
            for role, r in p['roles'].items():
                rows.append({'device_id': p['device_id'], 'role': r.get('role_label', role), 'records': r['held_out_records'],
                             'predicted_attack': r['predicted_attack'], 'dataset_attack': r['dataset_attack'],
                             'agreement': f"{r['agreement_with_labels']:.2%}", 'created_at': ui.fmt_time(p['created_at'])})
        ui.html_table(rows, [('device_id', 'Device'), ('role', 'Role'), ('records', 'Held-out flows'), ('predicted_attack', 'Predicted attack'),
                             ('dataset_attack', 'Labelled attack'), ('agreement', 'Agreement with labels'), ('created_at', 'Run at')],
                      empty='No device-level traffic predictions yet.')
        ui.foot('Predictions on historical dataset records; not confirmed real-world attacks. Predictions do not feed the risk score.')

    left, right = st.columns(2, gap='medium')
    with left, ui.panel('Device risk distribution', 'risk'):
        ui.risk_bars(d['risk_distribution'])
        ui.foot('Risk categories are derived from the latest persisted risk assessment.')
    with right, ui.panel('Security event categories', 'categories'):
        ui.category_list(d.get('events_by_category') or {})

    with ui.panel('Recent security events', 'events'):
        ui.html_table([{**e, 'created_at': ui.fmt_time(e['created_at'])} for e in d['recent_events']],
                      [('created_at', 'Time'), ('title', 'Event'), ('device_id', 'Device'), ('category', 'Layer'),
                       ('severity', 'Severity'), ('source', 'Source')], empty='No security events recorded yet.')

    left, right = st.columns([1.25, 1], gap='medium')
    with left, ui.panel('Highest-risk devices', 'devices'):
        devs = sorted(d['devices'], key=lambda x: -(x.get('risk_score') or 0))
        ui.html_table([{**x, 'trust_score': '—' if x.get('trust_score') is None else f"{x['trust_score']}%"} for x in devs],
                      [('name', 'Device'), ('device_id', 'Device ID'), ('risk_score', 'Risk score'), ('risk_category', 'Risk'),
                       ('trust_score', 'Trust')], empty='No devices registered yet.')
    with right, ui.panel('Open incidents', 'incidents'):
        ui.html_table(d['recent_incidents'], [('id', '#'), ('severity', 'Severity'), ('device_id', 'Device'), ('title', 'Incident'),
                                              ('status', 'Status')], empty='No open incidents.')
