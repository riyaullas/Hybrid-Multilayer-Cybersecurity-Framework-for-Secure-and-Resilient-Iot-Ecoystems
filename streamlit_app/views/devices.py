"""Device Inventory, laid out as the React page (frontend/src/App.tsx, Devices and DeviceTrace)."""
import csv
import io

import streamlit as st

import api
import ui

CSV_KEYS = ['device_id', 'name', 'device_type', 'firmware_version', 'ip_address', 'location', 'risk_score', 'trust_score', 'risk_category']


def _csv(rows: list[dict]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(CSV_KEYS)
    for r in rows:
        writer.writerow(['' if r.get(k) is None else r.get(k) for k in CSV_KEYS])
    return out.getvalue()


def registration() -> None:
    """React 'Register simulated device' panel (administrators only)."""
    avail = ui.call(api.get, '/devices/available')
    if avail is None:
        return
    items = avail['items']
    with ui.panel('Register simulated device', 'dev-register'):
        options = {f"{i['device_id']} — {i['observed_role']} · {i['ip_address'] or ', '.join(i['ip_addresses'])}": i for i in items}
        c = st.columns(3)
        label = c[0].selectbox('Select Device ID', list(options), key='reg_choice', index=None,
                               placeholder='Search MAC address…' if options else 'All dataset device IDs are registered',
                               disabled=not options)
        selected = options.get(label) if label else None
        c[1].text_input('IP address (from dataset)', value=(selected['ip_address'] or selected['ip_addresses'][0]) if selected else '',
                        placeholder='Filled from dataset', disabled=True)
        name = c[2].text_input('Name', value='New simulated sensor', max_chars=120, key='reg_name')
        device_type = c[0].text_input('Device type', value='Wearable sensor', max_chars=80)
        manufacturer = c[1].text_input('Manufacturer', value='Synthetic Vendor', max_chars=80)
        firmware = c[2].text_input('Firmware version', value='1.0.0', max_chars=40)
        location = c[0].text_input('Location', value='Simulated Ward B', max_chars=100)
        if not items:
            excluded = ' '.join(f"Not eligible: {x['device_id']}. {x['reason']}" for x in avail['excluded'])
            ui.note(f"<b>No unregistered device IDs</b> All {avail['total_in_dataset']} eligible MAC addresses in {avail['dataset']} are "
                    f"registered ({', '.join(avail['registered_from_dataset'])}). {excluded}")
        elif selected:
            cats = ', '.join(f'{k}: {v:,}' for k, v in selected['traffic_categories'].items())
            ui.note(f"<b>Dataset record · {selected['device_id']}</b> {selected['observed_role']} · IP "
                    f"{selected['ip_address'] or ', '.join(selected['ip_addresses'])} · {selected['record_count']:,} flow records · {cats}. "
                    'Type, manufacturer, firmware and location are not in the dataset — complete them above.')
        else:
            ui.note(f"<b>{len(items)} available</b> device ID{'' if len(items) == 1 else 's'} (MAC addresses) from {avail['dataset']}; "
                    "registered MACs and MACs that only use another device's IP address are excluded.")
        if st.button('Create device', type='primary', disabled=not selected):
            body = {'device_id': selected['device_id'], 'name': name.strip(), 'device_type': device_type.strip(),
                    'manufacturer': manufacturer.strip(), 'firmware_version': firmware.strip(), 'location': location.strip(),
                    'ip_address': selected['ip_address'] or selected['ip_addresses'][0]}
            created = ui.call(api.post, '/devices', json=body)
            if created:
                st.session_state['dev_msg'] = f"Device {created['device_id']} registered with a simulated RSA key pair."
                st.session_state['dev_show_register'] = False
                st.session_state.pop('reg_choice', None)
                st.rerun()


def trace(device_id: str) -> None:
    """React DeviceTrace panel."""
    t = ui.call(api.get, f'/devices/{device_id}/trace')
    if not t:
        return
    with ui.panel(f'Device trace · {device_id}', 'dev-trace'):
        if st.button('Close', key='trace_close'):
            st.session_state.pop('dev_trace', None)
            st.rerun()
        ident, dev = t['identity'], t['device']
        open_incidents = sum(1 for i in t['incidents'] if i['status'] != 'Resolved')
        ui.metric_cards([
            ('MAC address', ident.get('mac_address') or 'Not in dataset', 'network', '', ident.get('link_basis') or 'Not dataset-linked'),
            ('IP address', ident.get('ip_address'), 'wifi', '', 'Taken from the dataset' if ident.get('dataset_ip_addresses') else 'Entered at registration'),
            ('Risk score', ui.num(dev['risk_score']) if dev['risk_score'] is not None else 'Not evaluated', 'gauge', '', dev.get('risk_category') or ''),
            ('Open incidents', open_incidents, 'siren', 'red', f"{len(t['incidents'])} in total")])
        st.markdown('<div class="ms-panel-head"><h3>Dataset records (my_data.csv)</h3></div>', unsafe_allow_html=True)
        if t['dataset']:
            roles = [{'role': r['role_label'], 'column': r['match_column'], 'ip': ', '.join(r['ip_addresses']),
                      'records': f"{r['records']:,}", 'benign': f"{r['benign_records']:,}", 'attack': f"{r['attack_records']:,}",
                      'test': f"{r['held_out_test_records']:,}",
                      'conflicts': (f"{r['identity_conflicts']['records']:,} flows from {', '.join(r['identity_conflicts']['other_macs'])}"
                                    if r['identity_conflicts']['records'] else 'None')} for r in t['dataset']['roles'].values()]
            ui.html_table(roles, [('role', 'Role'), ('column', 'Matched column'), ('ip', 'IP'), ('records', 'Flows'),
                                  ('benign', 'Labelled benign'), ('attack', 'Labelled attack'), ('test', 'Held-out test flows'),
                                  ('conflicts', 'Same IP, other MAC')])
        else:
            ui.muted(t['dataset_link_reason'] or 'Not dataset-linked.')
        st.markdown('<div class="ms-panel-head"><h3>Security layers</h3></div>', unsafe_allow_html=True)
        layers = [{'layer': k, 'events': v['events'], 'sources': ', '.join(f'{s}: {n}' for s, n in v['by_source'].items()),
                   'severity': (v.get('latest') or {}).get('severity'), 'latest': (v.get('latest') or {}).get('title'),
                   'time': ui.fmt_time((v.get('latest') or {}).get('created_at'))} for k, v in t['layers'].items()]
        ui.html_table(layers, [('layer', 'Layer'), ('events', 'Events'), ('sources', 'By source'), ('severity', 'Latest'),
                               ('latest', 'Latest event'), ('time', 'Time')], empty='No events recorded for this device yet.')
        st.markdown('<div class="ms-panel-head"><h3>Incidents</h3></div>', unsafe_allow_html=True)
        ui.html_table([{**i, 'created_at': ui.fmt_time(i['created_at'])} for i in t['incidents']],
                      [('created_at', 'Created'), ('title', 'Incident'), ('category', 'Layer'), ('severity', 'Severity'), ('status', 'Status')],
                      empty='No incidents for this device.')
        st.markdown('<div class="ms-panel-head"><h3>Recent events</h3></div>', unsafe_allow_html=True)
        ui.html_table([{**e, 'created_at': ui.fmt_time(e['created_at'])} for e in t['events'][:20]],
                      [('created_at', 'Time'), ('category', 'Layer'), ('title', 'Event'), ('severity', 'Severity'), ('source', 'Source')],
                      empty='No events for this device.')
        st.markdown('<div class="ms-panel-head"><h3>Audit trail</h3></div>', unsafe_allow_html=True)
        ui.html_table([{**a, 'created_at': ui.fmt_time(a['created_at'])} for a in t['audit'][:20]],
                      [('created_at', 'Time'), ('actor', 'User'), ('action', 'Action'), ('outcome', 'Outcome')],
                      empty='No audit records reference this device.')


def render() -> None:
    all_devices = (ui.call(api.get, '/devices') or {}).get('items', [])
    actions = ui.header_with_actions('Device inventory', 'Register, search, and inspect synthetic healthcare IoT devices.',
                                     2 if ui.is_admin() else 1)
    if ui.is_admin():
        if actions[0].button('Register device', type='primary', icon=':material/add:', width='stretch'):
            st.session_state['dev_show_register'] = not st.session_state.get('dev_show_register', False)
    actions[-1].download_button('Export CSV', _csv(all_devices), 'medsecure-devices.csv', 'text/csv', icon=':material/download:',
                                width='stretch')
    if 'dev_msg' in st.session_state:
        ui.note(st.session_state.pop('dev_msg'))
    if ui.is_admin() and st.session_state.get('dev_show_register'):
        registration()
    if st.session_state.get('dev_trace'):
        trace(st.session_state['dev_trace'])

    f = st.columns([3, 1.3, 0.9, 3], vertical_alignment='bottom')
    search = f[0].text_input('Search', placeholder='Search devices, IDs, or types…', label_visibility='collapsed', key='dev_search')
    risk = f[1].selectbox('Risk', ['All risk levels', 'Low', 'Medium', 'High', 'Critical'], label_visibility='collapsed', key='dev_risk')
    f[2].button('Refresh', icon=':material/refresh:', key='dev_refresh')
    params = {'search': search, 'risk': '' if risk == 'All risk levels' else risk}
    data = ui.call(api.get, '/devices', params=params)
    if data is None:
        return
    rows = [{'id': d['device_id'], 'device': ui.device_cell(d['name'], d['device_id']), 'device_type': d['device_type'],
             'firmware_version': d['firmware_version'], 'risk_category': d['risk_category'],
             'risk_score': f"<b>{ui.num(d['risk_score'])}</b>" if d['risk_score'] is not None else '—',
             'trust_score': '—' if d['trust_score'] is None else f"{ui.num(d['trust_score'])}%", 'location': d['location'],
             'link': f"MAC · {', '.join(d['dataset_roles'])}" if d['dataset_linked'] else 'Not linked'} for d in data['items']]
    with ui.panel(f"{data['total']} registered devices", 'dev-table'):
        if not rows:
            ui.html_table([], [('device', 'Device')], empty='No devices match.')
        clicked = ui.row_table('devices', rows, [('device', 'Device'), ('device_type', 'Type'), ('firmware_version', 'Firmware'),
                                                 ('risk_category', 'Risk status'), ('risk_score', 'Risk score'), ('trust_score', 'Trust score'),
                                                 ('location', 'Location'), ('link', 'Dataset link')],
                               [2.6, 1.6, 0.9, 1.1, 0.9, 0.9, 1.4, 1.7], 'Trace', html_cols=('device', 'risk_score')) if rows else None
    if clicked:
        st.session_state['dev_trace'] = clicked
        st.rerun()
    ui.footnote('Private key material is not returned by device APIs. Local development signing keys are stored under '
                'backend/device_keys; protect this directory.')
