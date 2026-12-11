"""Device Inventory: registered devices, dataset-based registration and the per-device trace."""
import json

import streamlit as st

import api
import ui

DEVICE_TYPES = ['Wearable sensor', 'Patient monitor', 'Remote patient-monitoring gateway', 'Smart medical equipment',
                'Environmental monitoring sensor', 'Medical data server']


def inventory() -> None:
    data = ui.call(api.get, '/devices')
    if not data:
        return
    st.caption(f"{data['total']} registered device(s). Dataset-linked devices use a MAC address from my_data.csv as their Device ID.")
    ui.table([{**d, 'dataset_roles': ', '.join(d.get('dataset_roles') or []), 'created_at': ui.fmt_time(d.get('created_at'))} for d in data['items']],
             ['device_id', 'name', 'device_type', 'ip_address', 'dataset_linked', 'dataset_roles', 'enabled', 'quarantined',
              'risk_score', 'trust_score', 'risk_category', 'key_fingerprint', 'created_at'])


def registration() -> None:
    avail = ui.call(api.get, '/devices/available')
    if not avail:
        return
    if 'reg_msg' in st.session_state:
        st.success(st.session_state.pop('reg_msg'))
    st.caption(f"Device IDs come only from the dataset ({avail['dataset']}, column {avail['id_column']}). "
               f"{avail['total_in_dataset']} legitimate device identities found; registered: {len(avail['registered_from_dataset'])}.")
    items = avail['items']
    if not items:
        st.success('All legitimate dataset device IDs are already registered: ' + ', '.join(avail['registered_from_dataset']))
    elif not ui.is_admin():
        st.info('Only administrators can register devices.')
    else:
        options = {f"{i['device_id']} — {i['observed_role']} · {i['record_count']:,} records": i for i in items}
        choice = options[st.selectbox('Select Device ID (from dataset)', list(options), key='reg_choice')]
        with st.form('register'):
            c1, c2 = st.columns(2)
            name = c1.text_input('Device name', max_chars=120, key='reg_name')
            dtype = c2.selectbox('Device type', DEVICE_TYPES)
            location = c1.text_input('Location', value='Simulated Ward B', max_chars=100)
            firmware = c2.text_input('Firmware version', value='1.0.0', max_chars=40)
            c1.text_input('IP address (from dataset, read-only)', value=choice['ip_address'] or ', '.join(choice['ip_addresses']), disabled=True)
            c2.text_input('MAC address', value=choice['mac_address'], disabled=True)
            submitted = st.form_submit_button('Register device', type='primary')
        if submitted:
            if len(name.strip()) < 1:
                st.error('Enter a device name.')
            else:
                body = {'device_id': choice['device_id'], 'name': name.strip(), 'device_type': dtype, 'location': location.strip(),
                        'firmware_version': firmware.strip(), 'ip_address': choice['ip_address'] or choice['ip_addresses'][0]}
                created = ui.call(api.post, '/devices', json=body)
                if created:
                    # Rerun so the inventory and the list of available IDs reflect the new registration immediately.
                    st.session_state['reg_msg'] = (f"Registered {created['device_id']} with a new RSA key pair "
                                                   f"(fingerprint {created['key_fingerprint'][:16]}…). The private key stays on the backend.")
                    st.session_state.pop('reg_choice', None); st.session_state.pop('reg_name', None)
                    st.rerun()
    if avail['excluded']:
        with st.expander(f"Dataset MAC addresses not offered for registration ({len(avail['excluded'])})"):
            for e in avail['excluded']:
                st.markdown(f"**{e['device_id']}** — {e['observed_role']}  \n{e['reason']}")


def trace() -> None:
    device = ui.pick_device('trace_device', help='Everything recorded for one Device ID across all security modules.')
    if not device:
        return
    t = ui.call(api.get, f"/devices/{device['device_id']}/trace")
    if not t:
        return
    d, ident = t['device'], t['identity']
    c = st.columns(4)
    c[0].metric('Risk score', d['risk_score'] if d['risk_score'] is not None else '—')
    c[1].metric('Trust score', d['trust_score'] if d['trust_score'] is not None else '—')
    c[2].metric('Risk category', d['risk_category'] or '—')
    c[3].metric('Incidents', len(t['incidents']))
    st.markdown('**Identity**')
    st.json({**ident, 'name': d['name'], 'device_type': d['device_type'], 'key_fingerprint': d['key_fingerprint']}, expanded=False)
    if t['dataset']:
        st.markdown('**Dataset link** (exact MAC match; source and destination roles are kept separate)')
        ui.table([{'role': r['role_label'], 'match_column': r['match_column'], 'ip_addresses': ', '.join(r['ip_addresses']),
                   'records': r['records'], 'benign_records': r['benign_records'], 'attack_records': r['attack_records'],
                   'held_out_test_records': r['held_out_test_records'], 'ip_seen_with_other_mac': r['identity_conflicts']['records']}
                  for r in t['dataset']['roles'].values()])
    else:
        ui.note(t['dataset_link_reason'] or 'No dataset link.')
    st.markdown('**Security layers**')
    ui.table([{'layer': k, 'events': v['events'], 'by_source': json.dumps(v['by_source']), 'latest': v['latest']['title'],
               'latest_severity': v['latest']['severity'], 'latest_source': v['latest']['source']} for k, v in t['layers'].items()])
    tabs = st.tabs(['Events', 'Incidents', 'Audit trail'])
    with tabs[0]:
        ui.table([{'time': ui.fmt_time(e['created_at']), 'source': e['source'], 'category': e['category'], 'severity': e['severity'], 'title': e['title']} for e in t['events']])
    with tabs[1]:
        ui.table([{'id': i['id'], 'severity': i['severity'], 'category': i['category'], 'title': i['title'], 'status': i['status'], 'created': ui.fmt_time(i['created_at'])} for i in t['incidents']])
    with tabs[2]:
        ui.table([{'time': ui.fmt_time(a['created_at']), 'actor': a['actor'], 'action': a['action'], 'outcome': a['outcome']} for a in t['audit']])


def render() -> None:
    ui.page_header('Device Inventory', 'Registered medical IoT devices, dataset-based registration and full per-device traceability.')
    tabs = st.tabs(['Inventory', 'Register device', 'Device trace'])
    with tabs[0]:
        inventory()
    with tabs[1]:
        registration()
    with tabs[2]:
        trace()
