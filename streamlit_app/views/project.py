"""Network Topology, Settings and About Project (as in the React frontend)."""
import streamlit as st

import api
import ui

LAYERS = [('Cryptographic authentication', 'RSA-PSS / SHA-256 challenge-response'),
          ('Behavioral AI', 'Isolation Forest synthetic telemetry inference'),
          ('Communication monitoring', 'Transparent statistical anomaly rules'),
          ('Credential misuse', 'Threshold-based suspicious pattern detection'),
          ('Firmware integrity', 'SHA-256 comparison and version policy')]
COLOURS = {'Low': '#4bd4a0', 'Medium': '#f2b75b', 'High': '#ff9a62', 'Critical': '#ff727e'}


def render_topology() -> None:
    ui.page_header('Network topology', 'Backend-derived device graph. Connections are illustrative, not live network observations.')
    data = ui.call(api.get, '/topology')
    if not data:
        return
    nodes, edges = data['nodes'], data['edges']
    ui.note(f"Topology · {len(nodes)} nodes · {len(edges)} links. The backend links every device to a registered gateway; "
            + ('' if edges else 'no gateway is registered here, so there are no links to draw. ')
            + 'Node colour shows the device\'s current risk category.')
    dot = ['digraph G {', 'bgcolor="transparent"; rankdir=LR; node [shape=box, style="rounded,filled", fontname="Helvetica", '
           'fontcolor="#e8eef7", color="#36bfc6", fillcolor="#13233b"]; edge [color="#5b6b82"];']
    for n in nodes:
        d = n['device']
        colour = COLOURS.get(d.get('risk_category') or '', '#36bfc6')
        shape = 'hexagon' if n['type'] == 'gateway' else 'box'
        dot.append(f'"{n["id"]}" [label="{n["label"]}\\n{n["id"]}\\nTrust {d["trust_score"]}%", color="{colour}", shape={shape}];')
    for e in edges:
        dot.append(f'"{e["source"]}" -> "{e["target"]}" [color="{"#ff727e" if e["suspicious"] else "#5b6b82"}"];')
    dot.append('}')
    with ui.panel('Device graph', 'graph'):
        if nodes:
            st.graphviz_chart('\n'.join(dot), width='stretch')
        else:
            st.caption('No devices are registered.')
    with ui.panel('Device connection records', 'edges'):
        ui.html_table([{**e, 'flag': 'Suspicious' if e['suspicious'] else 'Normal'} for e in edges],
                      [('source', 'Source'), ('target', 'Destination'), ('flag', 'Status')], empty='No connections recorded.')


def render_settings() -> None:
    ui.page_header('Settings', 'Review prototype thresholds and risk assumptions. Administrator-only changes are enforced by the backend.')
    s = ui.call(api.get, '/settings')
    if not s:
        return
    ui.note('Weights must total 100%. Current default values are prototype assumptions, not calibrated values.')
    left, right = st.columns(2, gap='medium')
    with left:
        with ui.panel('Risk engine weights', 'weights'):
            ui.html_table([{'layer': k, 'weight': f'{v}%'} for k, v in (s.get('risk_weights') or {}).items()],
                          [('layer', 'Security layer'), ('weight', 'Weight')])
        with ui.panel('Credential thresholds', 'cred'):
            ui.html_table([{'key': k, 'value': v} for k, v in (s.get('credentials') or {}).items()],
                          [('key', 'Credential threshold'), ('value', 'Value')])
    with right:
        with ui.panel('Communication thresholds', 'comm'):
            ui.html_table([{'key': k, 'value': v} for k, v in (s.get('communication') or {}).items()],
                          [('key', 'Communication threshold'), ('value', 'Value')])
        with ui.panel('Policy', 'policy'):
            ui.html_table([{'key': 'Minimum firmware version', 'value': s.get('minimum_firmware_version')},
                           {'key': 'Low layer-coverage alert', 'value': f"{s.get('low_coverage_alert_pct')}%"},
                           *({'key': f'Behavioral AI {k}', 'value': v} for k, v in (s.get('ml') or {}).items())],
                          [('key', 'Setting'), ('value', 'Value')])
    if ui.read_only():
        ui.public_notice('Changing settings')


def render_about() -> None:
    ui.page_header('About MedSecure Sentinel', 'A software-only academic prototype for studying multilayer security in simulated healthcare IoT environments.')
    st.markdown('<div style="padding:22px 24px;border:1px solid rgba(54,191,198,.25);border-radius:14px;margin-bottom:14px"><div style="font-size:10px;letter-spacing:1.4px;color:#36bfc6">'
                'OFFICIAL PROJECT TITLE</div><div style="font-size:20px;font-weight:700;margin:6px 0">A Hybrid Multilayer '
                'Cybersecurity Framework for Secure and Resilient IoT Ecosystems</div><div style="color:#8191a8">'
                'Intelligent Security for Resilient IoT Ecosystems</div></div>', unsafe_allow_html=True)
    left, right = st.columns(2, gap='medium')
    with left, ui.panel('Security layers', 'layers'):
        ui.html_table([{'layer': a, 'method': b} for a, b in LAYERS], [('layer', 'Layer'), ('method', 'Method')])
        st.caption('Plus the machine-learning modules: Random Forest and RFE + MLP network-flow detection (CICIoMT2024), '
                   'Random Forest on the DMP IoMT dataset, and a CNN on traffic-representation images.')
    with right, ui.panel('Important limitations', 'limits'):
        st.markdown('- Simulated scenarios, telemetry and keys are synthetic; the two registered devices and their flows come '
                    'from the DMP IoMT dataset (my_data.csv).\n'
                    '- Risk weights and thresholds are configurable prototype assumptions, not calibrated probabilities.\n'
                    '- MITM-like indicators are not proof of interception.\n'
                    '- No clinical effectiveness or real-world hospital deployment is claimed.\n'
                    '- Local demo device keys are for educational simulation, not production use.')
    with ui.panel('How to read the source labels', 'sources'):
        ui.provenance_legend()
        st.caption('Dataset: computed from the project datasets. Simulation: generated by a reproducible scenario. '
                   'Application: produced by the running app (for example a sign-in or an authentication check). '
                   'Preview: produced by the real code for a public visitor and not saved.')
