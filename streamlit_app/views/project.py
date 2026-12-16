"""Network Topology, Settings and About, laid out as the React pages (frontend/src/App.tsx: Topology, SettingsPage, About)."""
import html

import streamlit as st

import api
import ui

LAYERS = [('Cryptographic authentication', 'RSA-PSS / SHA-256 challenge-response'),
          ('Behavioral AI', 'Isolation Forest synthetic telemetry inference'),
          ('Communication monitoring', 'Transparent statistical anomaly rules'),
          ('Credential misuse', 'Threshold-based suspicious pattern detection'),
          ('Firmware integrity', 'SHA-256 comparison and version policy')]

TOPOLOGY_CSS = """<style>
.ms-topo{border:1px solid #25364b;background-color:#0e1928;background-image:radial-gradient(#25394e 1px,transparent 1px);
 background-size:19px 19px;border-radius:10px;padding:20px;margin-bottom:18px;min-height:300px}
.ms-topo-note{display:flex;align-items:center;gap:8px;color:#92a7bf;font-size:11.5px;margin-bottom:24px}.ms-topo-note svg{color:#66d7dc}
.ms-topo-nodes{display:flex;align-items:stretch;justify-content:center;gap:13px;flex-wrap:wrap}
.ms-topo-node{width:160px;display:flex;align-items:center;flex-direction:column;gap:7px;text-align:center;padding:13px 9px;
 border:1px solid #31505f;border-radius:9px;background:#102532}
.ms-topo-node.high,.ms-topo-node.critical{border-color:#8b4650;background:#2b1b27}.ms-topo-node.medium{border-color:#79603b;background:#2a251d}
.ms-topo-icon{width:34px;height:34px;display:grid;place-items:center;background:#1c3b48;color:#6adce0;border-radius:8px}
.ms-topo-node b{font-size:12px;color:#e7edf7}.ms-topo-node small{color:#8a9cb3;font-size:10.5px}.ms-topo-node>span:last-child{font-size:10.5px;color:#9bb0c4}
.ms-topo-links{display:flex;gap:9px;justify-content:center;flex-wrap:wrap;margin-top:23px}
.ms-topo-links span{font-size:10.5px;padding:7px 9px;background:#142535;border:1px solid #30465b;border-radius:6px;color:#a4bacd}
.ms-topo-links .danger{border-color:#8a4550;color:#ff9ba3}
</style>"""


def render_topology() -> None:
    ui.page_header('Network topology', 'Backend-derived device graph for the synthetic environment. Connections are illustrative, '
                   'not live network observations.')
    data = ui.call(api.get, '/topology')
    if not data:
        return
    nodes, edges = data['nodes'], data['edges']
    cards = ''.join(
        f'<div class="ms-topo-node {html.escape((n["device"].get("risk_category") or "").lower())}">'
        f'<div class="ms-topo-icon">{ui.icon("wifi" if n["type"] == "gateway" else "heart", 18)}</div>'
        f'<b>{html.escape(n["label"])}</b><small>{html.escape(n["id"])}</small>{ui.severity_badge(n["device"].get("risk_category"))}'
        f'<span>Trust {ui.num(n["device"].get("trust_score"))}%</span></div>' for n in nodes)
    links = ''.join(f'<span class="{"danger" if e["suspicious"] else ""}">{html.escape(e["source"])} → {html.escape(e["target"])}'
                    f'{" · suspicious" if e["suspicious"] else ""}</span>' for e in edges)
    st.markdown(TOPOLOGY_CSS + f'<div class="ms-topo"><div class="ms-topo-note">{ui.icon("network", 17)} Synthetic topology · '
                f'{len(nodes)} nodes · {len(edges)} links</div><div class="ms-topo-nodes">{cards}</div>'
                f'<div class="ms-topo-links">{links}</div></div>', unsafe_allow_html=True)
    with ui.panel('Device connection records', 'topo-edges'):
        ui.html_table([{'source': e['source'], 'target': e['target'], 'severity': 'High' if e['suspicious'] else 'Low'} for e in edges],
                      [('source', 'Source'), ('target', 'Destination'), ('severity', 'Flag')],
                      empty='No connections: the backend links devices to a registered gateway, and none is registered.')


def render_settings() -> None:
    ui.page_header('Settings', 'Review prototype thresholds and risk assumptions. Administrator-only changes are enforced by the backend.')
    s = ui.call(api.get, '/settings')
    if not s:
        return
    with ui.panel('Risk engine weights', 'set-weights'):
        ui.muted('Weights must total 100%. Current default values are prototype assumptions.')
        ui.html_table([{'layer': k, 'weight': f'{v}%'} for k, v in (s.get('risk_weights') or {}).items()],
                      [('layer', 'Security layer'), ('weight', 'Weight')])
    with ui.panel('Detection thresholds', 'set-thresholds'):
        ui.html_table([{'key': k, 'value': v} for k, v in (s.get('communication') or {}).items()],
                      [('key', 'Communication threshold'), ('value', 'Value')])
        ui.html_table([{'key': k, 'value': v} for k, v in (s.get('credentials') or {}).items()],
                      [('key', 'Credential threshold'), ('value', 'Value')])
        ui.setting_rows([('Minimum firmware version', s.get('minimum_firmware_version')),
                         ('Low evidence coverage alert', f"{s.get('low_coverage_alert_pct')}%")])
        if not ui.is_admin():
            role = 'a public visitor' if ui.read_only() else 'an analyst'
            ui.muted(f'You are signed in as {role}. Only administrators may modify settings.')


def render_about() -> None:
    ui.page_header('About MedSecure Sentinel', 'A software-only academic prototype for studying multilayer security in simulated '
                   'healthcare IoT environments.')
    with ui.panel('Official project title', 'about-title'):
        st.markdown('<h2 class="ms-official">A Hybrid Multilayer Cybersecurity Framework for Secure and Resilient IoT Ecosystems</h2>',
                    unsafe_allow_html=True)
        ui.muted('Intelligent Security for Resilient IoT Ecosystems')
    left, right = ui.two_col()
    with left, ui.panel('Security layers', 'about-layers'):
        ui.security_list([(a, b, True) for a, b in LAYERS])
    with right, ui.panel('Important limitations', 'about-limits'):
        st.markdown('<ul class="ms-doc-list"><li>All devices, network addresses, and security scenarios are synthetic.</li>'
                    '<li>Risk weights and thresholds are configurable prototype assumptions, not calibrated probabilities.</li>'
                    '<li>MITM-like indicators are not proof of interception.</li>'
                    '<li>No clinical effectiveness or real-world hospital deployment is claimed.</li>'
                    '<li>Local demo device keys are for educational simulation, not production use.</li></ul>', unsafe_allow_html=True)
