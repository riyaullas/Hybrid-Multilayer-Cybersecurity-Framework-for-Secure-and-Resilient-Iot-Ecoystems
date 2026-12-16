"""Network Traffic Analysis, laid out as the React page (frontend/src/App.tsx, NetworkTrafficAnalysis)."""
import altair as alt
import pandas as pd
import streamlit as st

import api
import ui


def render() -> None:
    actions = ui.header_with_actions('Network traffic analysis',
                                     'Explore network-related fields and the labelled traffic categories in the DMP IoMT dataset.', 1)
    t = ui.call(api.get, '/traffic/summary')
    if not t:
        return
    total, attack, normal = t['records'], t['attack_records'], t['benign_records']
    cats = t['categories']
    report = pd.DataFrame([{'category': k, 'records': v, 'share': f'{v / total:.2%}'} for k, v in cats.items()])
    actions[0].download_button('Save summary', report.to_csv(index=False), 'network-traffic-summary.csv', 'text/csv',
                               icon=':material/download:', width='stretch')
    st.markdown(f'<div class="ms-note">{ui.icon("wifi")}<span><b>Offline dataset analysis</b> This page summarizes the existing '
                'my_data.csv dataset. It does not capture live network packets or perform live intrusion detection.</span></div>',
                unsafe_allow_html=True)
    ui.metric_cards([
        ('Dataset records', f'{total:,}', 'activity', '', 'Rows in my_data.csv'),
        ('Dataset columns', t['columns'], 'brain', '', 'Fields available for analysis'),
        ('Normal records', f'{normal:,}', 'shield', 'green', f'{normal / total * 100:.2f}% of records'),
        ('Labelled attack records', f'{attack:,}', 'alert', 'amber', f'{attack / total * 100:.2f}% of records')], compact=False)

    with ui.panel('Traffic / attack category distribution', 'ta-cats'):
        chart = alt.Chart(report).mark_bar(color='#20b8b2', cornerRadiusTopLeft=5, cornerRadiusTopRight=5).encode(
            x=alt.X('category:N', sort=list(cats), title=None, axis=alt.Axis(labelAngle=0)),
            y=alt.Y('records:Q', title=None, axis=alt.Axis(tickMinStep=1, gridDash=[3, 3])),
            tooltip=[alt.Tooltip('category:N', title='Category'), alt.Tooltip('records:Q', title='Records', format=',')])
        st.altair_chart(chart.properties(height=280), width='stretch')
        ui.html_table([{'category': k, 'records': f'{v:,}', 'share': f'{v / total * 100:.2f}%'} for k, v in cats.items()],
                      [('category', 'Category'), ('records', 'Records'), ('share', 'Share of dataset')])

    with ui.panel('Network traffic features', 'ta-features'):
        ui.muted('Overall averages below are computed from the dataset by the backend. Values are descriptive statistics, not attack thresholds.')
        ui.html_table([{**f, 'average': f"{f['mean']:,.2f}".rstrip('0').rstrip('.')} for f in t['feature_means']],
                      [('feature', 'Dataset field'), ('meaning', 'Interpretation'), ('average', 'Overall mean')])

    with ui.panel('Registered devices in this dataset', 'ta-devices'):
        ui.html_table([{**r, 'records': f"{r['records']:,}", 'benign_records': f"{r['benign_records']:,}",
                        'attack_records': f"{r['attack_records']:,}",
                        'categories': ', '.join(f'{k}: {v:,}' for k, v in r['categories'].items())} for r in t['registered_devices']],
                      [('device_id', 'Device ID (MAC)'), ('role_label', 'Role'), ('records', 'Flows'), ('benign_records', 'Labelled benign'),
                       ('attack_records', 'Labelled attack'), ('categories', 'Categories')],
                      empty='No registered device matches a MAC address in this dataset.')
        ui.muted(f"{t['records_linked_to_registered_devices']:,} of {total:,} flows involve a registered device; "
                 f"{t['records_not_linked']:,} do not. {t['note']}")

    with ui.panel('How to interpret this page', 'ta-help'):
        st.markdown('<ul class="ms-doc-list"><li><b>normal:</b> records labelled as normal in the supplied dataset.</li>'
                    '<li><b>Spoofing:</b> records labelled as spoofing by the dataset.</li>'
                    '<li><b>Data Alteration:</b> records labelled as data alteration by the dataset.</li>'
                    '<li>The category chart shows dataset label counts; it does not itself measure model accuracy.</li>'
                    '<li>Traffic fields should be compared across categories in a follow-up analysis before claiming which features '
                    'distinguish attacks.</li></ul>', unsafe_allow_html=True)
