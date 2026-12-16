"""Network Traffic Analysis: offline analysis of the DMP IoMT dataset (datasets/my_data.csv), as in the React frontend."""
import streamlit as st

import api
import ui

RESULTS = ui.ROOT / 'network_traffic_results'
CATEGORY_HELP = {'normal': 'records labelled as normal in the supplied dataset',
                 'Spoofing': 'records labelled as spoofing by the dataset',
                 'Data Alteration': 'records labelled as data alteration by the dataset'}


def render() -> None:
    ui.page_header('Network traffic analysis', 'Explore network-related fields and the labelled traffic categories in the DMP IoMT dataset.')
    ui.note('<b>Offline dataset analysis.</b> This page summarises the existing my_data.csv dataset. It does not capture live '
            'network packets or perform live intrusion detection. Every figure comes from the dataset and its own labels.')
    t = ui.call(api.get, '/traffic/summary')
    if not t:
        return
    total = t['records']
    ui.metric_cards([
        ('Dataset records', f'{total:,}', 'activity', '', 'Rows in my_data.csv'),
        ('Dataset columns', t['columns'], 'scroll', '', 'Fields available for analysis'),
        ('Normal records', f"{t['benign_records']:,}", 'shield', 'green', f"{t['benign_records'] / total:.1%} of the dataset"),
        ('Labelled attack records', f"{t['attack_records']:,}", 'alert', 'red', f"{t['attack_records'] / total:.1%} of the dataset"),
    ])
    left, right = st.columns([1, 1], gap='medium')
    with left, ui.panel('Traffic / attack category distribution', 'categories'):
        cats = t['categories']
        ui.html_table([{'category': k, 'records': f'{v:,}', 'share': f'{v / total:.2%}'} for k, v in cats.items()],
                      [('category', 'Category'), ('records', 'Records'), ('share', 'Share of dataset')])
        ui.ordered_bar(cats, list(cats), {'normal': '#4bd4a0', 'Spoofing': '#ff727e', 'Data Alteration': '#f2b75b'}, height=200)
    with right, ui.panel('Network traffic features', 'features'):
        ui.html_table([{**f, 'mean': f"{f['mean']:,.2f}"} for f in t['feature_means']],
                      [('feature', 'Dataset field'), ('meaning', 'Interpretation'), ('mean', 'Overall mean')])
    with ui.panel('Registered devices in this dataset', 'devices'):
        ui.html_table([{**r, 'records': f"{r['records']:,}", 'benign_records': f"{r['benign_records']:,}",
                        'attack_records': f"{r['attack_records']:,}",
                        'categories': ', '.join(f'{k}: {v:,}' for k, v in r['categories'].items())} for r in t['registered_devices']],
                      [('device_id', 'Device ID (MAC)'), ('role_label', 'Role'), ('records', 'Flows'), ('benign_records', 'Labelled benign'),
                       ('attack_records', 'Labelled attack'), ('categories', 'Categories')],
                      empty='No registered device is linked to dataset records.')
        ui.foot(t['note'])
    with ui.panel('Stored analysis outputs (network_traffic_analysis.py)', 'stored'):
        st.caption('Charts saved by the project\'s own dataset analysis script, read from the repository.')
        c1, c2 = st.columns(2)
        for col, name, caption in ((c1, 'traffic_category_distribution.png', 'Traffic category distribution'),
                                   (c2, 'feature_correlation.png', 'Feature correlation')):
            if (RESULTS / name).exists():
                col.image(str(RESULTS / name), caption=caption, width='stretch')
    with ui.panel('How to interpret this page', 'help'):
        st.markdown('\n'.join(f'- **{k}:** {v}.' for k, v in CATEGORY_HELP.items()) +
                    '\n- Labels come from the dataset; they are not model predictions. Model predictions are on **Network Traffic AI**.')
