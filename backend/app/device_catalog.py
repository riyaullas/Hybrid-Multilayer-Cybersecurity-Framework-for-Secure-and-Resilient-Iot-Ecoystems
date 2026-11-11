"""Dataset-backed catalogue of registrable device identifiers.

The authoritative source is ``datasets/my_data.csv`` (DMP IoMT / WUSTL-EHMS-style
flow records). The dataset has no dedicated device-ID column, so each distinct
MAC address seen in ``SrcMac``/``DstMac`` is treated as one network entity and
its MAC (lower-case, colon-separated, exactly as stored) is the Device ID.

Only attributes that actually exist in the dataset are exposed: the paired IP
address, the side of the flow the entity appears on, record counts and the
labelled traffic categories. Device type, manufacturer, firmware and location
are not in the dataset and must be supplied by the user.

An entity whose every record is labelled as attack traffic (``Label == 1``) is
the attacker host in the capture, not a medical device, so it is listed as
excluded rather than offered for registration. No identifiers are generated.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_DATASET = PROJECT_DIR / 'datasets' / 'my_data.csv'
COLUMNS = ['SrcAddr', 'DstAddr', 'SrcMac', 'DstMac', 'Attack Category', 'Label']


def dataset_path() -> Path:
    return Path(os.getenv('DEVICE_DATASET_PATH', str(DEFAULT_DATASET)))


def normalize_id(value: str) -> str:
    return (value or '').strip().lower()


@lru_cache(maxsize=4)
def _build(path: str, mtime: float) -> dict:
    import pandas as pd

    df = pd.read_csv(path, usecols=COLUMNS, dtype=str)
    df = df.apply(lambda col: col.str.strip())
    entities: dict[str, dict] = {}
    for role, mac_col, ip_col in (('Traffic source', 'SrcMac', 'SrcAddr'), ('Traffic destination', 'DstMac', 'DstAddr')):
        for mac, group in df.groupby(mac_col):
            mac_id = normalize_id(mac)
            if not mac_id:
                continue
            entry = entities.setdefault(mac_id, {
                'device_id': mac_id, 'ip_addresses': set(), 'roles': set(),
                'record_count': 0, 'attack_records': 0, 'categories': {},
            })
            entry['ip_addresses'].update(ip for ip in group[ip_col].dropna().unique() if ip)
            entry['roles'].add(role)
            entry['record_count'] += len(group)
            entry['attack_records'] += int((group['Label'] == '1').sum())
            for cat, n in group['Attack Category'].value_counts().items():
                entry['categories'][cat] = entry['categories'].get(cat, 0) + int(n)

    available, excluded = {}, {}
    for mac_id, e in sorted(entities.items()):
        ips = sorted(e['ip_addresses'])
        item = {
            'device_id': mac_id,
            'mac_address': mac_id,
            'ip_address': ips[0] if len(ips) == 1 else None,
            'ip_addresses': ips,
            'roles': sorted(e['roles']),
            'record_count': e['record_count'],
            'traffic_categories': dict(sorted(e['categories'].items())),
        }
        if e['record_count'] and e['attack_records'] == e['record_count']:
            excluded[mac_id] = {**item, 'reason': 'Every dataset record from this MAC is labelled attack traffic (attacker host, not a medical device).'}
        else:
            available[mac_id] = item
    return {'entities': available, 'excluded': excluded}


def load_catalog() -> dict:
    """Return ``{'dataset': str, 'entities': {...}, 'excluded': {...}}``.

    Raises ``FileNotFoundError`` when the dataset is missing; never invents IDs.
    """
    path = dataset_path()
    if not path.exists():
        raise FileNotFoundError(f'Device dataset not found: {path}')
    data = _build(str(path), path.stat().st_mtime)
    try:
        shown = str(path.relative_to(PROJECT_DIR)).replace('\\', '/')
    except ValueError:
        shown = str(path)
    return {'dataset': shown, **data}


def lookup(device_id: str) -> dict | None:
    return load_catalog()['entities'].get(normalize_id(device_id))
