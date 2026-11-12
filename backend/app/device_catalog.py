"""Dataset-backed catalogue of registrable device identifiers.

The authoritative source is ``datasets/my_data.csv`` (DMP IoMT / WUSTL-EHMS-style
flow records). The dataset has no dedicated device-ID column, so each distinct
MAC address seen in ``SrcMac``/``DstMac`` is treated as one network entity and
its MAC (lower-case, colon-separated, exactly as stored) is the Device ID.

Only attributes that actually exist in the dataset are exposed: the paired IP
address, the side of the flow the entity appears on, record counts and the
labelled traffic categories. Device type, manufacturer, firmware and location
are not in the dataset and must be supplied by the user.

Eligibility is decided from identity evidence, not from the attack labels: a MAC
that never uses an IP address of its own (every IP it sends or receives with was
first used, in the same role, by a different MAC) is impersonating that device and
is listed as excluded. Attack labels are reported as corroborating evidence only.
No identifiers are generated.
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
    owners: dict[tuple, tuple] = {}  # (role, ip) -> (first row index, -flows, mac) of the MAC that used it first
    for role, mac_col, ip_col, peer_col in (('Traffic source', 'SrcMac', 'SrcAddr', 'DstMac'), ('Traffic destination', 'DstMac', 'DstAddr', 'SrcMac')):
        for (mac, ip), group in df.groupby([mac_col, ip_col]):
            key = (role, ip); cand = (int(group.index.min()), -len(group), normalize_id(mac))
            owners[key] = min(owners.get(key, cand), cand)
        for mac, group in df.groupby(mac_col):
            mac_id = normalize_id(mac)
            if not mac_id:
                continue
            entry = entities.setdefault(mac_id, {
                'device_id': mac_id, 'ip_addresses': set(), 'roles': set(), 'role_ips': set(), 'peers': set(),
                'record_count': 0, 'attack_records': 0, 'categories': {}, 'first_record': int(group.index.min()),
            })
            ips = {ip for ip in group[ip_col].dropna().unique() if ip}
            entry['ip_addresses'].update(ips); entry['role_ips'].update((role, ip) for ip in ips)
            entry['roles'].add(role); entry['peers'].update(normalize_id(m) for m in group[peer_col].unique())
            entry['record_count'] += len(group)
            entry['attack_records'] += int((group['Label'] == '1').sum())
            entry['first_record'] = min(entry['first_record'], int(group.index.min()))
            for cat, n in group['Attack Category'].value_counts().items():
                entry['categories'][cat] = entry['categories'].get(cat, 0) + int(n)

    available, excluded = {}, {}
    for mac_id, e in sorted(entities.items()):
        ips = sorted(e['ip_addresses'])
        if e['roles'] == {'Traffic source'}:
            observed = 'Sends traffic only (end device)'
        elif e['roles'] == {'Traffic destination'}:
            observed = f"Receives traffic only from {len(e['peers'])} MAC address(es) (server / gateway)"
        else:
            observed = 'Sends and receives traffic'
        item = {
            'device_id': mac_id,
            'mac_address': mac_id,
            'ip_address': ips[0] if len(ips) == 1 else None,
            'ip_addresses': ips,
            'roles': sorted(e['roles']),
            'observed_role': observed,
            'peers': sorted(e['peers']),
            'record_count': e['record_count'],
            'first_record_index': e['first_record'],
            'traffic_categories': dict(sorted(e['categories'].items())),
        }
        borrowed = {ri: owners[ri][2] for ri in e['role_ips'] if owners[ri][2] != mac_id}
        if borrowed and len(borrowed) == len(e['role_ips']):
            owner_list = sorted(set(borrowed.values()))
            excluded[mac_id] = {**item, 'observed_role': "Uses another device's IP address (impersonation)", 'reason': (
                f"Never uses an IP address of its own: {', '.join(ip for _, ip in sorted(borrowed))} was first used by "
                f"{', '.join(owner_list)}. "
                f"Corroborated by the dataset labels: {e['attack_records']} of {e['record_count']} records are labelled attack.")}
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
