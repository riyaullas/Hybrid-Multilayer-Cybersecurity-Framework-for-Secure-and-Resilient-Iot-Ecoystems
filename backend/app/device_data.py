"""Device-centred access to the DMP IoMT flow dataset (``datasets/my_data.csv``).

Every function takes a registered Device ID. For dataset-linked devices the ID is
the MAC address, so the link to dataset rows is an exact MAC match in one column:

* ``source`` role      -> rows where ``SrcMac`` equals the device MAC (traffic the device sent)
* ``destination`` role -> rows where ``DstMac`` equals the device MAC (traffic the device received)

The two roles are never merged. Dataset record identifiers are 0-based row
indices, the same convention used by ``/api/v1/research/dataset-predict``.

The Random Forest in ``ml_model/medsecure_model.joblib`` was trained by
``ml_model/train_model.py`` on a stratified 80/20 split (random_state=42). That
split is reproduced here so device-level predictions are made only on held-out
test rows; training rows are refused to avoid reporting leaked results.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from . import device_catalog

PROJECT_DIR = device_catalog.PROJECT_DIR
MODEL_PATH = PROJECT_DIR / 'ml_model' / 'medsecure_model.joblib'
TARGET = 'Attack Category'
TEST_SIZE = 0.20
RANDOM_STATE = 42
ROLES = {
    # role: (mac column, ip column, own-side jitter column, own-side loss % column)
    'source': ('SrcMac', 'SrcAddr', 'SrcJitter', 'pSrcLoss'),
    'destination': ('DstMac', 'DstAddr', 'DstJitter', 'pDstLoss'),
}
ROLE_LABELS = {'source': 'Traffic source', 'destination': 'Traffic destination'}
SUMMARY_FEATURES = {
    'TotPkts': 'Total packets in the flow', 'TotBytes': 'Total bytes in the flow', 'Rate': 'Packets per second',
    'SrcLoad': 'Source load (bits/s)', 'DstLoad': 'Destination load (bits/s)', 'Loss': 'Packets lost or retransmitted',
    'SrcJitter': 'Source jitter (ms)', 'DstJitter': 'Destination jitter (ms)',
}
RECORD_COLUMNS = ['SrcAddr', 'SrcMac', 'DstAddr', 'DstMac', 'Sport', 'Dport', 'Flgs', 'TotPkts', 'TotBytes', 'Dur', 'Rate', 'SrcJitter', 'DstJitter', 'pLoss']


class NotLinked(LookupError):
    """The device has no defensible identifier match in the dataset."""


def _stamp() -> tuple[str, float]:
    path = device_catalog.dataset_path()
    if not path.exists():
        raise FileNotFoundError(f'Device dataset not found: {path}')
    return str(path), path.stat().st_mtime


@lru_cache(maxsize=2)
def _frame(path: str, mtime: float):
    import pandas as pd
    df = pd.read_csv(path)
    for col in ('SrcMac', 'DstMac', 'SrcAddr', 'DstAddr'):
        df[col] = df[col].astype(str).str.strip().str.lower()
    df['Flgs'] = df['Flgs'].astype(str).str.strip()
    return df


@lru_cache(maxsize=2)
def _test_index(path: str, mtime: float) -> frozenset:
    import pandas as pd
    from sklearn.model_selection import train_test_split
    raw = pd.read_csv(path, usecols=[TARGET])  # identical row order and labels to train_model.py
    raw = raw.dropna(subset=[TARGET])
    y = raw[TARGET].astype(str)
    _, test_idx = train_test_split(raw.index.to_numpy(), test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y)
    return frozenset(int(i) for i in test_idx)


def frame():
    return _frame(*_stamp())


def test_index() -> frozenset:
    return _test_index(*_stamp())


def link(device_id: str) -> dict:
    """Return the dataset identity of a registered device or raise NotLinked."""
    entry = device_catalog.lookup(device_id)
    if not entry:
        raise NotLinked(f"Device '{device_id}' has no MAC-address match in {device_catalog.load_catalog()['dataset']}; it was not registered from the dataset.")
    return entry


def role_rows(mac: str):
    df = frame()
    return {role: df[df[cols[0]] == mac] for role, cols in ROLES.items() if (df[cols[0]] == mac).any()}


def _label_counts(rows) -> dict:
    return {
        'records': int(len(rows)),
        'benign_records': int((rows['Label'] == 0).sum()),
        'attack_records': int((rows['Label'] == 1).sum()),
        'categories': {str(k): int(v) for k, v in rows[TARGET].value_counts().sort_index().items()},
    }


def identity_conflicts(mac: str, role: str, ips: list[str]) -> dict:
    """Rows that use this device's IP in the same role but carry a different MAC address."""
    df = frame()
    mac_col, ip_col = ROLES[role][0], ROLES[role][1]
    other = df[df[ip_col].isin(ips) & (df[mac_col] != mac)]
    return {'records': int(len(other)), 'other_macs': {str(k): int(v) for k, v in other[mac_col].value_counts().items()}}


def traffic_profile(device_id: str) -> dict:
    entry = link(device_id)
    mac, tests = entry['device_id'], test_index()
    roles = {}
    for role, rows in role_rows(mac).items():
        ips = sorted(rows[ROLES[role][1]].unique().tolist())
        roles[role] = {
            'role_label': ROLE_LABELS[role],
            'match_column': ROLES[role][0],
            'ip_addresses': ips,
            **_label_counts(rows),
            'held_out_test_records': int(sum(1 for i in rows.index if i in tests)),
            'identity_conflicts': identity_conflicts(mac, role, ips),
        }
    return {'device_id': mac, 'mac_address': mac, 'dataset': device_catalog.load_catalog()['dataset'], 'roles': roles,
            'note': 'Counts use the dataset labels (Attack Category, Label). Source and destination records are reported separately.'}


def records(device_id: str, role: str, split: str = 'all', limit: int = 50, offset: int = 0) -> dict:
    entry = link(device_id)
    rows = role_rows(entry['device_id']).get(role)
    if rows is None:
        raise NotLinked(f"Device '{device_id}' does not appear as traffic {role} in the dataset.")
    tests = test_index()
    if split == 'test':
        rows = rows[rows.index.isin(tests)]
    elif split == 'train':
        rows = rows[~rows.index.isin(tests)]
    page = rows.iloc[offset:offset + limit]
    items = [{'record_index': int(i), 'split': 'test' if i in tests else 'train', 'attack_category': r[TARGET], 'label': int(r['Label']),
              **{c: (r[c].item() if hasattr(r[c], 'item') else r[c]) for c in RECORD_COLUMNS}} for i, r in page.iterrows()]
    return {'device_id': entry['device_id'], 'role': role, 'split': split, 'total': int(len(rows)), 'offset': offset, 'limit': limit, 'items': items}


def communication_indicators(device_id: str, thresholds: dict) -> dict:
    """Rule-based indicators computed from the device's own dataset flows.

    Uses the configured jitter and packet-loss thresholds. Latency and
    reconnection counts are not present in the dataset and are reported as unavailable.
    """
    entry = link(device_id)
    mac = entry['device_id']
    jitter_thr = float(thresholds.get('jitter_ms', 35)); loss_thr = float(thresholds.get('packet_loss_pct', 5))
    roles, severity_rank = {}, 0
    for role, rows in role_rows(mac).items():
        _, ip_col, jitter_col, loss_col = ROLES[role]
        jitter, loss = rows[jitter_col], rows[loss_col]
        conflicts = identity_conflicts(mac, role, sorted(rows[ip_col].unique().tolist()))
        indicators = []
        if conflicts['records']:
            indicators.append('IP address of this device observed with a different MAC address (consistent with spoofing; not proof)')
            severity_rank = max(severity_rank, 2)
        if float(jitter.median()) > jitter_thr:
            indicators.append('median jitter above threshold'); severity_rank = max(severity_rank, 1)
        if float(loss.median()) > loss_thr:
            indicators.append('median packet loss above threshold'); severity_rank = max(severity_rank, 1)
        roles[role] = {
            'role_label': ROLE_LABELS[role], 'flows': int(len(rows)),
            'jitter_ms': {'column': jitter_col, 'median': round(float(jitter.median()), 4), 'p95': round(float(jitter.quantile(.95)), 4),
                          'flows_above_threshold': int((jitter > jitter_thr).sum())},
            'packet_loss_pct': {'column': loss_col, 'median': round(float(loss.median()), 4), 'p95': round(float(loss.quantile(.95)), 4),
                                'flows_above_threshold': int((loss > loss_thr).sum())},
            'identity_conflicts': conflicts, 'indicators': indicators,
        }
    return {
        'device_id': mac, 'source': 'dataset', 'dataset': device_catalog.load_catalog()['dataset'],
        'thresholds': {'jitter_ms': jitter_thr, 'packet_loss_pct': loss_thr}, 'roles': roles,
        'severity': ['Info', 'Medium', 'High'][severity_rank],
        'unavailable': {'latency_ms': 'not recorded in the dataset', 'reconnects': 'not recorded in the dataset'},
        'rule': 'High if the device IP appears with another MAC in the same role; Medium if median jitter or packet loss exceeds the configured threshold; otherwise Info.',
        'uses_dataset_labels': False,
    }


@lru_cache(maxsize=1)
def _model(path: str, mtime: float):
    import joblib
    return joblib.load(path)


def model_bundle():
    if not MODEL_PATH.exists():
        raise FileNotFoundError(f'Model not found: {MODEL_PATH}')
    return _model(str(MODEL_PATH), MODEL_PATH.stat().st_mtime)


def predict_records(device_id: str, record_index: int | None = None) -> dict:
    """Random Forest (DMP IoMT) predictions for the device's held-out test records."""
    entry = link(device_id)
    mac, tests, df = entry['device_id'], test_index(), frame()
    bundle = model_bundle(); model, features = bundle['model'], bundle['feature_columns']
    raw = _raw_features()
    base = {'device_id': mac, 'model': 'Random Forest (DMP IoMT, ml_model/medsecure_model.joblib)', 'dataset': device_catalog.load_catalog()['dataset'],
            'note': 'Prediction on a historical dataset record from the held-out test split; not a confirmed real-world attack.'}
    if record_index is not None:
        if record_index not in df.index:
            raise ValueError('Dataset record not found')
        row = df.loc[record_index]
        roles = [r for r, cols in ROLES.items() if row[cols[0]] == mac]
        if not roles:
            raise NotLinked(f'Record {record_index} does not belong to device {mac} (no SrcMac/DstMac match).')
        if record_index not in tests:
            raise PermissionError(f'Record {record_index} was used to train the model; predictions are only reported for held-out test records.')
        x = raw.loc[[record_index], features]
        pred = str(model.predict(x)[0])
        proba = {str(c): round(float(p), 6) for c, p in zip(model.classes_, model.predict_proba(x)[0])}
        actual = str(row[TARGET])
        return {**base, 'record_index': record_index, 'roles': roles, 'predicted_category': pred,
                'predicted_label': 'Benign' if pred == 'normal' else 'Attack', 'probabilities': proba,
                'dataset_category': actual, 'correct': pred == actual}
    per_role = {}
    for role, rows in role_rows(mac).items():
        idx = [i for i in rows.index if i in tests]
        if not idx:
            continue
        preds = model.predict(raw.loc[idx, features]).astype(str)
        actual = rows.loc[idx, TARGET].astype(str).to_numpy()
        predicted = {}
        for p in preds: predicted[p] = predicted.get(p, 0) + 1
        per_role[role] = {
            'role_label': ROLE_LABELS[role], 'held_out_records': len(idx),
            'predicted_categories': dict(sorted(predicted.items())),
            'predicted_attack': int(sum(p != 'normal' for p in preds)), 'predicted_benign': int(sum(p == 'normal' for p in preds)),
            'dataset_attack': int(sum(a != 'normal' for a in actual)), 'dataset_benign': int(sum(a == 'normal' for a in actual)),
            'agreement_with_labels': round(float((preds == actual).mean()), 4),
        }
    return {**base, 'roles': per_role}


@lru_cache(maxsize=1)
def _raw_frame(path: str, mtime: float):
    import pandas as pd
    return pd.read_csv(path)  # unmodified values, exactly as seen by the model at training time


def _raw_features():
    return _raw_frame(*_stamp())


def summary(registered_ids: list[str]) -> dict:
    df = frame()
    catalog = device_catalog.load_catalog()
    registered = {device_catalog.normalize_id(d) for d in registered_ids} & set(catalog['entities'])
    devices = []
    for mac in sorted(registered):
        for role, rows in role_rows(mac).items():
            devices.append({'device_id': mac, 'role': role, 'role_label': ROLE_LABELS[role], **_label_counts(rows)})
    linked = df['SrcMac'].isin(registered) | df['DstMac'].isin(registered)
    return {
        'dataset': catalog['dataset'], 'records': int(len(df)), 'columns': int(len(_raw_features().columns)),
        **{k: v for k, v in _label_counts(df).items() if k != 'records'},
        'feature_means': [{'feature': f, 'meaning': m, 'mean': round(float(df[f].mean()), 2)} for f, m in SUMMARY_FEATURES.items()],
        'registered_devices': devices,
        'records_linked_to_registered_devices': int(linked.sum()),
        'records_not_linked': int((~linked).sum()),
        'note': 'A flow can be linked to two registered devices (its source and its destination); per-device counts are reported by role.',
    }
