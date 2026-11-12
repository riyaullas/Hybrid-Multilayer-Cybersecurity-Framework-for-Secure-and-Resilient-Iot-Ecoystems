# Architecture

## Component responsibilities

- **React UI:** presentation, navigation, forms, tables, simulated scenario controls, and API errors. It does not calculate authoritative dashboard metrics.
- **FastAPI boundary:** request validation, authentication dependencies, role checks, HTTP status codes, and OpenAPI documentation.
- **SQLAlchemy / SQLite:** users, device inventory, one-time challenges, events, incidents, firmware metadata, settings, and audit rows.
- **Cryptographic service:** password hashing, HMAC-signed expiring JWTs, RSA-PSS/SHA-256 signatures, SHA-256 public-key fingerprints.
- **ML service:** reproducible synthetic data generation, Isolation Forest training/inference, and held-out synthetic metrics.
- **Simulation service (API route layer):** deterministic scenario parameters, event persistence, incident creation, and risk recalculation.
- **Risk service:** layer-specific evidence extraction, weighted score over evaluated layers, coverage, trust score, and explicit unevaluated layers.

```mermaid
flowchart LR
  UI[React + TypeScript UI] -->|HTTPS in deployment / HTTP local| API[FastAPI REST API]
  API --> AUTH[JWT + Role Checks]
  API --> DB[(SQLite / SQLAlchemy)]
  API --> CRYPTO[RSA-PSS / SHA-256]
  API --> ML[Isolation Forest]
  API --> DET[Communication + Credential Rules]
  CRYPTO --> EV[Persisted Security Events]
  ML --> EV
  DET --> EV
  EV --> RISK[Explainable Risk Engine]
  RISK --> INC[Incident Management]
  EV --> AUD[Audit Trail]
  INC --> DB
  AUD --> DB
  RISK --> DB
```

## Key flows

1. A user signs in; password verification occurs server-side and an expiring signed JWT is returned.
2. An authenticated request supplies a bearer token. The backend validates signature/expiry and resolves the active user. Administrator-only routes additionally check role.
3. A device challenge binds a cryptographic nonce, device ID, purpose, and expiry in canonical JSON. The simulated local signer signs the exact payload. Verification consumes the challenge and records success/failure.
4. Synthetic scenario APIs emit events and, when defined thresholds are crossed, incidents. Risk assessment uses persisted layer evidence and records an explainable snapshot event.
5. Dashboard values are aggregates over database records and change after simulations.

## Trust boundaries and assumptions

- Browser to API is untrusted; input is validated server-side.
- The local demo private-key directory is a simulation convenience, not a secure hardware boundary.
- Synthetic telemetry and network topology do not represent actual clinical devices or live packet data.
- SQLite and ordinary audit rows are suitable for local academic demonstration, not multi-tenant production operation.

## Device-centred integration

The registered **Device ID** is the single key that every module uses. Devices registered from the dataset use their MAC address as the Device ID, so the chain is:

```
datasets/my_data.csv row --(exact SrcMac / DstMac match)--> MAC address == Device ID --> devices row
      --> events (device_id FK) --> risk engine --> incidents (device_id) --> audit rows (resource / metadata.device_id) --> dashboard
```

Device data is reached through two backend services, never re-derived per page:

- `app/device_catalog.py`: which MAC addresses in the dataset can be registered (attacker-only MACs are excluded).
- `app/device_data.py`: a device's dataset flows by role, its held-out test records, communication indicators and Random Forest predictions.

No device attribute is copied into other tables. Events, incidents and audit rows store only the Device ID; MAC, IP and dataset roles are looked up from the device row and the catalogue.

### Roles are never merged

| Role | Matched column | Meaning | In this dataset |
|---|---|---|---|
| Traffic source | `SrcMac` | flows the device sent | `84:3a:4b:0f:5b:94` (14,272 flows, all labelled normal) |
| Traffic destination | `DstMac` | flows the device received | `b8:ca:3a:cf:0b:87` (all 16,318 flows, 2,046 labelled attack) |

Counts are always reported per role. A flow with two registered endpoints is counted once for each role, never summed into one device.

### Provenance of events

Every event carries `evidence.source`, shown in the UI:

| Source | `simulated` | Produced by |
|---|---|---|
| `dataset` | false | Communication analysis and Network Traffic AI on records in `my_data.csv` |
| `application` | false | In-app operations: challenge-response verification and the credential-misuse rule built on it |
| `simulation` | true | Guided demo / simulation table scenarios and Behavioral AI telemetry entered by the user |

Events recorded before this change have no `source` field and are reported from their `simulated` flag.

### Module integration

| Module | Data source | Device relationship | Genuine or simulated | Integration |
|---|---|---|---|---|
| Device Inventory | `my_data.csv` MACs | Device ID = MAC; IP from dataset | Genuine (dataset identity) | Dataset-link column and a **Trace** view per device (`GET /devices/{id}/trace`) |
| Device Authentication | Device row + RSA key | Challenge, signature and events keyed by Device ID | Application operation (signer is a local simulation) | Verification events tagged `application`; risk recalculated after each verification; the configured number of rejections within the window (default 5 in 10 minutes) raises one credential-misuse event and incident |
| Behavioral AI Lab | User-entered telemetry, synthetic baseline | Optional Device ID attribution | Simulated feature space | Result stored against the selected device and risk recalculated. The dataset has no CPU/memory/session fields, so values are not filled from dataset records |
| Communication Security | Device's own flows (`SrcJitter`/`DstJitter`, `pSrcLoss`/`pDstLoss`, IP/MAC pairs) | Exact MAC match per role | Genuine (dataset), rule-based | `POST /devices/{id}/communication-analysis`; feeds the risk engine's communication layer. Latency and reconnections are not in the dataset and are reported as unavailable. The scenario simulation remains alongside |
| Network Traffic Analysis | `my_data.csv` | Per registered device and role | Genuine (dataset labels) | `GET /traffic/summary` computes all figures (previously hard-coded) |
| Network Traffic AI (device) | Device's held-out flows | Exact MAC match per role | Genuine (dataset), ML prediction | `POST /devices/{id}/traffic-prediction` with the DMP IoMT Random Forest |
| Network Traffic AI (manual) | User-entered CICIoMT2024 features | None | Manual input | Unchanged; cannot be device-linked (see limitations) |
| Image-Based Detection | CICIoMT2024-derived 8×8 images | None | Model inference | Unchanged; marked as not device-linked |
| Guided Demo / Simulation Table / scenario pages | Scenario parameters | Target device chosen by the user | Simulated | Device selector added; events tagged `simulation` |
| Trust & Risk Engine | Latest event per layer for the device | Device ID | Mixed; each layer's evidence shows its source | Unchanged method; evidence now lists `source` and `simulated` |
| Security Incidents | Created by the rules above | Device ID | As the triggering event | Communication identity-conflict incidents are not duplicated while one is open |
| Audit Logs | All actions | `resource` = Device ID (simulations: `metadata.device_id`) | Genuine | Device prediction and communication analysis audited; trace view lists them |
| Overview | All of the above | Aggregated per device | Labelled by source | Dataset traffic per device, authentication activity by source, latest traffic predictions, event source counts |
| Network Topology | Device inventory | Device ID | Synthetic layout | Unchanged |
| Research Evaluation / Model Comparison | Existing experiment outputs | None | Unchanged | Not modified |

### Leakage control for device predictions

`ml_model/medsecure_model.joblib` was trained by `ml_model/train_model.py` on a stratified 80/20 split (`random_state=42`). `device_data.test_index()` reproduces that split from the dataset, and a test verifies it by reproducing the published 93.93% accuracy. Device-level predictions are made only on held-out test records. A request for a training record is refused (422), and `/research/dataset-predict` now reports whether a record is in the training or test split.

### Network Traffic AI predictions and the risk score

Device-level Random Forest predictions are stored as `Network traffic AI` events and shown in the trace view and the overview. They are **not** one of the five weighted risk layers, because adding a layer would change the published risk methodology and its weights. The dataset-derived communication analysis does feed the existing communication layer.

### Data limitations

- **No device-ID column in the dataset.** The MAC address is the only defensible device identifier. Only two non-attacker MACs exist, so at most two devices can be dataset-linked.
- **The dataset contains exactly three MAC addresses** (`SrcMac` and `DstMac` combined), one source IP, one destination IP and one destination port (1111). `Sport` and `Packet_num` vary per flow and identify flows, not devices.
- **The attacker MAC (`d8:9e:f3:95:02:75`)** is excluded on identity evidence, not because of its labels: it never uses an IP address of its own, only the sensor's `10.0.1.172`, which `84:3a:4b:0f:5b:94` used first (record 0). It sends only to the server, on the same port, with the same packet and byte sizes and copied vital signs, in 84 short bursts interleaved with the sensor's traffic. Its 2,046 attack labels (1,124 Spoofing, 922 Data Alteration) corroborate this. It is not registrable. Its flows appear on the sensor only as *identity conflicts* (same IP, different MAC), never as the sensor's own traffic.
- **The CICIoMT2024 models (Network Traffic AI manual form, CNN image detection)** use features that `my_data.csv` does not contain, and the CICIoMT2024 data has no device identifiers. Linking them to a device would need a capture of the registered device's traffic with CICIoMT2024 features (or images generated from it) and a manifest recording the device MAC.
- **Behavioral AI** uses a synthetic telemetry feature space (CPU, memory, sessions). Device-specific behaviour would need real telemetry from the device with those fields.
- **Firmware and credential scenarios** remain simulations. The credential-misuse rule is the exception: it now also fires on real in-app signature rejections.
- **Vital-sign columns** contain zeros in some rows (for example `Resp_Rate` = 0 in 869 rows). These are not displayed as observations.
- **`Packet_num`** is a feature of the existing Random Forest. It is a running record counter, which can make attacks easier to separate than in real deployment. The model was not retrained; treat its metrics with this in mind.
- **Devices registered before dataset-based registration** (for example `SIM-006`) keep working but have no dataset records. The trace view says so explicitly.
