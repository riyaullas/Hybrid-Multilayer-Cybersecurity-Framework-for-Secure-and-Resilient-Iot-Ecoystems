
import { useEffect, useState } from 'react';
import { Activity, AlertTriangle, ShieldCheck } from 'lucide-react';
import { api } from './services/api';

const features = [
  'Header_Length', 'Protocol Type', 'Duration', 'Rate', 'Srate',
  'Drate', 'fin_flag_number', 'syn_flag_number', 'rst_flag_number',
  'psh_flag_number', 'ack_flag_number', 'ece_flag_number',
  'cwr_flag_number', 'ack_count', 'syn_count', 'fin_count',
  'rst_count', 'HTTP', 'HTTPS', 'DNS', 'Telnet', 'SMTP',
  'SSH', 'IRC', 'TCP', 'UDP', 'DHCP', 'ARP', 'ICMP', 'IGMP',
  'IPv', 'LLC', 'Tot sum', 'Min', 'Max', 'AVG', 'Std',
  'Tot size', 'IAT', 'Number', 'Magnitue', 'Radius',
  'Covariance', 'Variance', 'Weight'
];

const PAGE = 10;

// Device-linked predictions: the registered Device ID (a dataset MAC address) selects the
// device's own held-out flows in my_data.csv, scored by the DMP IoMT Random Forest.
function DeviceTrafficAI() {
  const [devices, setDevices] = useState<any[]>([]);
  const [device, setDevice] = useState('');
  const [traffic, setTraffic] = useState<any>(null);
  const [offset, setOffset] = useState(0);
  const [batch, setBatch] = useState<any>(null);
  const [single, setSingle] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState('');

  useEffect(() => {
    api<any>('/devices')
      .then(r => {
        const linked = r.items.filter((d: any) => d.dataset_linked);
        setDevices(linked);
        if (linked.length) setDevice(linked[0].device_id);
      })
      .catch(e => setError(e.message));
  }, []);

  useEffect(() => {
    if (!device) return;
    setTraffic(null);
    api<any>(`/devices/${device}/traffic?split=test&limit=${PAGE}&offset=${offset}`)
      .then(setTraffic)
      .catch(e => setError(e.message));
  }, [device, offset]);

  async function predictAll() {
    setBusy('batch'); setError('');
    try { setBatch(await api(`/devices/${device}/traffic-prediction`, { method: 'POST', body: JSON.stringify({}) })); }
    catch (e: any) { setError(e.message); }
    finally { setBusy(''); }
  }

  async function predictOne(record_index: number) {
    setBusy(String(record_index)); setError('');
    try { setSingle(await api(`/devices/${device}/traffic-prediction`, { method: 'POST', body: JSON.stringify({ record_index }) })); }
    catch (e: any) { setError(e.message); }
    finally { setBusy(''); }
  }

  const records = traffic?.records;

  return (
    <section className="panel">
      <div className="panel-head">
        <h3>Registered device traffic (dataset records)</h3>
      </div>
      <div style={{ padding: '0 19px 15px' }}>
        <p className="muted">
          Flows are linked to the selected device by an exact MAC-address match (SrcMac when the device sends, DstMac when it receives) in my_data.csv.
          Predictions use the DMP IoMT Random Forest (ml_model/medsecure_model.joblib) and are only made on the held-out 20% test split, so no training record is scored.
          The CICIoMT2024 model below cannot be used here: my_data.csv does not contain its 45 input features.
        </p>
        {devices.length ? (
          <label className="field-label">
            Dataset-linked device
            <select value={device} onChange={e => { setDevice(e.target.value); setOffset(0); setBatch(null); setSingle(null); }}>
              {devices.map(d => (
                <option key={d.device_id} value={d.device_id}>{d.name} ({d.device_id})</option>
              ))}
            </select>
          </label>
        ) : (
          <p className="muted">No dataset-linked devices are registered. Register one from Device Inventory.</p>
        )}
        <button className="primary" onClick={predictAll} disabled={!device || !!busy}>
          <Activity size={16} /> {busy === 'batch' ? 'Predicting…' : 'Predict all held-out flows for this device'}
        </button>
      </div>

      {error && <div className="error-box" style={{ margin: 15 }}>{error}</div>}

      {batch && (
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th>Role</th><th>Held-out flows</th><th>Predicted attack</th><th>Predicted benign</th><th>Labelled attack</th><th>Labelled benign</th><th>Agreement with labels</th></tr>
            </thead>
            <tbody>
              {Object.values(batch.roles).map((r: any) => (
                <tr key={r.role_label}>
                  <td>{r.role_label}</td><td>{r.held_out_records}</td><td>{r.predicted_attack}</td><td>{r.predicted_benign}</td>
                  <td>{r.dataset_attack}</td><td>{r.dataset_benign}</td><td>{(r.agreement_with_labels * 100).toFixed(2)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted" style={{ margin: 15 }}>{batch.note} Recorded as event #{batch.event_id} for {batch.device_id}.</p>
        </div>
      )}

      {records && (
        <>
          <div className="panel-head"><h3>Held-out flows · {records.role} · {records.total.toLocaleString()} records</h3></div>
          <div className="table-scroll">
            <table>
              <thead>
                <tr><th>Record</th><th>Source</th><th>Destination</th><th>Flags</th><th>Packets</th><th>Bytes</th><th>Rate</th><th>Dataset category</th><th></th></tr>
              </thead>
              <tbody>
                {records.items.map((r: any) => (
                  <tr key={r.record_index}>
                    <td>{r.record_index}</td>
                    <td>{r.SrcAddr} · {r.SrcMac}</td>
                    <td>{r.DstAddr} · {r.DstMac}</td>
                    <td>{r.Flgs}</td><td>{r.TotPkts}</td><td>{r.TotBytes}</td><td>{Number(r.Rate).toFixed(2)}</td>
                    <td>{r.attack_category}</td>
                    <td>
                      <button className="secondary" disabled={!!busy} onClick={() => predictOne(r.record_index)}>
                        {busy === String(r.record_index) ? '…' : 'Predict'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="button-row" style={{ padding: '0 15px' }}>
            <button className="secondary" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>Previous</button>
            <button className="secondary" disabled={offset + PAGE >= records.total} onClick={() => setOffset(offset + PAGE)}>Next</button>
          </div>
        </>
      )}

      {single && (
        <div className="notice" style={{ margin: 15, display: 'block' }}>
          <b>Record {single.record_index}: predicted {single.predicted_category} ({single.predicted_label})</b>
          {' '}· dataset category {single.dataset_category} · {single.correct ? 'matches' : 'does not match'} the dataset label.
          <br />
          Model output scores: {Object.entries(single.probabilities).map(([k, v]) => `${k} ${(Number(v) * 100).toFixed(1)}%`).join(', ')} (not calibrated probabilities).
          <br />
          {single.note}
        </div>
      )}
    </section>
  );
}

export default function NetworkDetection() {
  const [sample, setSample] = useState<Record<string, string>>(
    Object.fromEntries(features.map((feature) => [feature, '0']))
  );
  const [result, setResult] = useState<any>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  async function analyze() {
    setBusy(true);
    setError('');
    setResult(null);

    try {
      const numericSample = Object.fromEntries(
        features.map((feature) => {
          const value = sample[feature].trim();

          if (value === '' || !Number.isFinite(Number(value))) {
            throw new Error(`Enter a valid numeric value for ${feature}.`);
          }

          return [feature, Number(value)];
        })
      );

      const response = await api('/analysis/network-traffic', {
        method: 'POST',
        body: JSON.stringify({ sample: numericSample })
      });

      setResult(response);
    } catch (e: any) {
      setError(e.message || 'Network traffic analysis failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <div className="page-heading">
        <div>
          <div className="eyebrow">MACHINE LEARNING / NETWORK SECURITY</div>
          <h1>Network Traffic Detection</h1>
          <p>
            Classify a numeric network-flow sample using the trained
            Random Forest model.
          </p>
        </div>
      </div>

      <DeviceTrafficAI />

      <div className="notice">
        <AlertTriangle size={16} />
        <span>
          <b>Manual CICIoMT2024 flow (not device-linked).</b> Research prototype. Enter values from the same feature definitions
          and units used during training. Zero-filled defaults are placeholders,
          not a real traffic sample.
        </span>
      </div>

      <section className="panel">
        <div className="panel-head">
          <h3>Network flow features ({features.length})</h3>
        </div>

        <div className="feature-form">
          {features.map((feature) => (
            <label key={feature}>
              {feature}
              <input
                type="number"
                step="any"
                value={sample[feature]}
                onChange={(e) =>
                  setSample((previous) => ({
                    ...previous,
                    [feature]: e.target.value
                  }))
                }
              />
            </label>
          ))}
        </div>

        <button className="primary" onClick={analyze} disabled={busy}>
          <Activity size={16} />
          {busy ? 'Analyzing...' : 'Analyze network traffic'}
        </button>
      </section>

      {error && <div className="error-box">{error}</div>}

      {result && (
        <section className="panel">
          <div className="panel-head">
            <h3>Classification result</h3>
          </div>

          <div className="notice">
            {result.classification === 'Benign' ? (
              <ShieldCheck size={20} />
            ) : (
              <AlertTriangle size={20} />
            )}
            <span>
              <b>Prediction: {result.classification}</b>
              <br />
              Model: {result.model}
              <br />
              Features: {result.feature_count}
            </span>
          </div>

          {result.probabilities && (
            <>
              <h3>Model output scores</h3>
              {Object.entries(result.probabilities).map(([label, score]) => (
                <div key={label} className="setting-row">
                  <span>{label}</span>
                  <b>{(Number(score) * 100).toFixed(2)}%</b>
                </div>
              ))}
              <p className="muted">
                These scores are model outputs, not calibrated probabilities
                of a real attack.
              </p>
            </>
          )}

          <p className="muted">{result.warning}</p>
        </section>
      )}
    </div>
  );
}
