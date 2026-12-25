import React, { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Cpu,
  EyeOff,
  FileCode2,
  Fingerprint,
  Layers,
  Lock,
  Radar,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import AuroraGrid from './components/reactbits/AuroraGrid.jsx';
import ClickSpark from './components/reactbits/ClickSpark.jsx';
import CountUp from './components/reactbits/CountUp.jsx';
import DecryptedText from './components/reactbits/DecryptedText.jsx';
import FloatingDock from './components/reactbits/FloatingDock.jsx';
import ShinyText from './components/reactbits/ShinyText.jsx';
import SpotlightCard from './components/reactbits/SpotlightCard.jsx';

function formatUtcTime(iso) {
  try {
    return new Date(iso).toISOString().slice(11, 19);
  } catch {
    return '--';
  }
}

const DOCK_ITEMS = [
  { id: 'overview', label: 'Overview', icon: Shield },
  { id: 'analyzer', label: 'ELAI XAI', icon: Radar },
  { id: 'alerts', label: 'Alerts', icon: AlertTriangle },
  { id: 'forensics', label: 'Forensics', icon: Lock },
  { id: 'diagnostics', label: 'Edge Specs', icon: Cpu },
];

export default function App() {
  const [health, setHealth] = useState(null);
  const [backendOffline, setBackendOffline] = useState(false);
  const [ghostMode, setGhostMode] = useState(false);

  const [metrics, setMetrics] = useState(null);
  const [layers, setLayers] = useState([]);
  const [samples, setSamples] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blockchain, setBlockchain] = useState({ blocks: [], verification: {} });
  const [deception, setDeception] = useState({ traps: [], recent_captures: [] });

  const [mode, setMode] = useState('preset');
  const [selectedSampleIdx, setSelectedSampleIdx] = useState(0);
  const [sequenceJson, setSequenceJson] = useState('');
  const [sourceIp, setSourceIp] = useState('192.168.10.14');
  const [destPort, setDestPort] = useState('80');
  const [formError, setFormError] = useState('');

  const [verdict, setVerdict] = useState(null);
  const [verdictSeq, setVerdictSeq] = useState(0);
  const [alertFilter, setAlertFilter] = useState('all');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [busyInfer, setBusyInfer] = useState(false);
  const [busySimulate, setBusySimulate] = useState(false);
  const [chainVerifyLabel, setChainVerifyLabel] = useState('Verify SHA-256 chain');

  const fetchHealth = useCallback(async () => {
    try {
      const resp = await fetch('/api/health');
      if (!resp.ok) throw new Error('offline');
      const data = await resp.json();
      setHealth(data);
      setGhostMode(Boolean(data.ghost_mode));
      setBackendOffline(false);
    } catch {
      setBackendOffline(true);
    }
  }, []);

  const fetchMetrics = useCallback(async () => {
    try {
      const resp = await fetch('/api/metrics');
      if (resp.ok) setMetrics(await resp.json());
    } catch {
      // ignore transient poll errors
    }
  }, []);

  const fetchArchitecture = useCallback(async () => {
    try {
      const resp = await fetch('/api/architecture');
      if (resp.ok) {
        const data = await resp.json();
        setLayers(data.layers || []);
      }
    } catch {
      // ignore
    }
  }, []);

  const fetchAlerts = useCallback(async (filterVal = alertFilter) => {
    try {
      const resp = await fetch(`/api/alerts?filter_type=${encodeURIComponent(filterVal)}&limit=50`);
      if (resp.ok) {
        const data = await resp.json();
        setAlerts(data.alerts || []);
      }
    } catch {
      // ignore
    }
  }, [alertFilter]);

  const fetchBlockchain = useCallback(async () => {
    try {
      const resp = await fetch('/api/blockchain?limit=8');
      if (resp.ok) setBlockchain(await resp.json());
    } catch {
      // ignore
    }
  }, []);

  const fetchDeception = useCallback(async () => {
    try {
      const resp = await fetch('/api/deception');
      if (resp.ok) setDeception(await resp.json());
    } catch {
      // ignore
    }
  }, []);

  const fetchSamples = useCallback(async () => {
    try {
      const resp = await fetch('/api/samples');
      if (!resp.ok) return;
      const data = await resp.json();
      const list = data.samples || [];
      setSamples(list);
      if (list.length > 0) {
        setSelectedSampleIdx(0);
        setSequenceJson(JSON.stringify(list[0].sequence));
        if (list[0].dest_port) setDestPort(String(list[0].dest_port));
      }
    } catch {
      // ignore
    }
  }, []);

  const refreshAll = useCallback(async () => {
    await Promise.all([
      fetchMetrics(),
      fetchArchitecture(),
      fetchAlerts(alertFilter),
      fetchBlockchain(),
      fetchDeception(),
    ]);
  }, [fetchMetrics, fetchArchitecture, fetchAlerts, alertFilter, fetchBlockchain, fetchDeception]);

  useEffect(() => {
    Promise.all([fetchHealth(), fetchSamples(), refreshAll()]);
  }, [fetchHealth, fetchSamples, refreshAll]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const id = setInterval(() => {
      refreshAll();
    }, 4000);
    return () => clearInterval(id);
  }, [autoRefresh, refreshAll]);

  const handleSampleChange = (idx) => {
    setSelectedSampleIdx(idx);
    const sample = samples[idx];
    if (!sample) return;
    setSequenceJson(JSON.stringify(sample.sequence));
    if (sample.dest_port) setDestPort(String(sample.dest_port));
  };

  const handleInfer = async (e) => {
    e.preventDefault();
    setFormError('');
    let sequence;

    if (mode === 'preset') {
      const sample = samples[selectedSampleIdx];
      if (!sample) {
        setFormError('Please select a valid CICIDS2017 traffic sample.');
        return;
      }
      sequence = sample.sequence;
    } else {
      try {
        sequence = JSON.parse(sequenceJson);
      } catch {
        setFormError('Invalid JSON format. Provide a 2D array like [[10, 20.5, 4500], ...].');
        return;
      }
    }

    setBusyInfer(true);
    try {
      const resp = await fetch('/infer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sequence,
          source_ip: sourceIp.trim() || '192.168.10.14',
          dest_port: Number(destPort) || 80,
          protocol: 'TCP',
          source: 'reactbits-dashboard',
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFormError(data.detail || 'Inference failed.');
        return;
      }
      setVerdict(data);
      setVerdictSeq((n) => n + 1);
      await refreshAll();
    } catch {
      setFormError('Could not reach inference endpoint.');
    } finally {
      setBusyInfer(false);
    }
  };

  const handleSimulate = async () => {
    setBusySimulate(true);
    try {
      const resp = await fetch('/api/simulate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ count: 8 }),
      });
      if (resp.ok) {
        const data = await resp.json();
        if (data.results && data.results.length > 0) {
          setVerdict(data.results[data.results.length - 1]);
          setVerdictSeq((n) => n + 1);
        }
        await refreshAll();
      }
    } finally {
      setBusySimulate(false);
    }
  };

  const handleToggleGhost = async () => {
    try {
      const resp = await fetch('/api/ghost-mode', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled: !ghostMode }),
      });
      if (resp.ok) {
        const data = await resp.json();
        setGhostMode(Boolean(data.ghost_mode));
        await refreshAll();
      }
    } catch {
      // ignore
    }
  };

  const handleVerifyChain = async () => {
    setChainVerifyLabel('Verifying...');
    try {
      const resp = await fetch('/api/blockchain/verify', { method: 'POST' });
      if (resp.ok) {
        const res = await resp.json();
        setChainVerifyLabel(res.valid ? 'Verified intact' : 'Tamper detected');
        await fetchBlockchain();
        setTimeout(() => setChainVerifyLabel('Verify SHA-256 chain'), 2400);
        return;
      }
    } catch {
      // ignore
    }
    setChainVerifyLabel('Verify SHA-256 chain');
  };

  const handleTriggerTrap = async () => {
    await fetch('/api/deception/trigger', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        trap_id: 'trap-ssh',
        source_ip: '172.16.0.99',
        notes: 'Port 2222 SSH honeypot probe logged',
      }),
    });
    await refreshAll();
  };

  const handleClearAlerts = async () => {
    await fetch('/api/alerts', { method: 'DELETE' });
    await refreshAll();
  };

  const handleInspectRow = (item) => {
    setVerdict(item);
    setVerdictSeq((n) => n + 1);
    if (item.sequence) setSequenceJson(JSON.stringify(item.sequence));
    if (item.source_ip) setSourceIp(item.source_ip);
    if (item.dest_port) setDestPort(String(item.dest_port));
    const el = document.getElementById('analyzer');
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const rt = metrics?.runtime || {};
  const ev = metrics?.evaluation || {};
  const bc = metrics?.blockchain || {};
  const eff = ev?.edge_efficiency || {};
  const cm = ev?.confusion_matrix || [
    [0, 0],
    [0, 0],
  ];

  const statusText = backendOffline
    ? 'Backend unreachable'
    : health?.loki_connected
      ? 'ELAI engine online, Loki connected'
      : 'ELAI engine online, local audit buffer';

  const isVerdictThreat = Boolean(verdict?.is_threat);
  const attnWeights = verdict?.xai?.attention_weights || [];
  const maxAttn = Math.max(...attnWeights, 0.01);

  return (
    <ClickSpark sparkColor={ghostMode ? '#fbbf24' : '#38bdf8'}>
      <AuroraGrid ghostMode={ghostMode} />

      <div className="app-shell">
        {/* Top Operational Bar */}
        <header className="topbar" id="overview">
          <div className="brand-group">
            <div className="brand-icon" aria-hidden="true">
              <Shield size={20} />
            </div>
            <div>
              <h1 className="brand-title">
                <DecryptedText text="KAVACH AI v2" speed={24} />
                <span className={`status-pill ${backendOffline ? 'offline' : 'online'}`}>
                  {statusText}
                </span>
              </h1>
              <p className="brand-sub">
                <ShinyText disabled={backendOffline}>
                  ELAI Hybrid 1D-CNN + LSTM + Temporal Attention SOC Console
                </ShinyText>
              </p>
            </div>
          </div>

          <div className="topbar-actions">
            <button
              type="button"
              className={`btn ${ghostMode ? 'btn-ghost-active' : ''}`}
              role="switch"
              aria-checked={ghostMode}
              onClick={handleToggleGhost}
            >
              <EyeOff size={16} aria-hidden="true" />
              <span>{ghostMode ? 'Ghost mode: Stealth' : 'Ghost mode: Off'}</span>
            </button>

            <button
              type="button"
              className="btn btn-primary"
              onClick={handleSimulate}
              disabled={busySimulate}
            >
              <Zap size={16} aria-hidden="true" />
              <span>{busySimulate ? 'Simulating...' : 'Simulate 8 flows'}</span>
            </button>

            <a href="/docs" className="btn" target="_blank" rel="noreferrer">
              <FileCode2 size={16} aria-hidden="true" />
              <span>API Docs</span>
            </a>
          </div>
        </header>

        {/* KPI Summary Strip */}
        <section className="kpi-grid" aria-label="Operational metrics">
          <SpotlightCard className="kpi-card">
            <div className="kpi-top">
              <span className="kpi-label">Flows Analyzed</span>
              <Activity size={17} className="kpi-icon" aria-hidden="true" />
            </div>
            <p className="kpi-value tabular">
              <CountUp to={rt.total_inferences || 0} />
            </p>
            <p className="kpi-sub">{rt.benign_count || 0} benign flows verified</p>
          </SpotlightCard>

          <SpotlightCard className="kpi-card" spotlightColor="rgba(251, 113, 133, 0.16)">
            <div className="kpi-top">
              <span className="kpi-label">Threats Detected</span>
              <ShieldAlert size={17} className="kpi-icon" style={{ color: '#fb7185' }} aria-hidden="true" />
            </div>
            <p className="kpi-value threat tabular">
              <CountUp to={rt.threats_detected || 0} />
            </p>
            <p className="kpi-sub">
              {Number(rt.threat_rate || 0).toFixed(1)}% threat rate
            </p>
          </SpotlightCard>

          <SpotlightCard className="kpi-card" spotlightColor="rgba(52, 211, 153, 0.16)">
            <div className="kpi-top">
              <span className="kpi-label">ELAI Validation Accuracy</span>
              <ShieldCheck size={17} className="kpi-icon" style={{ color: '#34d399' }} aria-hidden="true" />
            </div>
            <p className="kpi-value ok tabular">
              {ev.accuracy ? <CountUp to={ev.accuracy * 100} decimals={2} suffix="%" /> : '--'}
            </p>
            <p className="kpi-sub">
              {eff.int8_size_kb
                ? `${eff.int8_size_kb} KB INT8 (${eff.size_reduction_pct}% smaller)`
                : 'ONNX Runtime Edge Ready'}
            </p>
          </SpotlightCard>

          <SpotlightCard className="kpi-card" spotlightColor="rgba(168, 85, 247, 0.16)">
            <div className="kpi-top">
              <span className="kpi-label">Forensic Ledger</span>
              <Fingerprint size={17} className="kpi-icon" style={{ color: '#c084fc' }} aria-hidden="true" />
            </div>
            <p className="kpi-value tabular">
              <CountUp to={bc.blocks || 0} suffix=" blocks" />
            </p>
            <p className="kpi-sub">
              {bc.valid === false ? 'Integrity alert' : 'SHA-256 chain verified'}
            </p>
          </SpotlightCard>
        </section>

        {/* 6-Layer Decentralized Defense Architecture */}
        <SpotlightCard as="section" className="panel" aria-label="Six-layer defense architecture">
          <div className="panel-header">
            <div className="panel-title-wrap">
              <Layers size={18} style={{ color: '#38bdf8' }} aria-hidden="true" />
              <h2 className="panel-title">6-Layer Decentralized Cyber Defense Fabric</h2>
            </div>
            <span className="panel-meta">{layers.length || 6} operational planes</span>
          </div>
          <div className="layer-grid">
            {layers.map((layer) => {
              const badgeCls =
                layer.status === 'stealth'
                  ? 'stealth'
                  : layer.status === 'local-buffer'
                    ? 'warn'
                    : '';
              return (
                <div className="layer-cell" key={layer.layer}>
                  <div className="layer-top">
                    <span className="layer-name">
                      L{layer.layer} {layer.name}
                    </span>
                    <span className={`layer-badge ${badgeCls}`}>{layer.status}</span>
                  </div>
                  <p className="layer-desc">{layer.summary}</p>
                </div>
              );
            })}
          </div>
        </SpotlightCard>

        {/* Main Workspace: Analyzer + Explainable Verdict */}
        <section className="grid-two" id="analyzer" aria-label="Sequence analyzer and XAI verdict">
          <SpotlightCard className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <div className="panel-title-wrap">
                <Terminal size={18} style={{ color: '#38bdf8' }} aria-hidden="true" />
                <h2 className="panel-title">ELAI Sequence Analyzer</h2>
              </div>
              <div className="tabs" role="tablist" aria-label="Input mode">
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'preset'}
                  className={`tab-btn ${mode === 'preset' ? 'active' : ''}`}
                  onClick={() => {
                    setMode('preset');
                    setFormError('');
                  }}
                >
                  CICIDS2017 Samples
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'custom'}
                  className={`tab-btn ${mode === 'custom' ? 'active' : ''}`}
                  onClick={() => {
                    setMode('custom');
                    setFormError('');
                  }}
                >
                  Custom JSON
                </button>
              </div>
            </div>

            <form className="form-stack" onSubmit={handleInfer}>
              {mode === 'preset' ? (
                <div className="field">
                  <label htmlFor="sample-select">Captured Flow Sequence (10 timesteps x 3 features)</label>
                  <select
                    id="sample-select"
                    className="select"
                    value={selectedSampleIdx}
                    onChange={(e) => handleSampleChange(Number(e.target.value))}
                  >
                    {samples.length === 0 && <option value={0}>Loading samples...</option>}
                    {samples.map((s, idx) => (
                      <option key={`${s.name}-${idx}`} value={idx}>
                        {s.name} [Ground truth: {s.ground_truth}]
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div className="field">
                  <label htmlFor="sequence-json">Custom 10x3 Sequence Matrix JSON</label>
                  <textarea
                    id="sequence-json"
                    className="textarea"
                    value={sequenceJson}
                    onChange={(e) => setSequenceJson(e.target.value)}
                    placeholder="[[10, 20.5, 4500], ...]"
                  />
                </div>
              )}

              <div className="field-row">
                <div className="field">
                  <label htmlFor="source-ip">Source IPv4</label>
                  <input
                    id="source-ip"
                    type="text"
                    className="input tabular"
                    value={sourceIp}
                    onChange={(e) => setSourceIp(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="dest-port">Destination Port</label>
                  <input
                    id="dest-port"
                    type="number"
                    min="1"
                    max="65535"
                    className="input tabular"
                    value={destPort}
                    onChange={(e) => setDestPort(e.target.value)}
                  />
                </div>
              </div>

              {formError && <div className="form-error" role="alert">{formError}</div>}

              <button type="submit" className="btn btn-primary" disabled={busyInfer}>
                <Radar size={16} aria-hidden="true" />
                <span>{busyInfer ? 'Running ONNX + Captum XAI...' : 'Run ELAI inference'}</span>
              </button>
            </form>
          </SpotlightCard>

          <SpotlightCard
            className="panel"
            style={{ marginBottom: 0 }}
            spotlightColor={
              verdict
                ? isVerdictThreat
                  ? 'rgba(251, 113, 133, 0.16)'
                  : 'rgba(52, 211, 153, 0.16)'
                : 'rgba(56, 189, 248, 0.14)'
            }
          >
            <div className="panel-header">
              <div className="panel-title-wrap">
                <ShieldCheck size={18} style={{ color: '#38bdf8' }} aria-hidden="true" />
                <h2 className="panel-title">Explainable Verdict & Captum XAI</h2>
              </div>
              <span className="panel-meta tabular">
                {verdict ? `${verdict.latency_ms} ms` : 'Awaiting inference'}
              </span>
            </div>

            {!verdict ? (
              <div className="verdict-empty">
                <div>
                  <p style={{ margin: '0 0 6px', color: '#cbd5e1', fontWeight: 600 }}>
                    No flow inspected yet
                  </p>
                  <p style={{ margin: 0 }}>
                    Run ELAI inference, simulate a burst, or click any row in the Live Alert Feed.
                  </p>
                </div>
              </div>
            ) : (
              <div>
                <div className="verdict-summary">
                  <div className="verdict-box">
                    <span className="verdict-box-label">Classification</span>
                    <span className={`verdict-box-val ${isVerdictThreat ? 'threat' : 'ok'}`}>
                      <DecryptedText
                        text={String(verdict.prediction || 'Unknown')}
                        triggerKey={verdictSeq}
                        speed={22}
                      />
                    </span>
                  </div>
                  <div className="verdict-box">
                    <span className="verdict-box-label">Confidence / Sigma</span>
                    <span className="verdict-box-val tabular">
                      {(Number(verdict.confidence || 0) * 100).toFixed(1)}% ({verdict.xai?.anomaly_score ?? 0}s)
                    </span>
                  </div>
                  <div className="verdict-box">
                    <span className="verdict-box-label">Autonomous Action</span>
                    <span className="verdict-box-val">
                      {verdict.defense?.action || 'Monitor'}
                    </span>
                  </div>
                </div>

                <div className="spec-row" style={{ marginBottom: 12 }}>
                  <span className="spec-key">MITRE ATT&CK Mapping</span>
                  <span className="spec-val">
                    {verdict.defense?.mitre && verdict.defense.mitre.technique_id !== 'N/A'
                      ? `${verdict.defense.mitre.technique_id} (${verdict.defense.mitre.technique_name})`
                      : 'Benign baseline'}
                  </span>
                </div>

                <div className="xai-section-title">
                  <span>{verdict.xai?.method || 'Feature Attribution (Captum FeatureAblation)'}</span>
                  <span className="tabular">Impact score</span>
                </div>
                <div className="attr-list">
                  {(verdict.xai?.feature_attributions || []).map((a) => {
                    const pct = Math.min(100, Math.round(Math.abs(a.normalized || 0) * 100));
                    const fillCls =
                      a.impact >= 0 ? (isVerdictThreat ? 'threat' : 'ok') : 'accent';
                    return (
                      <div key={a.feature}>
                        <div className="attr-labels">
                          <span>{a.feature}</span>
                          <span className="tabular">
                            {a.impact >= 0 ? '+' : ''}
                            {Number(a.impact || 0).toFixed(4)}
                          </span>
                        </div>
                        <div className="attr-track">
                          <div className={`attr-fill ${fillCls}`} style={{ width: `${pct}%` }} />
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="xai-section-title">
                  <span>10-Step Temporal Attention Heatmap</span>
                  <span className="tabular">Peak: T{verdict.xai?.peak_timestep ?? 1}</span>
                </div>
                <div className="attn-grid">
                  {attnWeights.map((w, idx) => {
                    const alpha = (0.14 + 0.64 * (w / maxAttn)).toFixed(2);
                    const bg = isVerdictThreat
                      ? `rgba(251, 113, 133, ${alpha})`
                      : `rgba(56, 189, 248, ${alpha})`;
                    return (
                      <div className="attn-cell" key={idx} style={{ backgroundColor: bg }}>
                        <span className="attn-step">T{idx + 1}</span>
                        <span className="attn-val">{Math.round(w * 100)}%</span>
                      </div>
                    );
                  })}
                </div>

                {verdict.xai?.rationale && (
                  <div className="rationale-box">{verdict.xai.rationale}</div>
                )}

                {verdict.guardrails && (
                  <div className="guardrail-bar" aria-label="Anti-hallucination guardrails">
                    <span className="guardrail-tag">
                      Grounding: {verdict.guardrails.grounding_verified ? 'Verified' : 'Checked'}
                    </span>
                    <span className="guardrail-tag">
                      Sanitized: {verdict.guardrails.input_sanitized ? 'Clean' : 'Corrected'}
                    </span>
                    {verdict.guardrails.abstained && (
                      <span className="guardrail-tag" style={{ color: '#fbbf24', borderColor: 'rgba(251,191,36,0.4)' }}>
                        Low-confidence abstention active
                      </span>
                    )}
                  </div>
                )}
              </div>
            )}
          </SpotlightCard>
        </section>

        {/* Live Telemetry & Alert Feed */}
        <SpotlightCard as="section" className="panel" id="alerts" aria-label="Live alert feed">
          <div className="panel-header">
            <div className="panel-title-wrap">
              <AlertTriangle size={18} style={{ color: '#fb7185' }} aria-hidden="true" />
              <h2 className="panel-title">Live Telemetry & Alert Stream</h2>
            </div>

            <div className="controls-inline">
              <div className="tabs" role="tablist" aria-label="Alert filter">
                {['all', 'threats', 'benign'].map((f) => (
                  <button
                    key={f}
                    type="button"
                    role="tab"
                    aria-selected={alertFilter === f}
                    className={`tab-btn ${alertFilter === f ? 'active' : ''}`}
                    onClick={() => {
                      setAlertFilter(f);
                      fetchAlerts(f);
                    }}
                  >
                    {f.charAt(0).toUpperCase() + f.slice(1)}
                  </button>
                ))}
              </div>

              <label className="checkbox-label">
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => setAutoRefresh(e.target.checked)}
                />
                <span>Auto-poll (4s)</span>
              </label>

              <button type="button" className="btn" onClick={refreshAll}>
                <RefreshCw size={15} aria-hidden="true" />
                <span>Refresh</span>
              </button>

              <button type="button" className="btn btn-danger" onClick={handleClearAlerts}>
                <Trash2 size={15} aria-hidden="true" />
                <span>Clear</span>
              </button>
            </div>
          </div>

          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>UTC Time</th>
                  <th>Mesh Node</th>
                  <th>Source : Port</th>
                  <th>Verdict</th>
                  <th>Confidence</th>
                  <th>Response</th>
                  <th>Block Hash</th>
                </tr>
              </thead>
              <tbody>
                {alerts.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="table-empty">
                      No telemetry events match this filter yet. Run a simulation or start live_sniffer.py.
                    </td>
                  </tr>
                ) : (
                  alerts.map((item) => (
                    <tr
                      key={`${item.id}-${item.timestamp}`}
                      className="clickable"
                      onClick={() => handleInspectRow(item)}
                    >
                      <td className="tabular">{item.id}</td>
                      <td className="tabular">{formatUtcTime(item.timestamp)}</td>
                      <td>{item.mesh_node || 'Mesh Node 1'}</td>
                      <td className="tabular">
                        {item.source_ip}:{item.dest_port}
                      </td>
                      <td>
                        <span className={`badge ${item.is_threat ? 'threat' : 'benign'}`}>
                          {item.prediction}
                        </span>
                      </td>
                      <td className="tabular">{(Number(item.confidence || 0) * 100).toFixed(1)}%</td>
                      <td>{item.defense?.action || 'Monitor'}</td>
                      <td>
                        <code>{item.blockchain_hash || '--'}</code>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </SpotlightCard>

        {/* Blockchain Forensics + Deception Network */}
        <section className="grid-two-even" id="forensics" aria-label="Forensics and deception network">
          <SpotlightCard className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <div className="panel-title-wrap">
                <Lock size={18} style={{ color: '#c084fc' }} aria-hidden="true" />
                <h2 className="panel-title">Blockchain Forensic Ledger</h2>
              </div>
              <button type="button" className="btn" onClick={handleVerifyChain}>
                <Fingerprint size={15} aria-hidden="true" />
                <span>{chainVerifyLabel}</span>
              </button>
            </div>

            <div className="merkle-strip">
              <span style={{ color: '#94a3b8', marginRight: 8 }}>Merkle Root:</span>
              <code>{blockchain.verification?.merkle_root || '--'}</code>
            </div>

            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Block</th>
                    <th>Event Type</th>
                    <th>SHA-256 Hash</th>
                    <th>UTC</th>
                  </tr>
                </thead>
                <tbody>
                  {(blockchain.blocks || []).map((b) => (
                    <tr key={b.index}>
                      <td className="tabular">#{b.index}</td>
                      <td>{b.event_type}</td>
                      <td>
                        <code>{(b.block_hash || '').slice(0, 18)}...</code>
                      </td>
                      <td className="tabular">{formatUtcTime(b.timestamp)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SpotlightCard>

          <SpotlightCard className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <div className="panel-title-wrap">
                <ShieldAlert size={18} style={{ color: '#fbbf24' }} aria-hidden="true" />
                <h2 className="panel-title">Deception Network & Honeypots</h2>
              </div>
              <div className="controls-inline">
                <a href="/decoy-admin" className="btn" target="_blank" rel="noreferrer">
                  <span>Open /decoy-admin</span>
                </a>
                <button type="button" className="btn" onClick={handleTriggerTrap}>
                  <span>Test SSH Trap</span>
                </button>
              </div>
            </div>

            <div className="trap-list">
              {(deception.traps || []).map((t) => (
                <div className="trap-row" key={t.id || t.name}>
                  <div>
                    <div className="trap-title">{t.name}</div>
                    <code style={{ color: '#38bdf8', fontSize: 13 }}>{t.endpoint}</code>
                  </div>
                  <span className="badge benign tabular">{t.hits} captures</span>
                </div>
              ))}
            </div>

            <div className="capture-list">
              {(deception.recent_captures || []).length === 0 ? (
                <p className="panel-meta" style={{ margin: 0 }}>
                  No deception captures recorded yet.
                </p>
              ) : (
                (deception.recent_captures || []).slice(0, 4).map((c, idx) => (
                  <div className="capture-item" key={`${c.timestamp}-${idx}`}>
                    <strong>{c.trap_name}</strong> captured <code>{c.source_ip}</code> at{' '}
                    {formatUtcTime(c.timestamp)} UTC: {c.notes}
                  </div>
                ))
              )}
            </div>
          </SpotlightCard>
        </section>

        {/* Model Diagnostics & Edge Footprint */}
        <section className="grid-two-even" id="diagnostics" aria-label="Model diagnostics and edge efficiency">
          <SpotlightCard className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <div className="panel-title-wrap">
                <Cpu size={18} style={{ color: '#34d399' }} aria-hidden="true" />
                <h2 className="panel-title">Confusion Matrix</h2>
              </div>
              <span className="panel-meta tabular">
                {ev.test_samples ? `${ev.test_samples.toLocaleString()} test sequences` : 'CICIDS2017 eval'}
              </span>
            </div>

            <div className="cm-grid">
              <div className="cm-cell good">
                <span className="cm-label">True Negatives (Benign)</span>
                <span className="cm-val tabular">{(cm[0]?.[0] || 0).toLocaleString()}</span>
              </div>
              <div className="cm-cell warn">
                <span className="cm-label">False Positives</span>
                <span className="cm-val tabular">{(cm[0]?.[1] || 0).toLocaleString()}</span>
              </div>
              <div className="cm-cell warn">
                <span className="cm-label">False Negatives</span>
                <span className="cm-val tabular">{(cm[1]?.[0] || 0).toLocaleString()}</span>
              </div>
              <div className="cm-cell good">
                <span className="cm-label">True Positives (Threats)</span>
                <span className="cm-val tabular">{(cm[1]?.[1] || 0).toLocaleString()}</span>
              </div>
            </div>
          </SpotlightCard>

          <SpotlightCard className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-header">
              <div className="panel-title-wrap">
                <Activity size={18} style={{ color: '#38bdf8' }} aria-hidden="true" />
                <h2 className="panel-title">ELAI Edge Efficiency & Runtime</h2>
              </div>
              <span className="panel-meta">ONNX Runtime + INT8</span>
            </div>

            <div className="spec-list">
              <div className="spec-row">
                <span className="spec-key">Architecture</span>
                <span className="spec-val">{health?.model?.architecture || 'KavachELAI (1D-CNN + LSTM + Attention)'}</span>
              </div>
              <div className="spec-row">
                <span className="spec-key">Parameters</span>
                <span className="spec-val tabular">
                  {eff.parameters ? eff.parameters.toLocaleString() : '16,211'}
                </span>
              </div>
              <div className="spec-row">
                <span className="spec-key">FP32 to INT8 Size</span>
                <span className="spec-val tabular">
                  {eff.fp32_size_kb
                    ? `${eff.fp32_size_kb} KB -> ${eff.int8_size_kb} KB (-${eff.size_reduction_pct}%)`
                    : '--'}
                </span>
              </div>
              <div className="spec-row">
                <span className="spec-key">Inference Latency</span>
                <span className="spec-val tabular">
                  {eff.fp32_latency_ms ? `${eff.fp32_latency_ms} ms -> ${eff.int8_latency_ms} ms` : '--'}
                </span>
              </div>
              <div className="spec-row">
                <span className="spec-key">Precision / Recall / F1</span>
                <span className="spec-val tabular">
                  {ev.precision
                    ? `${(ev.precision * 100).toFixed(2)}% / ${(ev.recall * 100).toFixed(2)}% / ${(ev.f1_score * 100).toFixed(2)}%`
                    : '--'}
                </span>
              </div>
            </div>
          </SpotlightCard>
        </section>
      </div>

      <FloatingDock items={DOCK_ITEMS} />
    </ClickSpark>
  );
}
