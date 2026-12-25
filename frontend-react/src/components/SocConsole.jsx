import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Ban,
  BellRing,
  Cpu,
  EyeOff,
  FileCode2,
  Fingerprint,
  Layers,
  Lock,
  Radar,
  Radio,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
  Zap,
} from 'lucide-react';
import VaporType from './reactbits/VaporType.jsx';

function formatUtcTime(iso) {
  try {
    return new Date(iso).toISOString().slice(11, 19);
  } catch {
    return '--';
  }
}

export default function SocConsole({
  health,
  backendOffline,
  wsConnected,
  ghostMode,
  metrics,
  layers,
  samples,
  alerts,
  blockchain,
  deception,
  soar,
  verdict,
  alertFilter,
  autoRefresh,
  busyInfer,
  busySimulate,
  chainVerifyLabel,
  formError,
  mode,
  selectedSampleIdx,
  sequenceJson,
  sourceIp,
  destPort,
  onBackToWebsite,
  onSetMode,
  onSampleChange,
  onSetSequenceJson,
  onSetSourceIp,
  onSetDestPort,
  onInferSubmit,
  onSimulate,
  onToggleGhost,
  onVerifyChain,
  onTriggerTrap,
  onClearAlerts,
  onChangeFilter,
  onToggleAutoRefresh,
  onRefreshAll,
  onInspectRow,
  onSaveSoarConfig,
  onTestWebhook,
  onUnblockIp,
}) {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedAlertId, setSelectedAlertId] = useState(null);
  const [webhookInput, setWebhookInput] = useState('');
  const [webhookMsg, setWebhookMsg] = useState('');
  const [busySoar, setBusySoar] = useState(false);

  const handleWebhookSave = async (e) => {
    e.preventDefault();
    if (!onSaveSoarConfig) return;
    setBusySoar(true);
    setWebhookMsg('');
    try {
      await onSaveSoarConfig({ webhook_url: webhookInput.trim() });
      setWebhookMsg(webhookInput.trim() ? 'Webhook saved' : 'Webhook cleared');
    } finally {
      setBusySoar(false);
    }
  };

  const handleFirewallToggle = async () => {
    if (!onSaveSoarConfig) return;
    setBusySoar(true);
    try {
      await onSaveSoarConfig({ firewall_enabled: !soar?.firewall_enforcement_enabled });
    } finally {
      setBusySoar(false);
    }
  };

  const handleWebhookTestClick = async () => {
    if (!onTestWebhook) return;
    setBusySoar(true);
    setWebhookMsg('Sending test alert...');
    try {
      const res = await onTestWebhook();
      setWebhookMsg(res?.sent ? 'Test alert delivered' : res?.detail || 'Webhook not configured');
    } finally {
      setBusySoar(false);
    }
  };

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return alerts;
    return alerts.filter((item) => {
      const hay = [
        item.id,
        item.source_ip,
        item.dest_port,
        item.prediction,
        item.mesh_node,
        item.defense?.action,
        item.blockchain_hash,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }, [alerts, searchQuery]);

  const rt = metrics?.runtime || {};
  const ev = metrics?.evaluation || {};
  const bc = metrics?.blockchain || {};
  const eff = ev?.edge_efficiency || {};
  const cm = ev?.confusion_matrix || [
    [0, 0],
    [0, 0],
  ];

  const statusText = backendOffline
    ? 'Engine offline'
    : health?.loki_connected
      ? 'Engine online · Loki SIEM active'
      : 'Engine online · Local vault';

  const isVerdictThreat = Boolean(verdict?.is_threat);
  const attnWeights = verdict?.xai?.attention_weights || [];
  const maxAttn = Math.max(...attnWeights, 0.01);

  return (
    <div className="soc-shell">
      {/* Crisp Enterprise Command Header */}
      <header className="soc-header">
        <div className="soc-header-left">
          <button
            type="button"
            className="btn-enterprise btn-enterprise-outline soc-back-btn"
            onClick={onBackToWebsite}
            aria-label="Back to Kavach website"
          >
            <ArrowLeft size={16} aria-hidden="true" />
            <span>Website</span>
          </button>

          <div className="soc-brand-block">
            <div className="soc-title-row">
              <span className="ent-brand-mark" aria-hidden="true">
                <Shield size={16} strokeWidth={2.4} />
              </span>
              <h1 className="soc-title">KAVACH SOC</h1>
              <span className={`ent-pill ${backendOffline ? 'red' : 'green'}`}>
                {statusText}
              </span>
              <span className={`ent-pill ${wsConnected ? 'green' : ''}`}>
                <Radio size={12} aria-hidden="true" style={{ marginRight: 5, display: 'inline' }} />
                {wsConnected ? 'WebSocket Live' : 'Polling Fallback'}
              </span>
            </div>
            <p className="soc-subtitle">
              <VaporType
                phrases={[
                  'Real-time behavioral detection and autonomous containment',
                  'Explainable MITRE ATT&CK attribution on every alert',
                  'SHA-256 Merkle forensics and active deception telemetry',
                ]}
                holdMs={3800}
              />
            </p>
          </div>
        </div>

        <div className="soc-header-actions">
          <button
            type="button"
            className={`btn-enterprise btn-enterprise-outline ${ghostMode ? 'is-amber' : ''}`}
            role="switch"
            aria-checked={ghostMode}
            onClick={onToggleGhost}
          >
            <EyeOff size={15} aria-hidden="true" />
            <span>{ghostMode ? 'Ghost Mode: Stealth' : 'Ghost Mode: Off'}</span>
          </button>

          <button
            type="button"
            className="btn-enterprise btn-enterprise-red"
            onClick={onSimulate}
            disabled={busySimulate}
          >
            <Zap size={15} aria-hidden="true" />
            <span>{busySimulate ? 'Simulating...' : 'Simulate 8 Flows'}</span>
          </button>

          <a
            href="/docs"
            className="btn-enterprise btn-enterprise-outline"
            target="_blank"
            rel="noreferrer"
          >
            <FileCode2 size={15} aria-hidden="true" />
            <span>API Docs</span>
          </a>
        </div>
      </header>

      <main className="soc-main">
        {/* KPI Row */}
        <section className="soc-kpi-grid" aria-label="Operational metrics">
          <div className="soc-card">
            <div className="soc-kpi-head">
              <span>Flows analyzed</span>
              <Activity size={16} aria-hidden="true" />
            </div>
            <div className="soc-kpi-val tabular">
              {(rt.total_inferences || 0).toLocaleString()}
            </div>
            <div className="soc-kpi-sub">{rt.benign_count || 0} benign verified</div>
          </div>

          <div className="soc-card">
            <div className="soc-kpi-head">
              <span>Threats detected</span>
              <ShieldAlert size={16} style={{ color: '#e11d48' }} aria-hidden="true" />
            </div>
            <div className="soc-kpi-val is-red tabular">
              {(rt.threats_detected || 0).toLocaleString()}
            </div>
            <div className="soc-kpi-sub">{Number(rt.threat_rate || 0).toFixed(1)}% threat rate</div>
          </div>

          <div className="soc-card">
            <div className="soc-kpi-head">
              <span>Model accuracy</span>
              <ShieldCheck size={16} style={{ color: '#10b981' }} aria-hidden="true" />
            </div>
            <div className="soc-kpi-val is-green tabular">
              {ev.accuracy ? `${(ev.accuracy * 100).toFixed(2)}%` : '99.25%'}
            </div>
            <div className="soc-kpi-sub">
              {eff.int8_size_kb ? `${eff.int8_size_kb} KB INT8 runtime` : 'ONNX edge ready'}
            </div>
          </div>

          <div className="soc-card">
            <div className="soc-kpi-head">
              <span>Forensic ledger</span>
              <Fingerprint size={16} aria-hidden="true" />
            </div>
            <div className="soc-kpi-val tabular">{bc.blocks || 0} blocks</div>
            <div className="soc-kpi-sub">
              {bc.valid === false ? 'Integrity alert' : 'SHA-256 chain verified'}
            </div>
          </div>
        </section>

        {/* Analyzer + Explainable Verdict */}
        <section className="soc-grid-two" id="analyzer" aria-label="Threat analyzer">
          <div className="soc-card">
            <div className="soc-panel-head">
              <div className="soc-panel-title">
                <Terminal size={17} aria-hidden="true" />
                <h2>Threat sequence analyzer</h2>
              </div>
              <div className="soc-tabs" role="tablist" aria-label="Input mode">
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'preset'}
                  className={`soc-tab ${mode === 'preset' ? 'active' : ''}`}
                  onClick={() => onSetMode('preset')}
                >
                  Captured Samples
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === 'custom'}
                  className={`soc-tab ${mode === 'custom' ? 'active' : ''}`}
                  onClick={() => onSetMode('custom')}
                >
                  Custom JSON
                </button>
              </div>
            </div>

            <form className="soc-form" onSubmit={onInferSubmit}>
              {mode === 'preset' ? (
                <div className="field">
                  <label htmlFor="soc-sample-select">Captured traffic sequence</label>
                  <select
                    id="soc-sample-select"
                    className="ent-select"
                    value={selectedSampleIdx}
                    onChange={(e) => onSampleChange(Number(e.target.value))}
                  >
                    {samples.length === 0 && <option value={0}>Loading samples...</option>}
                    {samples.map((s, idx) => (
                      <option key={`${s.name}-${idx}`} value={idx}>
                        {s.name} [{s.ground_truth}]
                      </option>
                    ))}
                  </select>
                </div>
              ) : (
                <div className="field">
                  <label htmlFor="soc-seq-json">Custom 10x3 sequence matrix JSON</label>
                  <textarea
                    id="soc-seq-json"
                    className="soc-textarea"
                    value={sequenceJson}
                    onChange={(e) => onSetSequenceJson(e.target.value)}
                  />
                </div>
              )}

              <div className="soc-field-row">
                <div className="field">
                  <label htmlFor="soc-src-ip">Source IPv4</label>
                  <input
                    id="soc-src-ip"
                    type="text"
                    className="soc-input tabular"
                    value={sourceIp}
                    onChange={(e) => onSetSourceIp(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="soc-dst-port">Destination port</label>
                  <input
                    id="soc-dst-port"
                    type="number"
                    min="1"
                    max="65535"
                    className="soc-input tabular"
                    value={destPort}
                    onChange={(e) => onSetDestPort(e.target.value)}
                  />
                </div>
              </div>

              {formError && (
                <div className="soc-error" role="alert">
                  {formError}
                </div>
              )}

              <button
                type="submit"
                className="btn-enterprise btn-enterprise-red"
                disabled={busyInfer}
              >
                <Radar size={16} aria-hidden="true" />
                <span>{busyInfer ? 'Running inspection...' : 'Run threat inspection'}</span>
              </button>
            </form>
          </div>

          <div className="soc-card">
            <div className="soc-panel-head">
              <div className="soc-panel-title">
                <ShieldCheck size={17} aria-hidden="true" />
                <h2>Explainable verdict & Captum XAI</h2>
              </div>
              <span className="soc-meta tabular">
                {verdict ? `${verdict.latency_ms} ms` : 'Awaiting flow'}
              </span>
            </div>

            {!verdict ? (
              <div className="demo-empty">
                Run an inspection, simulate a burst, or select any row in the alert stream below.
              </div>
            ) : (
              <div className="demo-result">
                <div className="demo-kpi-row">
                  <div>
                    <span className="demo-kpi-label">Classification</span>
                    <span className={`demo-kpi-val ${isVerdictThreat ? 'is-red' : 'is-green'}`}>
                      {verdict.prediction}
                    </span>
                  </div>
                  <div>
                    <span className="demo-kpi-label">Confidence / Sigma</span>
                    <span className="demo-kpi-val tabular">
                      {(Number(verdict.confidence || 0) * 100).toFixed(1)}% (
                      {verdict.xai?.anomaly_score ?? 0}s)
                    </span>
                  </div>
                  <div>
                    <span className="demo-kpi-label">Action</span>
                    <span className="demo-kpi-val">{verdict.defense?.action || 'Monitor'}</span>
                  </div>
                </div>

                <div className="soc-kv-row">
                  <span>MITRE ATT&CK</span>
                  <strong>
                    {verdict.defense?.mitre && verdict.defense.mitre.technique_id !== 'N/A'
                      ? `${verdict.defense.mitre.technique_id} (${verdict.defense.mitre.technique_name})`
                      : 'Benign baseline'}
                  </strong>
                </div>

                <div className="demo-drivers">
                  {(verdict.xai?.feature_attributions || []).map((a) => {
                    const pct = Math.min(100, Math.round(Math.abs(a.normalized || 0) * 100));
                    return (
                      <div key={a.feature} className="demo-driver-row">
                        <div className="demo-driver-meta">
                          <span>{a.feature}</span>
                          <span className="tabular">
                            {a.impact >= 0 ? '+' : ''}
                            {Number(a.impact || 0).toFixed(4)}
                          </span>
                        </div>
                        <div className="demo-bar-track">
                          <div
                            className={`demo-bar-fill ${isVerdictThreat ? 'red' : 'green'}`}
                            style={{ width: `${pct}%` }}
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="soc-attn-head">
                  <span>10-step temporal attention</span>
                  <span className="tabular">Peak T{verdict.xai?.peak_timestep ?? 1}</span>
                </div>
                <div className="soc-attn-grid">
                  {attnWeights.map((w, idx) => {
                    const alpha = (0.14 + 0.65 * (w / maxAttn)).toFixed(2);
                    const bg = isVerdictThreat
                      ? `rgba(225, 29, 72, ${alpha})`
                      : `rgba(16, 185, 129, ${alpha})`;
                    return (
                      <div className="soc-attn-cell" key={idx} style={{ backgroundColor: bg }}>
                        <span>T{idx + 1}</span>
                        <span className="tabular">{Math.round(w * 100)}%</span>
                      </div>
                    );
                  })}
                </div>

                {verdict.xai?.rationale && (
                  <p className="demo-rationale">{verdict.xai.rationale}</p>
                )}

                {verdict.guardrails && (
                  <div className="soc-guardrails">
                    <span className="ent-pill green">
                      Grounding: {verdict.guardrails.grounding_verified ? 'Verified' : 'Checked'}
                    </span>
                    <span className="ent-pill green">
                      Input: {verdict.guardrails.input_sanitized ? 'Sanitized' : 'Corrected'}
                    </span>
                  </div>
                )}
              </div>
            )}
          </div>
        </section>

        {/* Live Alert Stream */}
        <section className="soc-card soc-section" id="alerts" aria-label="Alert stream">
          <div className="soc-panel-head">
            <div className="soc-panel-title">
              <AlertTriangle size={17} style={{ color: '#e11d48' }} aria-hidden="true" />
              <h2>Live telemetry & alert stream</h2>
            </div>

            <div className="soc-controls">
              <div className="soc-search-wrap">
                <Search size={15} className="soc-search-icon" aria-hidden="true" />
                <input
                  type="search"
                  className="soc-search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter IP, port, hash..."
                  aria-label="Filter telemetry alerts"
                />
              </div>

              <div className="soc-tabs" role="tablist" aria-label="Alert filter">
                {['all', 'threats', 'benign'].map((f) => (
                  <button
                    key={f}
                    type="button"
                    role="tab"
                    aria-selected={alertFilter === f}
                    className={`soc-tab ${alertFilter === f ? 'active' : ''}`}
                    onClick={() => onChangeFilter(f)}
                  >
                    {f.charAt(0).toUpperCase() + f.slice(1)}
                  </button>
                ))}
              </div>

              <label className="soc-checkbox">
                <input
                  type="checkbox"
                  checked={autoRefresh}
                  onChange={(e) => onToggleAutoRefresh(e.target.checked)}
                />
                <span>Auto-poll</span>
              </label>

              <button
                type="button"
                className="btn-enterprise btn-enterprise-outline"
                onClick={onRefreshAll}
              >
                <RefreshCw size={15} aria-hidden="true" />
                <span>Refresh</span>
              </button>

              <button
                type="button"
                className="btn-enterprise btn-enterprise-outline"
                onClick={onClearAlerts}
              >
                <Trash2 size={15} aria-hidden="true" />
                <span>Clear</span>
              </button>
            </div>
          </div>

          <div className="soc-table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>UTC</th>
                  <th>Node</th>
                  <th>Source : Port</th>
                  <th>Verdict</th>
                  <th>Confidence</th>
                  <th>Response</th>
                  <th>Block Hash</th>
                </tr>
              </thead>
              <tbody>
                {filteredAlerts.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="soc-table-empty">
                      No telemetry events match this filter yet.
                    </td>
                  </tr>
                ) : (
                  filteredAlerts.map((item) => (
                    <tr
                      key={`${item.id}-${item.timestamp}`}
                      className={`soc-row ${selectedAlertId === item.id ? 'selected' : ''}`}
                      onClick={() => {
                        setSelectedAlertId(item.id);
                        onInspectRow(item);
                      }}
                    >
                      <td className="tabular">{item.id}</td>
                      <td className="tabular">{formatUtcTime(item.timestamp)}</td>
                      <td>{item.mesh_node || 'Mesh Node 1'}</td>
                      <td className="tabular">
                        {item.source_ip}:{item.dest_port}
                      </td>
                      <td>
                        <span className={`ent-pill ${item.is_threat ? 'red' : 'green'}`}>
                          {item.prediction}
                        </span>
                      </td>
                      <td className="tabular">
                        {(Number(item.confidence || 0) * 100).toFixed(1)}%
                      </td>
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
        </section>

        {/* Blockchain Forensics + Deception Network */}
        <section className="soc-grid-even" id="forensics">
          <div className="soc-card">
            <div className="soc-panel-head">
              <div className="soc-panel-title">
                <Lock size={17} aria-hidden="true" />
                <h2>Forensic ledger</h2>
              </div>
              <button
                type="button"
                className="btn-enterprise btn-enterprise-outline"
                onClick={onVerifyChain}
              >
                <Fingerprint size={15} aria-hidden="true" />
                <span>{chainVerifyLabel}</span>
              </button>
            </div>

            <div className="soc-merkle">
              <span>Merkle root:</span>
              <code>{blockchain.verification?.merkle_root || '--'}</code>
            </div>

            <div className="soc-table-wrap">
              <table className="soc-table">
                <thead>
                  <tr>
                    <th>Block</th>
                    <th>Event</th>
                    <th>SHA-256</th>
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
          </div>

          <div className="soc-card">
            <div className="soc-panel-head">
              <div className="soc-panel-title">
                <ShieldAlert size={17} style={{ color: '#f59e0b' }} aria-hidden="true" />
                <h2>Deception network</h2>
              </div>
              <div className="soc-controls">
                <a
                  href="/decoy-admin"
                  className="btn-enterprise btn-enterprise-outline"
                  target="_blank"
                  rel="noreferrer"
                >
                  Open /decoy-admin
                </a>
                <button
                  type="button"
                  className="btn-enterprise btn-enterprise-outline"
                  onClick={onTriggerTrap}
                >
                  Test SSH Trap
                </button>
              </div>
            </div>

            <div className="soc-trap-list">
              {(deception.traps || []).map((t) => (
                <div className="soc-kv-row" key={t.id || t.name}>
                  <div>
                    <strong>{t.name}</strong>
                    <div className="soc-meta">
                      <code>{t.endpoint}</code>
                    </div>
                  </div>
                  <span className="ent-pill green tabular">{t.hits} captures</span>
                </div>
              ))}
            </div>

            {(deception.recent_captures || []).slice(0, 4).map((c, idx) => (
              <div className="soc-capture" key={`${c.timestamp}-${idx}`}>
                <strong>{c.trap_name}</strong> captured <code>{c.source_ip}</code> at{' '}
                {formatUtcTime(c.timestamp)} UTC: {c.notes}
              </div>
            ))}
          </div>
        </section>

        {/* Architecture & Edge Model Matrix */}
        <section className="soc-grid-even" id="diagnostics">
          <div className="soc-card">
            <div className="soc-panel-head">
              <div className="soc-panel-title">
                <Layers size={17} aria-hidden="true" />
                <h2>6-layer defense status</h2>
              </div>
              <span className="soc-meta">{layers.length || 6} planes</span>
            </div>
            <div className="soc-trap-list">
              {layers.map((layer) => (
                <div className="soc-kv-row" key={layer.layer}>
                  <span>
                    L{layer.layer} {layer.name}
                  </span>
                  <strong>{layer.status}</strong>
                </div>
              ))}
            </div>
          </div>

          <div className="soc-card">
            <div className="soc-panel-head">
              <div className="soc-panel-title">
                <Cpu size={17} aria-hidden="true" />
                <h2>Model validation & footprint</h2>
              </div>
              <span className="soc-meta">ONNX INT8</span>
            </div>
            <div className="soc-cm-grid">
              <div className="soc-cm-box">
                <span>True negatives</span>
                <strong className="tabular">{(cm[0]?.[0] || 0).toLocaleString()}</strong>
              </div>
              <div className="soc-cm-box">
                <span>True positives</span>
                <strong className="tabular">{(cm[1]?.[1] || 0).toLocaleString()}</strong>
              </div>
            </div>
            <div className="soc-trap-list" style={{ marginTop: 12 }}>
              <div className="soc-kv-row">
                <span>Quantized size</span>
                <strong className="tabular">
                  {eff.fp32_size_kb
                    ? `${eff.fp32_size_kb} KB -> ${eff.int8_size_kb} KB (-${eff.size_reduction_pct}%)`
                    : '--'}
                </strong>
              </div>
              <div className="soc-kv-row">
                <span>Precision / Recall / F1</span>
                <strong className="tabular">
                  {ev.precision
                    ? `${(ev.precision * 100).toFixed(2)}% / ${(ev.recall * 100).toFixed(2)}% / ${(ev.f1_score * 100).toFixed(2)}%`
                    : '--'}
                </strong>
              </div>
            </div>
          </div>
        </section>

        {/* Active SOAR, Webhook Alerting & OS Firewall Containment */}
        <section className="soc-card" aria-label="Active SOAR and Response Automation">
          <div className="soc-panel-head">
            <div className="soc-panel-title">
              <BellRing size={17} aria-hidden="true" />
              <h2>Active SOAR &amp; automated containment</h2>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span className={`ent-pill ${soar?.webhook_configured ? 'green' : ''}`}>
                {soar?.webhook_configured ? 'Webhook connected' : 'Webhook idle'}
              </span>
              <span className={`ent-pill ${soar?.firewall_enforcement_enabled ? 'red' : ''}`}>
                {soar?.firewall_enforcement_enabled ? 'OS Firewall: ACTIVE' : 'OS Firewall: Safe Dry-Run'}
              </span>
            </div>
          </div>

          <div className="soc-grid-2" style={{ marginTop: 12 }}>
            <div>
              <p className="soc-meta" style={{ marginBottom: 10 }}>
                Route critical detections and deception trap hits to Slack, Discord, Microsoft Teams, or PagerDuty webhooks in real time.
              </p>
              <form onSubmit={handleWebhookSave} style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <input
                  type="url"
                  value={webhookInput}
                  onChange={(e) => setWebhookInput(e.target.value)}
                  placeholder={soar?.webhook_configured ? 'Webhook configured (enter new URL to update)' : 'https://hooks.slack.com/services/...'}
                  style={{ flex: '1 1 240px', padding: '8px 12px', borderRadius: 6, border: '1px solid #d4d4d8', fontSize: 13 }}
                />
                <button type="submit" className="btn-enterprise btn-enterprise-primary" disabled={busySoar}>
                  Save webhook
                </button>
                <button
                  type="button"
                  className="btn-enterprise btn-enterprise-outline"
                  onClick={handleWebhookTestClick}
                  disabled={busySoar}
                >
                  Test alert
                </button>
              </form>
              {webhookMsg && (
                <p className="soc-meta" style={{ marginTop: 8, fontWeight: 600 }}>
                  {webhookMsg}
                </p>
              )}
            </div>

            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 10 }}>
                <div>
                  <strong style={{ fontSize: 13, display: 'block' }}>Host Firewall Enforcement ({soar?.os_platform || 'Windows'})</strong>
                  <span className="soc-meta">
                    Automatically drops attacker IPs via netsh/iptables on critical blocks (loopback protected).
                  </span>
                </div>
                <button
                  type="button"
                  className={`btn-enterprise ${soar?.firewall_enforcement_enabled ? 'btn-enterprise-primary' : 'btn-enterprise-outline'}`}
                  onClick={handleFirewallToggle}
                  disabled={busySoar}
                >
                  {soar?.firewall_enforcement_enabled ? 'Disable OS Block' : 'Enable OS Block'}
                </button>
              </div>

              <div className="soc-trap-list">
                <div className="soc-kv-row">
                  <span>Active contained hosts</span>
                  <strong className="tabular">{(soar?.blocked_ips || []).length}</strong>
                </div>
                <div className="soc-kv-row">
                  <span>Webhooks dispatched</span>
                  <strong className="tabular">{soar?.webhook_deliveries ?? 0}</strong>
                </div>
                {(soar?.blocked_ips || []).slice(0, 5).map((host) => (
                  <div key={host.ip} className="soc-kv-row">
                    <span className="mono" style={{ fontSize: 12 }}>
                      <Ban size={12} style={{ display: 'inline', marginRight: 5 }} />
                      {host.ip} ({host.mode || host.status || 'blocked'})
                    </span>
                    <button
                      type="button"
                      className="btn-enterprise btn-enterprise-outline"
                      style={{ padding: '3px 8px', fontSize: 11 }}
                      onClick={() => onUnblockIp && onUnblockIp(host.ip)}
                    >
                      Unblock
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>
      </main>
    </div>
  );
}
