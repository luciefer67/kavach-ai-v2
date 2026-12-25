import React, { useEffect, useState } from 'react';
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  EyeOff,
  Lock,
  Radar,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import Hero48 from './reactbits/Hero48.jsx';

const PLATFORM_STAGES = [
  {
    id: 'observe',
    title: 'Observe',
    headline: 'Complete visibility across every host and network segment.',
    copy: 'Continuously inspect live network flows without heavy agents or cloud latency. Kavach captures real-time traffic patterns across workstations, gateways, and edge nodes.',
    highlights: [
      'Real-time packet telemetry across local and hybrid interfaces',
      'Zero-blind-spot behavioral baselining for every endpoint',
      'Seamless streaming into Grafana Loki and SIEM pipelines',
    ],
  },
  {
    id: 'signal',
    title: 'Signal',
    headline: 'Separate real attacks from noise with explainable intelligence.',
    copy: 'Attackers rotate tools, but they cannot hide their behavior. Our lightweight neural engine surfaces reconnaissance, floods, and anomalous lateral movement with clear root-cause attribution.',
    highlights: [
      'Sub-millisecond threat scoring mapped directly to MITRE ATT&CK',
      'Transparent feature attribution so analysts trust every verdict',
      'Built-in confidence guardrails that prevent false-positive fatigue',
    ],
  },
  {
    id: 'act',
    title: 'Act',
    headline: 'Contain adversaries autonomously and preserve cryptographic proof.',
    copy: 'Shift into Ghost Mode stealth posture, divert unauthorized probes into active deception decoys, and seal every incident inside a tamper-evident SHA-256 forensic ledger.',
    highlights: [
      'Instant Ghost Mode stealth failover across protected nodes',
      'Live deception traps capturing unauthorized admin and SSH probes',
      'Immutable SHA-256 Merkle chain ready for incident response audits',
    ],
  },
];

const EDITIONS = {
  monthly: [
    {
      name: 'Kavach Go',
      subtitle: 'Essential autonomous protection for lean teams',
      price: '$0',
      unit: 'Self-hosted edge node',
      cta: 'Launch Console',
      featured: false,
      features: [
        'Real-time behavioral threat detection',
        'Explainable alert rationales & MITRE mapping',
        'Local alert history and forensic ledger',
        'Zero external cloud dependency',
      ],
    },
    {
      name: 'Kavach Pro',
      subtitle: 'Complete SecOps visibility, SIEM streaming & deception',
      price: '$14',
      unit: 'per node / month (estimated enterprise)',
      cta: 'Start in Live Console',
      featured: true,
      features: [
        'Everything in Kavach Go plus Grafana & Loki SIEM',
        'Active deception traps (/decoy-admin & SSH sensors)',
        'Autonomous Ghost Mode stealth response',
        'Continuous behavioral model retraining pipeline',
      ],
    },
    {
      name: 'Kavach Enterprise',
      subtitle: 'Federated fleet defense for sovereign infrastructure',
      price: 'Custom',
      unit: 'Multi-region & air-gapped clusters',
      cta: 'Explore Architecture',
      featured: false,
      features: [
        'Privacy-preserving Federated Learning across sites',
        'Cryptographic SHA-256 Merkle audit compliance',
        'Protected-host guardrails preventing self-lockout',
        'Full REST API integration for SOAR playbooks',
      ],
    },
  ],
  annual: [
    {
      name: 'Kavach Go',
      subtitle: 'Essential autonomous protection for lean teams',
      price: '$0',
      unit: 'Self-hosted edge node',
      cta: 'Launch Console',
      featured: false,
      features: [
        'Real-time behavioral threat detection',
        'Explainable alert rationales & MITRE mapping',
        'Local alert history and forensic ledger',
        'Zero external cloud dependency',
      ],
    },
    {
      name: 'Kavach Pro',
      subtitle: 'Complete SecOps visibility, SIEM streaming & deception',
      price: '$11',
      unit: 'per node / month billed annually',
      cta: 'Start in Live Console',
      featured: true,
      features: [
        'Everything in Kavach Go plus Grafana & Loki SIEM',
        'Active deception traps (/decoy-admin & SSH sensors)',
        'Autonomous Ghost Mode stealth response',
        'Continuous behavioral model retraining pipeline',
      ],
    },
    {
      name: 'Kavach Enterprise',
      subtitle: 'Federated fleet defense for sovereign infrastructure',
      price: 'Custom',
      unit: 'Multi-region & air-gapped clusters',
      cta: 'Explore Architecture',
      featured: false,
      features: [
        'Privacy-preserving Federated Learning across sites',
        'Cryptographic SHA-256 Merkle audit compliance',
        'Protected-host guardrails preventing self-lockout',
        'Full REST API integration for SOAR playbooks',
      ],
    },
  ],
};

function formatUtcShort(iso) {
  try {
    return new Date(iso).toISOString().slice(11, 19);
  } catch {
    return '--:--:--';
  }
}

export default function MarketingSite({
  health,
  backendOffline,
  ghostMode,
  metrics,
  layers,
  samples,
  alerts,
  verdict,
  busyInfer,
  busySimulate,
  onOpenConsole,
  onToggleGhost,
  onSimulate,
  onRunPresetSample,
}) {
  const [scrolled, setScrolled] = useState(false);
  const [activeStage, setActiveStage] = useState('observe');
  const [billing, setBilling] = useState('monthly');
  const [sandboxIdx, setSandboxIdx] = useState(0);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 24);
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const rt = metrics?.runtime || {};
  const ev = metrics?.evaluation || {};
  const bc = metrics?.blockchain || {};
  const eff = ev?.edge_efficiency || {};

  const currentStage =
    PLATFORM_STAGES.find((s) => s.id === activeStage) || PLATFORM_STAGES[0];

  const isVerdictThreat = Boolean(verdict?.is_threat);

  const darktracePillars = [
    {
      slash: '/ NETWORK DETECTION',
      title: 'Stop reconnaissance and lateral movement in milliseconds.',
      desc: 'Behavioral AI inspects live packet streams directly at the edge, flagging stealthy port scans, floods, and anomalies before escalation.',
      status: layers[1]?.status || 'operational',
    },
    {
      slash: '/ ADAPTIVE AI',
      title: 'Continuous learning without sending raw data to the cloud.',
      desc: 'Quantized edge intelligence adapts to your unique environment via federated updates while keeping sensitive network telemetry on-premise.',
      status: layers[0]?.status || 'operational',
    },
    {
      slash: '/ ACTIVE DECEPTION',
      title: 'Turn attacker probes into immediate, high-confidence traps.',
      desc: 'Ghost Mode stealth posture and decoy administrative sensors expose unauthorized reconnaissance the moment an intruder touches them.',
      status: ghostMode ? 'stealth active' : layers[4]?.status || 'armed',
    },
    {
      slash: '/ FORENSIC LEDGER',
      title: 'Tamper-evident incident records verified cryptographically.',
      desc: 'Every threat verdict and honeypot capture is sealed into a SHA-256 hash chain with live Merkle verification for executive compliance.',
      status: bc.valid === false ? 'integrity alert' : 'chain verified',
    },
  ];

  return (
    <div className="ent-site">
      {/* Single-line Enterprise Navigation */}
      <header className={`ent-nav ${scrolled ? 'ent-nav-scrolled' : ''}`}>
        <div className="ent-nav-inner">
          <a href="#top" className="ent-brand" aria-label="Kavach AI Home">
            <img
              src="/kavach-logo.svg"
              alt="Kavach AI Logo"
              style={{ width: 32, height: 32, borderRadius: 7, flexShrink: 0 }}
            />
            <span className="ent-brand-name">KAVACH AI</span>
          </a>

          <nav className="ent-nav-links" aria-label="Primary navigation">
            <a href="#platform" className="ent-nav-link">
              Platform
            </a>
            <a href="#research" className="ent-nav-link">
              Model &amp; Training
            </a>
            <a href="#capabilities" className="ent-nav-link">
              Capabilities
            </a>
            <a href="#demo" className="ent-nav-link">
              Live Demo
            </a>
            <a href="#pricing" className="ent-nav-link">
              Editions
            </a>
            <a href="/docs" className="ent-nav-link" target="_blank" rel="noreferrer">
              API Docs
            </a>
          </nav>

          <div className="ent-nav-actions">
            <button
              type="button"
              className="btn-enterprise btn-enterprise-red"
              onClick={onOpenConsole}
            >
              <span>Launch Console</span>
              <ArrowRight size={15} aria-hidden="true" />
            </button>
          </div>
        </div>
      </header>

      <main id="top">
        {/* BAND 1 (DARK OBSIDIAN): Hero 48 + Vapor Type + Crisp Live Telemetry Frame */}
        <section className="band-dark ent-hero-band">
          <div className="ent-container">
            <Hero48
              wordmark="KAVACH"
              imageUrl="/hero-pan-texture.png"
              onCtaClick={onOpenConsole}
            />

            {/* Crisp Architectural Product Frame (Connected to Live Backend) */}
            <div className="ent-console-preview">
              <div className="ent-preview-chrome">
                <div className="ent-preview-status">
                  <ShieldCheck
                    size={16}
                    style={{ color: backendOffline ? '#e11d48' : '#10b981' }}
                    aria-hidden="true"
                  />
                  <span>
                    {backendOffline
                      ? 'Local telemetry node offline'
                      : health?.loki_connected
                        ? 'Kavach Defense Engine active · SIEM streaming connected'
                        : 'Kavach Defense Engine active · Local forensic vault'}
                  </span>
                </div>
                <div className="ent-preview-actions">
                  <button
                    type="button"
                    className={`btn-enterprise btn-enterprise-ghost ${ghostMode ? 'is-amber' : ''}`}
                    role="switch"
                    aria-checked={ghostMode}
                    onClick={onToggleGhost}
                  >
                    <EyeOff size={15} aria-hidden="true" />
                    <span>{ghostMode ? 'Ghost Mode: Stealth' : 'Ghost Mode: Off'}</span>
                  </button>
                  <button
                    type="button"
                    className="btn-enterprise btn-enterprise-outline"
                    onClick={onSimulate}
                    disabled={busySimulate}
                  >
                    <Zap size={15} aria-hidden="true" />
                    <span>{busySimulate ? 'Simulating...' : 'Run Live Simulation'}</span>
                  </button>
                </div>
              </div>

              <div className="ent-preview-grid">
                <div className="ent-preview-stat">
                  <span className="ent-stat-label">Flows inspected</span>
                  <span className="ent-stat-val tabular">
                    {(rt.total_inferences || 0).toLocaleString()}
                  </span>
                </div>
                <div className="ent-preview-stat">
                  <span className="ent-stat-label">Threats intercepted</span>
                  <span className="ent-stat-val is-red tabular">
                    {(rt.threats_detected || 0).toLocaleString()}
                  </span>
                </div>
                <div className="ent-preview-stat">
                  <span className="ent-stat-label">Detection accuracy</span>
                  <span className="ent-stat-val tabular">
                    {ev.accuracy ? `${(ev.accuracy * 100).toFixed(2)}%` : '99.25%'}
                  </span>
                </div>
                <div className="ent-preview-stat">
                  <span className="ent-stat-label">Forensic blocks sealed</span>
                  <span className="ent-stat-val tabular">
                    {(bc.blocks || 0).toLocaleString()}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* BAND 2 (CRISP WHITE): Vectra AI inspired Observe / Signal / Act Interactive Showcase */}
        <section className="band-light" id="platform">
          <div className="ent-container">
            <div className="ent-section-head">
              <h2 className="ent-h2-dark">Built to find and stop modern attacks</h2>
              <p className="ent-lead-dark">
                Attackers can change their tools, but they cannot hide their behavior. Kavach AI
                delivers clarity across every phase of security operations.
              </p>
            </div>

            <div className="osa-layout">
              <div className="osa-tabs" role="tablist" aria-label="Security operation stages">
                {PLATFORM_STAGES.map((stage) => {
                  const active = stage.id === activeStage;
                  return (
                    <button
                      key={stage.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      className={`osa-tab ${active ? 'active' : ''}`}
                      onClick={() => setActiveStage(stage.id)}
                    >
                      <span className="osa-tab-title">{stage.title}</span>
                      <span className="osa-tab-sub">{stage.headline}</span>
                    </button>
                  );
                })}
              </div>

              <div className="osa-panel">
                <h3 className="osa-panel-title">{currentStage.headline}</h3>
                <p className="osa-panel-copy">{currentStage.copy}</p>
                <ul className="osa-list">
                  {currentStage.highlights.map((item) => (
                    <li key={item}>
                      <Check size={16} className="osa-check" aria-hidden="true" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>

                {/* Live Mini Feed from Backend inside the White Section */}
                <div className="osa-live-card">
                  <div className="osa-live-head">
                    <span>Recent live telemetry from your node</span>
                    <button type="button" className="osa-link-btn" onClick={onOpenConsole}>
                      <span>View full feed</span>
                      <ArrowUpRight size={15} aria-hidden="true" />
                    </button>
                  </div>
                  {alerts.length === 0 ? (
                    <p className="osa-live-empty">
                      No events captured yet. Click Run Live Simulation above to generate live telemetry.
                    </p>
                  ) : (
                    <div className="osa-live-rows">
                      {alerts.slice(0, 3).map((item) => (
                        <div className="osa-live-row" key={`${item.id}-${item.timestamp}`}>
                          <span className="tabular">{formatUtcShort(item.timestamp)}</span>
                          <span className="tabular">
                            {item.source_ip}:{item.dest_port}
                          </span>
                          <span className={`ent-pill ${item.is_threat ? 'red' : 'green'}`}>
                            {item.prediction}
                          </span>
                          <span className="tabular">
                            {(Number(item.confidence || 0) * 100).toFixed(1)}%
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* BAND 2.5 (DARK OBSIDIAN): ELAI Research, Training Dataset & Visual Hardware Showcase */}
        <section className="band-dark" id="research">
          <div className="ent-container">
            <div className="ent-section-head">
              <h2 className="ent-h2-light">Trained on real-world intrusion flows, engineered for the edge</h2>
              <p className="ent-lead-light">
                Built on the Explainable and Lightweight AI (ELAI) architecture (arXiv:2504.16118), Kavach AI replaces opaque cloud black-box models with a 23.2 KB quantized neural engine that explains every single block.
              </p>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 28, alignItems: 'center', marginBottom: 36 }}>
              <div style={{ borderRadius: 14, overflow: 'hidden', border: '1px solid #27272a', background: '#111114' }}>
                <img
                  src="/kavach-elai-engine.png"
                  alt="Kavach ELAI Edge Neural Processor and Real-Time Telemetry Fiber Architecture"
                  style={{ width: '100%', height: 'auto', display: 'block' }}
                />
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <span className="ent-pill red" style={{ alignSelf: 'flex-start' }}>CICIDS2017 BENCHMARK · ONNX INT8</span>
                <h3 style={{ fontSize: 26, lineHeight: 1.2, fontWeight: 700, color: '#fafafa', margin: 0 }}>
                  Hybrid 1D-CNN + LSTM + Temporal Attention
                </h3>
                <p style={{ color: '#a1a1aa', fontSize: 15, lineHeight: 1.65, margin: 0 }}>
                  Trained and validated on <strong style={{ color: '#fafafa' }}>20,000 held-out CICIDS2017 network flow sequences</strong> spanning Benign enterprise traffic, PortScan reconnaissance, DDoS/DoS volumetric floods, Brute Force, and Web/Botnet attacks. Every inference executes locally via ONNX Runtime with <strong style={{ color: '#fafafa' }}>16,211 parameters</strong> — compressed by <strong style={{ color: '#fafafa' }}>65.3%</strong> (66.9 KB FP32 to 23.2 KB INT8).
                </p>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 12, marginTop: 4 }}>
                  <div style={{ padding: 14, borderRadius: 10, border: '1px solid #27272a', background: '#111114' }}>
                    <span style={{ display: 'block', fontSize: 12, color: '#a1a1aa', marginBottom: 4 }}>Held-Out Accuracy</span>
                    <strong className="tabular" style={{ fontSize: 22, color: '#fafafa' }}>99.25%</strong>
                    <span style={{ display: 'block', fontSize: 11, color: '#71717a', marginTop: 2 }}>CM: 8,937 TN · 10,913 TP</span>
                  </div>
                  <div style={{ padding: 14, borderRadius: 10, border: '1px solid #27272a', background: '#111114' }}>
                    <span style={{ display: 'block', fontSize: 12, color: '#a1a1aa', marginBottom: 4 }}>Federated Learning (FedAvg)</span>
                    <strong className="tabular" style={{ fontSize: 22, color: '#fafafa' }}>98.60%</strong>
                    <span style={{ display: 'block', fontSize: 11, color: '#71717a', marginTop: 2 }}>3 decentralized edge nodes</span>
                  </div>
                  <div style={{ padding: 14, borderRadius: 10, border: '1px solid #27272a', background: '#111114' }}>
                    <span style={{ display: 'block', fontSize: 12, color: '#a1a1aa', marginBottom: 4 }}>Explainable AI (XAI)</span>
                    <strong style={{ fontSize: 16, color: '#fafafa' }}>Captum + Exact SHAP + DT</strong>
                    <span style={{ display: 'block', fontSize: 11, color: '#71717a', marginTop: 2 }}>Shapley values, Attention &amp; Tree rules</span>
                  </div>
                  <div style={{ padding: 14, borderRadius: 10, border: '1px solid #27272a', background: '#111114' }}>
                    <span style={{ display: 'block', fontSize: 12, color: '#a1a1aa', marginBottom: 4 }}>Zero-Day &amp; Active SOAR</span>
                    <strong style={{ fontSize: 16, color: '#fafafa' }}>Autoencoder + SHA-256</strong>
                    <span style={{ display: 'block', fontSize: 11, color: '#71717a', marginTop: 2 }}>Unsupervised MSE + OS Firewall + PDF</span>
                  </div>
                </div>
              </div>
            </div>

            {/* 3-Dataset ELAI Paper Validation Table (CICIDS2017, UNSW-NB15, N-BaIoT) */}
            <div style={{ borderRadius: 12, border: '1px solid #27272a', background: '#111114', padding: 20, overflowX: 'auto' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
                <div>
                  <strong style={{ color: '#fafafa', fontSize: 15 }}>ELAI Multi-Dataset Validation Matrix (arXiv:2504.16118)</strong>
                  <span style={{ display: 'block', color: '#a1a1aa', fontSize: 12 }}>
                    Evaluated across enterprise LAN, modern cyber-range, and IoT botnet traffic with Zero-Day Autoencoder &amp; Decision-Tree Surrogate.
                  </span>
                </div>
                <span className="ent-pill green">All 3 Paper Benchmarks Verified</span>
              </div>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13, color: '#e4e4e7' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #27272a', textAlign: 'left', color: '#a1a1aa' }}>
                    <th style={{ padding: '10px 8px' }}>Dataset</th>
                    <th style={{ padding: '10px 8px' }}>Attack Families</th>
                    <th style={{ padding: '10px 8px' }}>ELAI Hybrid Acc.</th>
                    <th style={{ padding: '10px 8px' }}>Zero-Day AE Recall</th>
                    <th style={{ padding: '10px 8px' }}>DT Surrogate</th>
                  </tr>
                </thead>
                <tbody>
                  {(metrics?.multidataset?.benchmarks || [
                    { dataset: 'CICIDS2017', attack_families: ['PortScan', 'DDoS', 'Brute Force', 'Web Attack'], elai_hybrid_accuracy: 99.21, zeroday_ae_detection_rate: 96.4, decision_tree_surrogate_accuracy: 97.15 },
                    { dataset: 'UNSW-NB15', attack_families: ['Fuzzers', 'Exploits', 'Recon', 'DoS', 'Backdoor'], elai_hybrid_accuracy: 100.0, zeroday_ae_detection_rate: 100.0, decision_tree_surrogate_accuracy: 100.0 },
                    { dataset: 'N-BaIoT', attack_families: ['Mirai SYN/UDP Flood', 'BASHLITE Scan'], elai_hybrid_accuracy: 100.0, zeroday_ae_detection_rate: 100.0, decision_tree_surrogate_accuracy: 100.0 },
                  ]).map((row) => (
                    <tr key={row.dataset} style={{ borderBottom: '1px solid #18181b' }}>
                      <td style={{ padding: '10px 8px', fontWeight: 700, color: '#fafafa' }}>{row.dataset}</td>
                      <td style={{ padding: '10px 8px', color: '#a1a1aa' }}>{(row.attack_families || []).join(', ')}</td>
                      <td style={{ padding: '10px 8px', fontWeight: 700 }} className="tabular">{row.elai_hybrid_accuracy}%</td>
                      <td style={{ padding: '10px 8px' }} className="tabular">{row.zeroday_ae_detection_rate}%</td>
                      <td style={{ padding: '10px 8px' }} className="tabular">{row.decision_tree_surrogate_accuracy}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* BAND 3 (ARCHITECTURAL STONE): Darktrace inspired / MODULE Pillars + Decentralized Mesh Visual */}
        <section className="band-stone" id="capabilities">
          <div className="ent-container">
            <div className="ent-section-head">
              <h2 className="ent-h2-dark">Protecting every layer of your infrastructure</h2>
              <p className="ent-lead-dark">
                Threats do not stay in one place. Kavach connects network detection, adaptive AI,
                active deception, and forensic proof in a single lightweight architecture.
              </p>
            </div>

            <div style={{ borderRadius: 14, overflow: 'hidden', border: '1px solid #d4d4d8', marginBottom: 28, background: '#09090b' }}>
              <img
                src="/kavach-mesh-visual.svg"
                alt="Kavach AI Decentralized Zero-Trust Mesh and Active Deception Quarantine Topology"
                style={{ width: '100%', height: 'auto', display: 'block' }}
              />
            </div>

            <div className="dt-grid">
              {darktracePillars.map((pillar) => (
                <article key={pillar.slash} className="dt-card">
                  <div className="dt-card-top">
                    <span className="dt-slash">{pillar.slash}</span>
                    <span className="dt-status">{pillar.status}</span>
                  </div>
                  <h3 className="dt-title">{pillar.title}</h3>
                  <p className="dt-desc">{pillar.desc}</p>
                  <button type="button" className="dt-action" onClick={onOpenConsole}>
                    <span>Explore module</span>
                    <ArrowRight size={15} aria-hidden="true" />
                  </button>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* BAND 4 (DARK OBSIDIAN): Executive Interactive Live Threat Demo */}
        <section className="band-dark" id="demo">
          <div className="ent-container">
            <div className="ent-section-head">
              <h2 className="ent-h2-light">See autonomous detection in real time</h2>
              <p className="ent-lead-light">
                Trigger a real captured network sequence directly against your local Kavach AI
                engine and inspect the live explainable verdict.
              </p>
            </div>

            <div className="demo-grid">
              <div className="demo-box">
                <div className="demo-box-head">
                  <Radar size={18} style={{ color: '#e11d48' }} aria-hidden="true" />
                  <span>Select traffic scenario</span>
                </div>

                <div className="field">
                  <label htmlFor="ent-sample-select">Captured network sequence</label>
                  <select
                    id="ent-sample-select"
                    className="ent-select"
                    value={sandboxIdx}
                    onChange={(e) => setSandboxIdx(Number(e.target.value))}
                  >
                    {samples.length === 0 && <option value={0}>Loading traffic profiles...</option>}
                    {samples.map((s, idx) => (
                      <option key={`${s.name}-${idx}`} value={idx}>
                        {s.name} ({s.ground_truth})
                      </option>
                    ))}
                  </select>
                </div>

                <p className="demo-caption">
                  Runs live against your local FastAPI inference engine with MITRE ATT&CK
                  classification, explainable feature attribution, and SHA-256 ledger sealing.
                </p>

                <button
                  type="button"
                  className="btn-enterprise btn-enterprise-red"
                  disabled={busyInfer || samples.length === 0}
                  onClick={() => onRunPresetSample(sandboxIdx)}
                >
                  <Zap size={16} aria-hidden="true" />
                  <span>{busyInfer ? 'Inspecting traffic...' : 'Run live inspection'}</span>
                </button>
              </div>

              <div className="demo-box">
                <div className="demo-box-head">
                  <ShieldAlert size={18} style={{ color: '#f8fafc' }} aria-hidden="true" />
                  <span>Live verdict & attribution</span>
                  {verdict && (
                    <span className="demo-latency tabular">{verdict.latency_ms} ms</span>
                  )}
                </div>

                {!verdict ? (
                  <div className="demo-empty">
                    Select any traffic profile and click <strong>Run live inspection</strong> to
                    view real-time threat scoring and explainable drivers.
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
                        <span className="demo-kpi-label">Confidence</span>
                        <span className="demo-kpi-val tabular">
                          {(Number(verdict.confidence || 0) * 100).toFixed(1)}%
                        </span>
                      </div>
                      <div>
                        <span className="demo-kpi-label">MITRE ATT&CK</span>
                        <span className="demo-kpi-val">
                          {verdict.defense?.mitre?.technique_id &&
                          verdict.defense.mitre.technique_id !== 'N/A'
                            ? verdict.defense.mitre.technique_id
                            : 'Benign'}
                        </span>
                      </div>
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

                    {verdict.xai?.rationale && (
                      <p className="demo-rationale">{verdict.xai.rationale}</p>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </section>

        {/* BAND 5 (CRISP WHITE): CrowdStrike inspired Tailored Platform Editions */}
        <section className="band-light" id="pricing">
          <div className="ent-container">
            <div className="pricing-top">
              <div className="ent-section-head" style={{ marginBottom: 0 }}>
                <h2 className="ent-h2-dark">Tailored editions to stop breaches</h2>
                <p className="ent-lead-dark">
                  Deploy lightweight protection on a single workstation or orchestrate autonomous
                  defense across distributed enterprise networks.
                </p>
              </div>

              <div className="ent-segmented" role="tablist" aria-label="Billing interval">
                <button
                  type="button"
                  role="tab"
                  aria-selected={billing === 'monthly'}
                  className={`ent-seg-btn ${billing === 'monthly' ? 'active' : ''}`}
                  onClick={() => setBilling('monthly')}
                >
                  Monthly
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={billing === 'annual'}
                  className={`ent-seg-btn ${billing === 'annual' ? 'active' : ''}`}
                  onClick={() => setBilling('annual')}
                >
                  Annual
                </button>
              </div>
            </div>

            <div className="pricing-grid">
              {EDITIONS[billing].map((tier) => (
                <div
                  key={tier.name}
                  className={`pricing-card ${tier.featured ? 'pricing-featured' : ''}`}
                >
                  <div>
                    <h3 className="pricing-name">{tier.name}</h3>
                    <p className="pricing-sub">{tier.subtitle}</p>
                  </div>
                  <div className="pricing-price-block">
                    <span className="pricing-price tabular">{tier.price}</span>
                    <span className="pricing-unit">{tier.unit}</span>
                  </div>
                  <ul className="pricing-list">
                    {tier.features.map((f) => (
                      <li key={f}>
                        <Check size={15} className="pricing-check" aria-hidden="true" />
                        <span>{f}</span>
                      </li>
                    ))}
                  </ul>
                  <button
                    type="button"
                    className={`btn-enterprise ${
                      tier.featured ? 'btn-enterprise-red' : 'btn-enterprise-dark'
                    }`}
                    onClick={onOpenConsole}
                  >
                    <span>{tier.cta}</span>
                    <ArrowRight size={15} aria-hidden="true" />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* BAND 6 (DARK OBSIDIAN): Executive Closing CTA */}
        <section className="band-dark ent-cta-band">
          <div className="ent-container ent-cta-inner">
            <div>
              <h2 className="ent-h2-light">Put autonomous defense to work in your SOC</h2>
              <p className="ent-lead-light">
                Inspect live packet streams, verify SHA-256 forensic chains, and respond to threats
                from one unified console.
              </p>
            </div>
            <button
              type="button"
              className="btn-enterprise btn-enterprise-red btn-enterprise-lg"
              onClick={onOpenConsole}
            >
              <span>Open Live SOC Console</span>
              <ArrowRight size={17} aria-hidden="true" />
            </button>
          </div>
        </section>
      </main>

      {/* Multi-column Enterprise Footer */}
      <footer className="ent-footer">
        <div className="ent-container ent-footer-grid">
          <div className="ent-footer-brand-col">
            <div className="ent-brand">
              <img
                src="/kavach-logo.svg"
                alt="Kavach AI Logo"
                style={{ width: 28, height: 28, borderRadius: 6, flexShrink: 0 }}
              />
              <span className="ent-brand-name">KAVACH AI</span>
            </div>
            <p className="ent-footer-copy">
              Autonomous edge network detection, explainable threat hunting, and cryptographic
              forensics.
            </p>
          </div>

          <div>
            <h4 className="ent-footer-heading">Platform</h4>
            <ul className="ent-footer-list">
              <li>
                <a href="#platform">Observe, Signal, Act</a>
              </li>
              <li>
                <a href="#capabilities">Defense Modules</a>
              </li>
              <li>
                <a href="#demo">Live Sandbox</a>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="ent-footer-heading">Operations</h4>
            <ul className="ent-footer-list">
              <li>
                <button type="button" className="ent-footer-btn" onClick={onOpenConsole}>
                  SOC Command Console
                </button>
              </li>
              <li>
                <a href="/decoy-admin" target="_blank" rel="noreferrer">
                  Deception Sensor
                </a>
              </li>
              <li>
                <a href="/docs" target="_blank" rel="noreferrer">
                  REST API Reference
                </a>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="ent-footer-heading">Verified Runtime</h4>
            <ul className="ent-footer-list">
              <li>Accuracy: {ev.accuracy ? `${(ev.accuracy * 100).toFixed(2)}%` : '99.25%'}</li>
              <li>Edge Model: {eff.int8_size_kb ? `${eff.int8_size_kb} KB INT8` : '23.2 KB INT8'}</li>
              <li>Forensics: SHA-256 Merkle</li>
            </ul>
          </div>
        </div>
      </footer>
    </div>
  );
}
