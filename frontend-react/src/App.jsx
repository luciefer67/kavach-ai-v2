import React, { useCallback, useEffect, useState } from 'react';
import MarketingSite from './components/MarketingSite.jsx';
import SocConsole from './components/SocConsole.jsx';

function getInitialView() {
  if (typeof window === 'undefined') return 'website';
  return window.location.pathname.startsWith('/console') ? 'console' : 'website';
}

export default function App() {
  const [view, setView] = useState(getInitialView);

  const [health, setHealth] = useState(null);
  const [backendOffline, setBackendOffline] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [ghostMode, setGhostMode] = useState(false);

  const [metrics, setMetrics] = useState(null);
  const [layers, setLayers] = useState([]);
  const [samples, setSamples] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [blockchain, setBlockchain] = useState({ blocks: [], verification: {} });
  const [deception, setDeception] = useState({ traps: [], recent_captures: [] });
  const [soar, setSoar] = useState({
    webhook_configured: false,
    webhook_deliveries: 0,
    last_webhook_status: 'not_configured',
    firewall_enforcement_enabled: false,
    blocked_ips: [],
  });

  const [mode, setMode] = useState('preset');
  const [selectedSampleIdx, setSelectedSampleIdx] = useState(0);
  const [sequenceJson, setSequenceJson] = useState('');
  const [sourceIp, setSourceIp] = useState('192.168.10.14');
  const [destPort, setDestPort] = useState('80');
  const [formError, setFormError] = useState('');

  const [verdict, setVerdict] = useState(null);
  const [alertFilter, setAlertFilter] = useState('all');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [busyInfer, setBusyInfer] = useState(false);
  const [busySimulate, setBusySimulate] = useState(false);
  const [chainVerifyLabel, setChainVerifyLabel] = useState('Verify SHA-256 chain');

  const navigateTo = useCallback((nextView) => {
    setView(nextView);
    const nextPath = nextView === 'console' ? '/console' : '/';
    if (window.location.pathname !== nextPath) {
      window.history.pushState({ view: nextView }, '', nextPath);
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  useEffect(() => {
    const onPopState = () => setView(getInitialView());
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const fetchHealth = useCallback(async () => {
    try {
      const resp = await fetch('/api/health');
      if (!resp.ok) throw new Error('offline');
      const data = await resp.json();
      setHealth(data);
      setGhostMode(Boolean(data.ghost_mode));
      if (data.soar) setSoar(data.soar);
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
      // ignore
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

  const fetchAlerts = useCallback(
    async (filterVal = alertFilter) => {
      try {
        const resp = await fetch(
          `/api/alerts?filter_type=${encodeURIComponent(filterVal)}&limit=50`
        );
        if (resp.ok) {
          const data = await resp.json();
          setAlerts(data.alerts || []);
        }
      } catch {
        // ignore
      }
    },
    [alertFilter]
  );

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

  const fetchSoar = useCallback(async () => {
    try {
      const resp = await fetch('/api/soar/status');
      if (resp.ok) setSoar(await resp.json());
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
      fetchSoar(),
    ]);
  }, [
    fetchMetrics,
    fetchArchitecture,
    fetchAlerts,
    alertFilter,
    fetchBlockchain,
    fetchDeception,
    fetchSoar,
  ]);

  useEffect(() => {
    Promise.all([fetchHealth(), fetchSamples(), refreshAll()]);
  }, [fetchHealth, fetchSamples, refreshAll]);

  // Real-time WebSocket Telemetry Stream (/ws/telemetry) with automatic reconnect
  useEffect(() => {
    let ws;
    let reconnectTimer;
    let disposed = false;

    const connectWs = () => {
      if (disposed || typeof window === 'undefined') return;
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const wsUrl = `${proto}//${window.location.host}/ws/telemetry`;
      try {
        ws = new WebSocket(wsUrl);
      } catch {
        return;
      }

      ws.onopen = () => {
        setWsConnected(true);
        setBackendOffline(false);
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === 'alert' && msg.data) {
            setAlerts((prev) => {
              const filtered = prev.filter((item) => item.id !== msg.data.id);
              return [msg.data, ...filtered].slice(0, 50);
            });
            fetchMetrics();
            fetchBlockchain();
            fetchSoar();
          } else if (msg.type === 'deception') {
            fetchDeception();
            fetchBlockchain();
          } else if (msg.type === 'ghost_mode' && msg.data) {
            setGhostMode(Boolean(msg.data.ghost_mode));
            fetchArchitecture();
          } else if (msg.type === 'soar' && msg.data) {
            setSoar(msg.data);
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (!disposed) {
          reconnectTimer = setTimeout(connectWs, 3000);
        }
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connectWs();
    return () => {
      disposed = true;
      clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, [fetchMetrics, fetchBlockchain, fetchDeception, fetchArchitecture, fetchSoar]);

  // Fallback polling when WebSocket is disconnected or user keeps auto-poll enabled
  useEffect(() => {
    if (!autoRefresh) return undefined;
    const intervalMs = wsConnected ? 15000 : 4000;
    const id = setInterval(() => {
      refreshAll();
    }, intervalMs);
    return () => clearInterval(id);
  }, [autoRefresh, wsConnected, refreshAll]);

  const handleSampleChange = (idx) => {
    setSelectedSampleIdx(idx);
    const sample = samples[idx];
    if (!sample) return;
    setSequenceJson(JSON.stringify(sample.sequence));
    if (sample.dest_port) setDestPort(String(sample.dest_port));
  };

  const executeInfer = async (sequence, ip, port, srcTag) => {
    setBusyInfer(true);
    setFormError('');
    try {
      const resp = await fetch('/infer', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sequence,
          source_ip: ip || '192.168.10.14',
          dest_port: Number(port) || 80,
          protocol: 'TCP',
          source: srcTag,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) {
        setFormError(data.detail || 'Inference failed.');
        return;
      }
      setVerdict(data);
      await refreshAll();
    } catch {
      setFormError('Could not reach inference endpoint.');
    } finally {
      setBusyInfer(false);
    }
  };

  const handleInferSubmit = async (e) => {
    e.preventDefault();
    let sequence;
    if (mode === 'preset') {
      const sample = samples[selectedSampleIdx];
      if (!sample) {
        setFormError('Please select a valid traffic sample.');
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
    await executeInfer(sequence, sourceIp.trim(), destPort, 'soc-console');
  };

  const handleRunPresetSample = async (idx) => {
    const sample = samples[idx];
    if (!sample) return;
    setSelectedSampleIdx(idx);
    await executeInfer(
      sample.sequence,
      '192.168.10.42',
      sample.dest_port || 80,
      'website-demo'
    );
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

  const handleSaveSoarConfig = async (payload) => {
    const resp = await fetch('/api/soar/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (resp.ok) {
      setSoar(await resp.json());
    }
  };

  const handleTestWebhook = async () => {
    const resp = await fetch('/api/soar/test-webhook', { method: 'POST' });
    await fetchSoar();
    return resp.ok ? resp.json() : { sent: false, detail: 'Request failed' };
  };

  const handleUnblockIp = async (ip) => {
    await fetch('/api/soar/unblock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip }),
    });
    await fetchSoar();
  };

  const handleInspectRow = (item) => {
    setVerdict(item);
    if (item.sequence) setSequenceJson(JSON.stringify(item.sequence));
    if (item.source_ip) setSourceIp(item.source_ip);
    if (item.dest_port) setDestPort(String(item.dest_port));
    const el = document.getElementById('analyzer');
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return view === 'website' ? (
    <MarketingSite
      health={health}
      backendOffline={backendOffline}
      ghostMode={ghostMode}
      metrics={metrics}
      layers={layers}
      samples={samples}
      alerts={alerts}
      verdict={verdict}
      busyInfer={busyInfer}
      busySimulate={busySimulate}
      onOpenConsole={() => navigateTo('console')}
      onToggleGhost={handleToggleGhost}
      onSimulate={handleSimulate}
      onRunPresetSample={handleRunPresetSample}
    />
  ) : (
    <SocConsole
      health={health}
      backendOffline={backendOffline}
      wsConnected={wsConnected}
      ghostMode={ghostMode}
      metrics={metrics}
      layers={layers}
      samples={samples}
      alerts={alerts}
      blockchain={blockchain}
      deception={deception}
      soar={soar}
      verdict={verdict}
      alertFilter={alertFilter}
      autoRefresh={autoRefresh}
      busyInfer={busyInfer}
      busySimulate={busySimulate}
      chainVerifyLabel={chainVerifyLabel}
      formError={formError}
      mode={mode}
      selectedSampleIdx={selectedSampleIdx}
      sequenceJson={sequenceJson}
      sourceIp={sourceIp}
      destPort={destPort}
      onBackToWebsite={() => navigateTo('website')}
      onSetMode={(m) => {
        setMode(m);
        setFormError('');
      }}
      onSampleChange={handleSampleChange}
      onSetSequenceJson={setSequenceJson}
      onSetSourceIp={setSourceIp}
      onSetDestPort={setDestPort}
      onInferSubmit={handleInferSubmit}
      onSimulate={handleSimulate}
      onToggleGhost={handleToggleGhost}
      onVerifyChain={handleVerifyChain}
      onTriggerTrap={handleTriggerTrap}
      onClearAlerts={handleClearAlerts}
      onChangeFilter={(f) => {
        setAlertFilter(f);
        fetchAlerts(f);
      }}
      onToggleAutoRefresh={setAutoRefresh}
      onRefreshAll={refreshAll}
      onInspectRow={handleInspectRow}
      onSaveSoarConfig={handleSaveSoarConfig}
      onTestWebhook={handleTestWebhook}
      onUnblockIp={handleUnblockIp}
    />
  );
}
