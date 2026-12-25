const state = {
  mode: "preset",
  filter: "all",
  ghostMode: false,
  samples: [],
  alerts: [],
  refreshTimer: null,
};

const els = {
  status: document.getElementById("system-status"),
  btnGhost: document.getElementById("btn-ghost"),
  btnSimulate: document.getElementById("btn-simulate"),
  kpiTotal: document.getElementById("kpi-total"),
  kpiBenign: document.getElementById("kpi-benign"),
  kpiThreats: document.getElementById("kpi-threats"),
  kpiThreatRate: document.getElementById("kpi-threat-rate"),
  kpiAccuracy: document.getElementById("kpi-accuracy"),
  kpiFootprint: document.getElementById("kpi-footprint"),
  kpiBlocks: document.getElementById("kpi-blocks"),
  kpiChainStatus: document.getElementById("kpi-chain-status"),
  layerGrid: document.getElementById("layer-grid"),
  tabPreset: document.getElementById("tab-preset"),
  tabCustom: document.getElementById("tab-custom"),
  presetControls: document.getElementById("preset-controls"),
  customControls: document.getElementById("custom-controls"),
  sampleSelect: document.getElementById("sample-select"),
  sequenceJson: document.getElementById("sequence-json"),
  sourceIp: document.getElementById("source-ip"),
  destPort: document.getElementById("dest-port"),
  inferForm: document.getElementById("infer-form"),
  btnInfer: document.getElementById("btn-infer"),
  formError: document.getElementById("form-error"),
  verdictEmpty: document.getElementById("verdict-empty"),
  verdictBody: document.getElementById("verdict-body"),
  verdictLatency: document.getElementById("verdict-latency"),
  verdictClass: document.getElementById("verdict-class"),
  verdictConf: document.getElementById("verdict-conf"),
  verdictMitre: document.getElementById("verdict-mitre"),
  verdictAction: document.getElementById("verdict-action"),
  verdictAnomaly: document.getElementById("verdict-anomaly"),
  xaiAttrList: document.getElementById("xai-attr-list"),
  xaiPeak: document.getElementById("xai-peak"),
  attnHeatmap: document.getElementById("attn-heatmap"),
  xaiRationale: document.getElementById("xai-rationale"),
  alertsTbody: document.getElementById("alerts-tbody"),
  autoRefresh: document.getElementById("auto-refresh"),
  btnClear: document.getElementById("btn-clear"),
  btnVerifyChain: document.getElementById("btn-verify-chain"),
  merkleRoot: document.getElementById("merkle-root"),
  blockchainTbody: document.getElementById("blockchain-tbody"),
  trapList: document.getElementById("trap-list"),
  deceptionLog: document.getElementById("deception-log"),
  btnTriggerTrap: document.getElementById("btn-trigger-trap"),
  diagSamples: document.getElementById("diag-samples"),
  cmTn: document.getElementById("cm-tn"),
  cmFp: document.getElementById("cm-fp"),
  cmFn: document.getElementById("cm-fn"),
  cmTp: document.getElementById("cm-tp"),
  specArch: document.getElementById("spec-arch"),
  specParams: document.getElementById("spec-params"),
  specSize: document.getElementById("spec-size"),
  specLat: document.getElementById("spec-lat"),
  specPr: document.getElementById("spec-pr"),
};

function formatUtcTime(iso) {
  try {
    return new Date(iso).toISOString().slice(11, 19);
  } catch {
    return "--";
  }
}

function setMode(mode) {
  state.mode = mode;
  const isPreset = mode === "preset";
  els.tabPreset.classList.toggle("active", isPreset);
  els.tabPreset.setAttribute("aria-selected", String(isPreset));
  els.tabCustom.classList.toggle("active", !isPreset);
  els.tabCustom.setAttribute("aria-selected", String(!isPreset));
  els.presetControls.classList.toggle("hidden", !isPreset);
  els.customControls.classList.toggle("hidden", isPreset);
  els.formError.classList.add("hidden");
}

function updateGhostButton(enabled) {
  state.ghostMode = Boolean(enabled);
  els.btnGhost.setAttribute("aria-checked", String(state.ghostMode));
  els.btnGhost.querySelector("span").textContent = state.ghostMode ? "Ghost mode: Stealth" : "Ghost mode: Off";
}

function showError(msg) {
  els.formError.textContent = msg;
  els.formError.classList.remove("hidden");
}

function renderVerdict(record) {
  els.verdictEmpty.classList.add("hidden");
  els.verdictBody.classList.remove("hidden");

  const isThreat = Boolean(record.is_threat);
  els.verdictClass.textContent = record.prediction;
  els.verdictClass.className = "verdict-class " + (isThreat ? "value-threat" : "value-ok");
  els.verdictConf.textContent = `${(record.confidence * 100).toFixed(1)}%`;
  els.verdictLatency.textContent = `${record.latency_ms} ms`;

  const mitre = record.defense?.mitre;
  els.verdictMitre.textContent = mitre && mitre.technique_id !== "N/A"
    ? `${mitre.technique_id} (${mitre.technique_name})`
    : "Benign baseline";
  els.verdictAction.textContent = record.defense?.action || "Monitor";
  els.verdictAnomaly.textContent = `${record.xai?.anomaly_score ?? 0} sigma`;

  // Render SHAP-style feature attributions
  const attrs = record.xai?.feature_attributions || [];
  els.xaiAttrList.innerHTML = attrs
    .map((a) => {
      const pct = Math.min(100, Math.round(Math.abs(a.normalized) * 100));
      const fillCls = a.impact >= 0 ? (isThreat ? "fill-threat" : "fill-ok") : "fill-accent";
      return `
        <div class="prob-row">
          <div class="prob-labels">
            <span>${a.feature}</span>
            <span class="tabular">${a.impact >= 0 ? "+" : ""}${a.impact.toFixed(4)}</span>
          </div>
          <div class="prob-track">
            <div class="prob-fill ${fillCls}" style="width: ${pct}%"></div>
          </div>
        </div>`;
    })
    .join("");

  // Render 10-step Temporal Attention Heatmap
  const weights = record.xai?.attention_weights || [];
  const maxW = Math.max(...weights, 0.01);
  els.xaiPeak.textContent = `Peak: T${record.xai?.peak_timestep ?? 1}`;
  els.attnHeatmap.innerHTML = weights
    .map((w, i) => {
      const alpha = (0.12 + 0.65 * (w / maxW)).toFixed(2);
      const bg = isThreat ? `rgba(251, 113, 133, ${alpha})` : `rgba(56, 189, 248, ${alpha})`;
      return `
        <div class="attn-cell" style="background-color: ${bg}">
          <span class="attn-step">T${i + 1}</span>
          <span class="attn-val">${Math.round(w * 100)}%</span>
        </div>`;
    })
    .join("");

  els.xaiRationale.textContent = record.xai?.rationale || "";
}

async function fetchHealth() {
  try {
    const resp = await fetch("/api/health");
    if (!resp.ok) throw new Error("offline");
    const data = await resp.json();
    els.status.textContent = data.loki_connected
      ? "ELAI engine online, Loki connected"
      : "ELAI engine online, local audit buffer";
    els.status.className = "status-text online";
    updateGhostButton(data.ghost_mode);
    if (data.model) {
      els.specArch.textContent = data.model.architecture;
    }
  } catch {
    els.status.textContent = "Backend unreachable";
    els.status.className = "status-text offline";
  }
}

async function fetchArchitecture() {
  try {
    const resp = await fetch("/api/architecture");
    if (!resp.ok) return;
    const data = await resp.json();
    els.layerGrid.innerHTML = (data.layers || [])
      .map((l) => {
        const cls = l.status === "stealth" ? "stealth" : l.status === "local-buffer" ? "warn" : "";
        return `
          <div class="layer-cell">
            <div class="layer-top">
              <span class="layer-title">L${l.layer} ${l.name}</span>
              <span class="layer-state ${cls}">${l.status}</span>
            </div>
            <p class="layer-desc">${l.summary}</p>
          </div>`;
      })
      .join("");
  } catch {
    // ignore transient poll errors
  }
}

async function fetchMetrics() {
  try {
    const resp = await fetch("/api/metrics");
    if (!resp.ok) return;
    const data = await resp.json();
    const rt = data.runtime;
    const ev = data.evaluation;
    const bc = data.blockchain;

    els.kpiTotal.textContent = String(rt.total_inferences);
    els.kpiBenign.textContent = `${rt.benign_count} benign flows`;
    els.kpiThreats.textContent = String(rt.threats_detected);
    els.kpiThreatRate.textContent = `${rt.threat_rate.toFixed(1)}% threat rate`;

    if (bc) {
      els.kpiBlocks.textContent = `${bc.blocks} blocks`;
      els.kpiChainStatus.textContent = bc.valid ? "SHA-256 chain verified" : "Integrity alert";
    }

    if (ev && ev.accuracy) {
      els.kpiAccuracy.textContent = `${(ev.accuracy * 100).toFixed(2)}%`;
      els.diagSamples.textContent = `${ev.test_samples.toLocaleString()} test sequences`;
      els.specPr.textContent = `${(ev.precision * 100).toFixed(2)}% / ${(ev.recall * 100).toFixed(2)}% / ${(ev.f1_score * 100).toFixed(2)}%`;

      const cm = ev.confusion_matrix || [[0, 0], [0, 0]];
      els.cmTn.textContent = cm[0][0].toLocaleString();
      els.cmFp.textContent = cm[0][1].toLocaleString();
      els.cmFn.textContent = cm[1][0].toLocaleString();
      els.cmTp.textContent = cm[1][1].toLocaleString();

      const eff = ev.edge_efficiency;
      if (eff) {
        els.kpiFootprint.textContent = `${eff.int8_size_kb} KB INT8 (${eff.size_reduction_pct}% smaller)`;
        els.specParams.textContent = eff.parameters.toLocaleString();
        els.specSize.textContent = `${eff.fp32_size_kb} KB -> ${eff.int8_size_kb} KB (-${eff.size_reduction_pct}%)`;
        els.specLat.textContent = `${eff.fp32_latency_ms} ms -> ${eff.int8_latency_ms} ms`;
      }
    }
  } catch {
    // ignore transient poll errors
  }
}

async function fetchSamples() {
  try {
    const resp = await fetch("/api/samples");
    if (!resp.ok) return;
    const data = await resp.json();
    state.samples = data.samples || [];
    els.sampleSelect.innerHTML = "";
    state.samples.forEach((sample, index) => {
      const opt = document.createElement("option");
      opt.value = String(index);
      opt.textContent = `${sample.name} [Ground truth: ${sample.ground_truth}]`;
      els.sampleSelect.appendChild(opt);
    });
    if (state.samples.length > 0) {
      syncSelectedSample(0);
    }
  } catch {
    els.sampleSelect.innerHTML = '<option value="">Unable to load samples</option>';
  }
}

function syncSelectedSample(index) {
  const sample = state.samples[index];
  if (!sample) return;
  els.sequenceJson.value = JSON.stringify(sample.sequence);
  if (sample.dest_port) {
    els.destPort.value = String(sample.dest_port);
  }
}

async function fetchAlerts() {
  try {
    const resp = await fetch(`/api/alerts?filter_type=${encodeURIComponent(state.filter)}&limit=50`);
    if (!resp.ok) return;
    const data = await resp.json();
    state.alerts = data.alerts || [];
    renderAlertsTable();
  } catch {
    // ignore
  }
}

function renderAlertsTable() {
  if (state.alerts.length === 0) {
    els.alertsTbody.innerHTML =
      '<tr><td colspan="8" class="table-empty">No telemetry events match this filter yet.</td></tr>';
    return;
  }

  els.alertsTbody.innerHTML = state.alerts
    .map(
      (item, idx) => `
      <tr data-alert-index="${idx}">
        <td class="tabular">${item.id}</td>
        <td class="tabular">${formatUtcTime(item.timestamp)}</td>
        <td>${item.mesh_node || "Mesh Node 1"}</td>
        <td class="tabular">${item.source_ip}:${item.dest_port}</td>
        <td><span class="status-cell ${item.is_threat ? "threat" : "benign"}">${item.prediction}</span></td>
        <td class="tabular">${(item.confidence * 100).toFixed(1)}%</td>
        <td>${item.defense?.action || "Monitor"}</td>
        <td><code>${item.blockchain_hash || "--"}</code></td>
      </tr>`
    )
    .join("");
}

async function fetchBlockchain() {
  try {
    const resp = await fetch("/api/blockchain?limit=8");
    if (!resp.ok) return;
    const data = await resp.json();
    els.merkleRoot.textContent = data.verification?.merkle_root || "--";
    const blocks = data.blocks || [];
    els.blockchainTbody.innerHTML = blocks
      .map(
        (b) => `
        <tr>
          <td class="tabular">#${b.index}</td>
          <td>${b.event_type}</td>
          <td><code>${b.block_hash.slice(0, 18)}...</code></td>
          <td class="tabular">${formatUtcTime(b.timestamp)}</td>
        </tr>`
      )
      .join("");
  } catch {
    // ignore
  }
}

async function fetchDeception() {
  try {
    const resp = await fetch("/api/deception");
    if (!resp.ok) return;
    const data = await resp.json();
    els.trapList.innerHTML = (data.traps || [])
      .map(
        (t) => `
        <div class="trap-row">
          <div>
            <strong>${t.name}</strong>
            <p class="layer-desc"><code>${t.endpoint}</code></p>
          </div>
          <span class="muted-meta">${t.hits} captures</span>
        </div>`
      )
      .join("");

    const captures = data.recent_captures || [];
    if (captures.length === 0) {
      els.deceptionLog.innerHTML = '<p class="muted-meta">No deception captures recorded yet.</p>';
    } else {
      els.deceptionLog.innerHTML = captures
        .slice(0, 5)
        .map(
          (c) => `
          <div class="capture-item">
            <strong>${c.trap_name}</strong> captured <code>${c.source_ip}</code> at ${formatUtcTime(c.timestamp)} UTC: ${c.notes}
          </div>`
        )
        .join("");
    }
  } catch {
    // ignore
  }
}

async function refreshAll() {
  await Promise.all([fetchMetrics(), fetchArchitecture(), fetchAlerts(), fetchBlockchain(), fetchDeception()]);
}

async function runInference(event) {
  event.preventDefault();
  els.formError.classList.add("hidden");

  let sequence;
  if (state.mode === "preset") {
    const idx = Number(els.sampleSelect.value);
    const sample = state.samples[idx];
    if (!sample) {
      showError("Please select a valid traffic sample.");
      return;
    }
    sequence = sample.sequence;
  } else {
    try {
      sequence = JSON.parse(els.sequenceJson.value);
    } catch {
      showError("Invalid JSON format. Provide a 2D array like [[10, 20.5, 4500], ...].");
      return;
    }
  }

  els.btnInfer.disabled = true;
  els.btnInfer.textContent = "Analyzing...";
  try {
    const resp = await fetch("/infer", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sequence,
        source_ip: els.sourceIp.value.trim() || "192.168.10.14",
        dest_port: Number(els.destPort.value) || 80,
        protocol: "TCP",
        source: "dashboard",
      }),
    });
    const data = await resp.json();
    if (!resp.ok) {
      showError(data.detail || "Inference failed.");
      return;
    }
    renderVerdict(data);
    await refreshAll();
  } catch {
    showError("Could not reach inference endpoint.");
  } finally {
    els.btnInfer.disabled = false;
    els.btnInfer.textContent = "Run ELAI inference";
  }
}

async function simulateBurst() {
  els.btnSimulate.disabled = true;
  els.btnSimulate.textContent = "Simulating...";
  try {
    const resp = await fetch("/api/simulate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ count: 8 }),
    });
    if (resp.ok) {
      const data = await resp.json();
      if (data.results && data.results.length > 0) {
        renderVerdict(data.results[data.results.length - 1]);
      }
      await refreshAll();
    }
  } finally {
    els.btnSimulate.disabled = false;
    els.btnSimulate.textContent = "Simulate 8 flows";
  }
}

async function toggleGhostMode() {
  const nextVal = !state.ghostMode;
  const resp = await fetch("/api/ghost-mode", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled: nextVal }),
  });
  if (resp.ok) {
    const data = await resp.json();
    updateGhostButton(data.ghost_mode);
    await refreshAll();
  }
}

async function verifyBlockchain() {
  els.btnVerifyChain.textContent = "Verifying...";
  try {
    const resp = await fetch("/api/blockchain/verify", { method: "POST" });
    if (resp.ok) {
      const res = await resp.json();
      els.btnVerifyChain.textContent = res.valid ? "Verified intact" : "Tamper detected";
      setTimeout(() => {
        els.btnVerifyChain.textContent = "Verify SHA-256 chain";
      }, 2200);
      await fetchBlockchain();
    }
  } catch {
    els.btnVerifyChain.textContent = "Verify SHA-256 chain";
  }
}

async function triggerDeceptionTest() {
  await fetch("/api/deception/trigger", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      trap_id: "trap-ssh",
      source_ip: "172.16.0.99",
      notes: "Port 2222 SSH honeypot probe logged",
    }),
  });
  await refreshAll();
}

async function clearAlerts() {
  await fetch("/api/alerts", { method: "DELETE" });
  await refreshAll();
}

function setupPolling() {
  if (state.refreshTimer) clearInterval(state.refreshTimer);
  state.refreshTimer = setInterval(() => {
    if (els.autoRefresh.checked) {
      refreshAll();
    }
  }, 4000);
}

// Event listeners
els.tabPreset.addEventListener("click", () => setMode("preset"));
els.tabCustom.addEventListener("click", () => setMode("custom"));
els.sampleSelect.addEventListener("change", (e) => syncSelectedSample(Number(e.target.value)));
els.inferForm.addEventListener("submit", runInference);
els.btnSimulate.addEventListener("click", simulateBurst);
els.btnGhost.addEventListener("click", toggleGhostMode);
els.btnVerifyChain.addEventListener("click", verifyBlockchain);
els.btnTriggerTrap.addEventListener("click", triggerDeceptionTest);
els.btnClear.addEventListener("click", clearAlerts);

document.querySelectorAll("[data-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.filter = btn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((b) => {
      const active = b.dataset.filter === state.filter;
      b.classList.toggle("active", active);
      b.setAttribute("aria-selected", String(active));
    });
    fetchAlerts();
  });
});

els.alertsTbody.addEventListener("click", (e) => {
  const row = e.target.closest("tr[data-alert-index]");
  if (!row) return;
  const item = state.alerts[Number(row.dataset.alertIndex)];
  if (!item) return;
  renderVerdict(item);
  els.sequenceJson.value = JSON.stringify(item.sequence);
  els.sourceIp.value = item.source_ip;
  els.destPort.value = String(item.dest_port);
});

(async function init() {
  await Promise.all([fetchHealth(), fetchSamples(), refreshAll()]);
  setupPolling();
})();
