import json
import os
import random
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

import numpy as np
import torch
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

from backend.api.xai import HAS_CAPTUM, explain_prediction
from backend.blockchain.ledger import ForensicLedger
from backend.defense.engine import DefenseOrchestrator
from backend.defense.soar import soar
from backend.forensics.ip_intel import lookup_ip_intelligence
from backend.forensics.pcap_analyzer import analyze_pcap_bytes, build_sample_attack_pcap
from backend.forensics.pdf_report import build_incident_pdf
from backend.guardrails.engine import apply_decision_guardrails, validate_telemetry_input
from backend.logging.loki_logger import check_loki_status, send_to_loki
from backend.ml.zeroday import ZeroDayAndShapEngine
from backend.realtime.hub import hub
from backend.security.auth import auth_required, authenticate_user, require_soc_auth
from backend.storage.db import AlertStore
from ml.train_lstm import KavachELAI

try:
    import onnxruntime as ort

    HAS_ORT = True
except Exception:
    HAS_ORT = False

router = APIRouter()

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODEL_PATH = os.path.join(BASE_DIR, "ml", "kavach_lstm_v2.pth")
ONNX_PATH = os.path.join(BASE_DIR, "ml", "kavach_elai.onnx")
SAMPLES_PATH = os.path.join(BASE_DIR, "ml", "datasets", "processed", "samples.json")
LEDGER_PATH = os.path.join(BASE_DIR, "backend", "blockchain", "audit_chain.json")
DB_PATH = os.path.join(BASE_DIR, "backend", "storage", "kavach_soc.db")

# Load ELAI Hybrid 1D-CNN + LSTM + Temporal Attention checkpoint
checkpoint = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
architecture_name = checkpoint.get("architecture", "KavachELAI (1D-CNN + LSTM + Temporal Attention)")
class_names = checkpoint.get("class_names", ["Benign", "PortScan"])
feature_names = checkpoint.get("feature_names", ["packet_count", "packet_rate", "byte_rate"])
input_size = int(checkpoint.get("input_size", 3))
conv_channels = int(checkpoint.get("conv_channels", 32))
hidden_size = int(checkpoint.get("hidden_size", 48))
num_classes = int(checkpoint.get("num_classes", len(class_names)))

scaler_mean = np.array(checkpoint["scaler_mean"], dtype=np.float32) if "scaler_mean" in checkpoint else None
scaler_std = np.array(checkpoint["scaler_std"], dtype=np.float32) if "scaler_std" in checkpoint else None
benign_mean = np.array(checkpoint["benign_mean"], dtype=np.float32) if "benign_mean" in checkpoint else None
benign_std = np.array(checkpoint["benign_std"], dtype=np.float32) if "benign_std" in checkpoint else None
eval_metrics = checkpoint.get("metrics", {})

# PyTorch model (kept for Captum XAI & fallback)
model = KavachELAI(
    input_size=input_size,
    conv_channels=conv_channels,
    hidden_size=hidden_size,
    num_classes=num_classes,
)
model.load_state_dict(checkpoint["model_state"])
model.eval()

# ONNX Runtime session for lightweight edge inference
ort_session = None
inference_runtime = "PyTorch CPU"
if HAS_ORT and os.path.exists(ONNX_PATH):
    try:
        ort_session = ort.InferenceSession(ONNX_PATH, providers=["CPUExecutionProvider"])
        inference_runtime = "ONNX Runtime (Edge CPU)"
    except Exception:
        ort_session = None

# Core Kavach AI subsystems (permanent SQLite + SHA-256 Ledger + Defense Orchestrator + Zero-Day AE/SHAP)
START_TIME = time.time()
STATE_LOCK = threading.Lock()
alert_store = AlertStore(DB_PATH)
ledger = ForensicLedger(LEDGER_PATH)
defense = DefenseOrchestrator()
zeroday_engine = ZeroDayAndShapEngine(
    base_dir=BASE_DIR,
    input_size=input_size,
    feature_names=feature_names,
    scaler_mean=scaler_mean,
    scaler_std=scaler_std,
)
BENCHMARKS_PATH = os.path.join(BASE_DIR, "ml", "multidataset_benchmarks.json")


def _load_multidataset_benchmarks() -> dict:
    if os.path.exists(BENCHMARKS_PATH):
        with open(BENCHMARKS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return {"benchmarks": []}

SIM_IPS = [
    "192.168.10.5",
    "192.168.10.14",
    "172.16.0.1",
    "10.0.0.42",
    "192.168.10.50",
    "10.12.4.19",
]


def _load_samples() -> list[dict]:
    if os.path.exists(SAMPLES_PATH):
        with open(SAMPLES_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return []


class LogSequence(BaseModel):
    sequence: list[list[float]] = Field(..., description="2D array [timesteps, features]")
    source_ip: Optional[str] = Field(default="192.168.10.5")
    dest_port: Optional[int] = Field(default=80)
    protocol: Optional[str] = Field(default="TCP")
    source: Optional[str] = Field(default="dashboard")
    behavioral_hint: Optional[str] = Field(default=None)
    unique_ports: Optional[int] = Field(default=1)


class SimulateRequest(BaseModel):
    count: int = Field(default=8, ge=1, le=50)


class GhostModeRequest(BaseModel):
    enabled: bool


class DeceptionTriggerRequest(BaseModel):
    trap_id: str = Field(default="trap-ssh")
    source_ip: str = Field(default="172.16.0.99")
    notes: str = Field(default="Simulated reconnaissance probe against honeypot sensor")


class LoginRequest(BaseModel):
    username: str
    password: str


class SOARConfigRequest(BaseModel):
    webhook_url: Optional[str] = None
    firewall_enabled: Optional[bool] = None


class UnblockRequest(BaseModel):
    ip: str


def _run_inference(
    sequence: list[list[float]],
    source_ip: str = "192.168.10.5",
    dest_port: int = 80,
    protocol: str = "TCP",
    source: str = "api",
    ground_truth: Optional[str] = None,
    behavioral_hint: Optional[str] = None,
    unique_ports: int = 1,
) -> dict:
    if not sequence or not isinstance(sequence, list):
        raise HTTPException(status_code=422, detail="Sequence must be a non-empty 2D list.")

    try:
        arr = np.asarray(sequence, dtype=np.float32)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=f"Invalid numeric sequence: {exc}")

    if arr.ndim != 2 or arr.shape[1] != input_size:
        raise HTTPException(
            status_code=422,
            detail=f"Expected shape [timesteps, {input_size}], got {list(arr.shape)}.",
        )

    input_check = validate_telemetry_input(arr)
    arr = input_check["clean_array"]

    t0 = time.perf_counter()
    if scaler_mean is not None and scaler_std is not None:
        arr_scaled = (np.log1p(np.clip(arr, 0.0, None)) - scaler_mean) / scaler_std
    else:
        arr_scaled = arr

    # Fast Edge Inference via ONNX Runtime when available
    if ort_session is not None:
        ort_in = arr_scaled[np.newaxis, :, :].astype(np.float32)
        logits_np, attn_np = ort_session.run(None, {"sequence": ort_in})
        exp_l = np.exp(logits_np[0] - np.max(logits_np[0]))
        probs = exp_l / np.sum(exp_l)
        precomputed_attn = attn_np[0].tolist()
    else:
        with torch.no_grad():
            logits, attn = model(
                torch.tensor(arr_scaled, dtype=torch.float32).unsqueeze(0),
                return_attention=True,
            )
            probs = torch.softmax(logits, dim=1)[0].numpy()
            precomputed_attn = attn[0].cpu().numpy().tolist()

    idx = int(np.argmax(probs))
    confidence = round(float(probs[idx]), 4)
    prediction = str(class_names[idx]) if idx < len(class_names) else str(idx)

    xai = explain_prediction(
        model=model,
        arr_scaled=arr_scaled,
        feature_names=feature_names,
        pred_idx=idx,
        class_names=class_names,
        benign_mean=benign_mean,
        benign_std=benign_std,
        precomputed_attn=precomputed_attn,
    )

    # Exact Shapley (SHAP) + Interpretable Decision-Tree Surrogate + Unsupervised Zero-Day Autoencoder
    def _predict_threat_prob(masked_scaled: np.ndarray) -> float:
        if ort_session is not None:
            l_np, _ = ort_session.run(None, {"sequence": masked_scaled[np.newaxis, :, :].astype(np.float32)})
            e = np.exp(l_np[0] - np.max(l_np[0]))
            p = e / np.sum(e)
            return float(p[1] if len(p) > 1 else p[0])
        with torch.no_grad():
            lg = model(torch.tensor(masked_scaled, dtype=torch.float32).unsqueeze(0))
            p = torch.softmax(lg, dim=1)[0].numpy()
            return float(p[1] if len(p) > 1 else p[0])

    xai["exact_shap"] = zeroday_engine.explain_exact_shap(arr_scaled, _predict_threat_prob)
    xai["decision_tree"] = zeroday_engine.explain_decision_tree_rule(arr)
    zero_day_info = zeroday_engine.score_zero_day(arr)

    # Hybrid Behavioral + Unsupervised Zero-Day Fusion
    if behavioral_hint in {"PortScan", "SYN Flood", "Brute Force", "DDoS Flood", "SSH Brute Force"}:
        prediction = behavioral_hint
        confidence = max(confidence, 0.92)
        xai["rationale"] = (
            f"Hybrid Live Guard + ELAI detected {behavioral_hint} from {source_ip} "
            f"(unique destination ports: {unique_ports}). " + xai["rationale"]
        )
    elif prediction.lower() == "benign" and (
        xai["anomaly_score"] >= 4.0
        or (
            zero_day_info["is_zero_day_anomaly"]
            and zero_day_info["anomaly_ratio"] >= 3.0
            and xai["anomaly_score"] >= 3.0
        )
    ):
        prediction = "Zero-Day Anomaly"
        confidence = max(confidence, 0.88)
        xai["rationale"] = (
            f"Unsupervised Zero-Day Autoencoder triggered (MSE={zero_day_info['reconstruction_mse']} vs "
            f"p99={zero_day_info['threshold_p99']}). " + xai["rationale"]
        )

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    is_threat = prediction.lower() != "benign"

    if not is_threat:
        severity = "low"
    elif confidence >= 0.85 or prediction in {"SYN Flood", "Brute Force"}:
        severity = "critical"
    else:
        severity = "high"

    mesh_node = defense.record_mesh_traffic(source_ip)
    response_decision = defense.decide_response(
        prediction=prediction,
        confidence=confidence,
        anomaly_score=xai["anomaly_score"],
        source_ip=source_ip,
    )

    guardrail_result = apply_decision_guardrails(
        prediction=prediction,
        confidence=confidence,
        source_ip=source_ip,
        dest_port=dest_port,
        protocol=protocol,
        xai=xai,
        response_decision=response_decision,
        behavioral_hint=behavioral_hint,
    )
    if input_check["input_sanitized"]:
        guardrail_result["flags"].extend(input_check["issues"])

    prediction = guardrail_result["prediction"]
    response_decision["action"] = guardrail_result["action"]
    is_threat = prediction.lower() not in {"benign", "uncertain (manual review)"}

    prob_map = {
        (str(class_names[i]) if i < len(class_names) else str(i)): round(float(probs[i]), 4)
        for i in range(len(probs))
    }

    now_iso = datetime.now(timezone.utc).isoformat()
    with STATE_LOCK:
        event_num = alert_store.next_event_number()
        event_id = f"EVT-{event_num:04d}-{uuid.uuid4().hex[:4].upper()}"

    ledger_block = None
    if is_threat:
        ledger_block = ledger.append_block(
            event_type="THREAT_DETECTED",
            payload={
                "event_id": event_id,
                "source_ip": source_ip,
                "dest_port": dest_port,
                "prediction": prediction,
                "confidence": confidence,
                "mitre_id": response_decision["mitre"]["technique_id"],
                "action": response_decision["action"],
                "mesh_node": mesh_node,
            },
        )
        if response_decision["ghost_mode_active"]:
            defense.record_deception_hit(
                trap_id="trap-telemetry",
                source_ip=source_ip,
                user_agent="ghost-mode-redirect",
                notes=f"Auto-redirected {event_id} ({prediction}) into deception sensor",
            )

    record = {
        "id": event_id,
        "timestamp": now_iso,
        "source_ip": source_ip,
        "dest_port": dest_port,
        "protocol": protocol,
        "source": source,
        "mesh_node": mesh_node,
        "runtime": inference_runtime,
        "prediction": prediction,
        "is_threat": is_threat,
        "severity": severity,
        "confidence": confidence,
        "probabilities": prob_map,
        "latency_ms": latency_ms,
        "timesteps": int(arr.shape[0]),
        "summary": {
            "avg_packets": round(float(arr[:, 0].mean()), 2),
            "avg_packet_rate": round(float(arr[:, 1].mean()), 2),
            "avg_byte_rate": round(float(arr[:, 2].mean()), 2),
        },
        "xai": xai,
        "zero_day": zero_day_info,
        "guardrails": guardrail_result,
        "defense": response_decision,
        "blockchain_hash": ledger_block["block_hash"][:16] if ledger_block else None,
        "sequence": [[round(float(v), 2) for v in row] for row in arr.tolist()],
        "ground_truth": ground_truth,
    }

    soar_result = None
    if is_threat:
        if confidence >= 0.85 or prediction in {"SYN Flood", "Brute Force"}:
            soar_result = soar.enforce_host_block(source_ip, prediction)
        soar.dispatch_webhook_async("Kavach Threat Alert", record)
    record["soar"] = soar_result

    with STATE_LOCK:
        alert_store.save_alert(record)

    hub.broadcast("alert", record)

    threading.Thread(
        target=send_to_loki,
        args=(
            {
                "event_id": event_id,
                "prediction": prediction,
                "confidence": confidence,
                "severity": severity,
                "source_ip": source_ip,
                "dest_port": dest_port,
                "action": response_decision["action"],
                "mitre": response_decision["mitre"]["technique_id"],
            },
        ),
        daemon=True,
    ).start()

    return record


@router.post("/infer")
def infer_attack(data: LogSequence):
    return _run_inference(
        sequence=data.sequence,
        source_ip=data.source_ip or "192.168.10.5",
        dest_port=data.dest_port if data.dest_port is not None else 80,
        protocol=data.protocol or "TCP",
        source=data.source or "api",
        behavioral_hint=data.behavioral_hint,
        unique_ports=data.unique_ports or 1,
    )


@router.get("/api/health")
def api_health():
    chain_status = ledger.verify_chain()
    return {
        "status": "online",
        "service": "Kavach AI v2",
        "model": {
            "architecture": architecture_name,
            "runtime": inference_runtime,
            "xai_engine": "Captum FeatureAblation" if HAS_CAPTUM else "Feature Occlusion",
            "storage": "SQLite (SQLAlchemy)",
            "input_size": input_size,
            "conv_channels": conv_channels,
            "hidden_size": hidden_size,
            "num_classes": num_classes,
            "classes": class_names,
            "features": feature_names,
        },
        "loki_connected": check_loki_status(),
        "ghost_mode": defense.ghost_mode,
        "blockchain_valid": chain_status["valid"],
        "blockchain_blocks": chain_status["blocks"],
        "ws_clients": hub.active_connections(),
        "auth_required": auth_required(),
        "soar": soar.get_status(),
        "uptime_seconds": round(time.time() - START_TIME, 1),
    }


@router.get("/api/architecture")
def api_architecture():
    chain_status = ledger.verify_chain()
    deception = defense.get_deception_snapshot()
    return {
        "layers": [
            {
                "layer": 1,
                "name": "Network & Mesh Layer",
                "status": "online",
                "summary": "Scapy/Npcap live sniffer + 3 mesh nodes",
                "nodes": defense.get_mesh_snapshot(),
            },
            {
                "layer": 2,
                "name": "ELAI Edge AI Layer",
                "status": "online",
                "summary": f"{inference_runtime} + Captum XAI",
                "edge_efficiency": eval_metrics.get("edge_efficiency", {}),
            },
            {
                "layer": 3,
                "name": "Blockchain Forensics",
                "status": "verified" if chain_status["valid"] else "tampered",
                "summary": f"{chain_status['blocks']} SHA-256 blocks + SQLite DB",
                "merkle_root": chain_status.get("merkle_root"),
            },
            {
                "layer": 4,
                "name": "Ghost Mode Defense",
                "status": "stealth" if defense.ghost_mode else "standard",
                "summary": "Passive stealth cloaking" if defense.ghost_mode else "Active containment",
                "ghost_mode": defense.ghost_mode,
                "isolated_hosts": defense.get_isolated_hosts(),
            },
            {
                "layer": 5,
                "name": "Deception Network",
                "status": "armed",
                "summary": f"{len(deception['traps'])} sensors armed ({deception['total_hits']} captures)",
                "traps": deception["traps"],
            },
            {
                "layer": 6,
                "name": "SIEM & Observability",
                "status": "connected" if check_loki_status() else "local-buffer",
                "summary": "Grafana Loki + Live SOC Console",
            },
        ]
    }


@router.get("/api/metrics")
def api_metrics():
    runtime_stats = alert_store.get_runtime_stats()
    chain_status = ledger.verify_chain()
    return {
        "runtime": runtime_stats,
        "evaluation": eval_metrics,
        "blockchain": chain_status,
        "multidataset": _load_multidataset_benchmarks(),
        "inference_runtime": inference_runtime,
        "classes": class_names,
        "features": feature_names,
    }


@router.get("/api/alerts")
def api_alerts(filter_type: str = "all", limit: int = 50):
    items, total = alert_store.list_alerts(filter_type=filter_type, limit=limit)
    return {"alerts": items, "total": total}


@router.delete("/api/alerts")
def clear_alerts():
    with STATE_LOCK:
        alert_store.clear_all()
    ledger.append_block("ADMIN_ACTION", {"action": "Cleared SQLite SOC alert table"})
    return {"status": "cleared"}


@router.get("/api/samples")
def api_samples():
    return {"samples": _load_samples()}


@router.post("/api/simulate")
def api_simulate(req: SimulateRequest):
    samples = _load_samples()
    if not samples:
        raise HTTPException(status_code=404, detail="No processed samples available. Run ml/preprocess.py.")

    results = []
    for _ in range(req.count):
        sample = random.choice(samples)
        res = _run_inference(
            sequence=sample["sequence"],
            source_ip=random.choice(SIM_IPS),
            dest_port=sample.get("dest_port", 80),
            protocol="TCP",
            source="live-simulator",
            ground_truth=sample.get("ground_truth"),
        )
        results.append(res)

    return {"simulated": len(results), "results": results}


@router.get("/api/blockchain")
def api_blockchain(limit: int = 15):
    return {
        "verification": ledger.verify_chain(),
        "blocks": ledger.recent_blocks(limit=limit),
    }


@router.post("/api/blockchain/verify")
def api_blockchain_verify():
    return ledger.verify_chain()


@router.post("/api/ghost-mode")
def api_ghost_mode(req: GhostModeRequest, _user: dict = Depends(require_soc_auth)):
    result = defense.set_ghost_mode(req.enabled)
    block = ledger.append_block(
        event_type="GHOST_MODE_TOGGLE",
        payload={"ghost_mode": result["ghost_mode"], "posture": result["posture"]},
    )
    hub.broadcast("ghost_mode", result)
    return {**result, "block_hash": block["block_hash"][:16]}


@router.get("/api/deception")
def api_deception():
    return defense.get_deception_snapshot()


@router.post("/api/deception/trigger")
def api_deception_trigger(req: DeceptionTriggerRequest, _user: dict = Depends(require_soc_auth)):
    ev = defense.record_deception_hit(
        trap_id=req.trap_id,
        source_ip=req.source_ip,
        user_agent="simulated-probe",
        notes=req.notes,
    )
    block = ledger.append_block(
        event_type="DECEPTION_CAPTURE",
        payload={"trap_id": req.trap_id, "source_ip": req.source_ip, "notes": req.notes},
    )
    hub.broadcast("deception", ev)
    return {"captured": ev, "block_hash": block["block_hash"][:16]}


@router.get("/api/auth/status")
def api_auth_status():
    return {"auth_required": auth_required()}


@router.post("/api/auth/login")
def api_auth_login(req: LoginRequest):
    session = authenticate_user(req.username, req.password)
    if not session:
        raise HTTPException(status_code=401, detail="Invalid username or password.")
    return session


@router.get("/api/soar/status")
def api_soar_status():
    return soar.get_status()


@router.post("/api/soar/config")
def api_soar_config(req: SOARConfigRequest, _user: dict = Depends(require_soc_auth)):
    status = soar.configure(webhook_url=req.webhook_url, firewall_enabled=req.firewall_enabled)
    hub.broadcast("soar", status)
    return status


@router.post("/api/soar/test-webhook")
def api_soar_test_webhook(_user: dict = Depends(require_soc_auth)):
    return soar.send_test_webhook()


@router.post("/api/soar/unblock")
def api_soar_unblock(req: UnblockRequest, _user: dict = Depends(require_soc_auth)):
    res = soar.unblock_host(req.ip)
    hub.broadcast("soar", soar.get_status())
    return res


@router.get("/api/benchmarks")
def api_benchmarks():
    return _load_multidataset_benchmarks()


@router.get("/api/pcap/sample")
def api_pcap_sample():
    pcap_bytes = build_sample_attack_pcap()
    return Response(
        content=pcap_bytes,
        media_type="application/vnd.tcpdump.pcap",
        headers={"Content-Disposition": 'attachment; filename="kavach_sample_attack.pcap"'},
    )


@router.post("/api/pcap/analyze")
async def api_pcap_analyze(file: UploadFile = File(...)):
    fname = file.filename or "capture.pcap"
    if not fname.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="Please upload a valid .pcap, .pcapng, or .cap file.")
    raw = await file.read()
    if not raw or len(raw) > 25 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="PCAP file is empty or exceeds 25 MB limit.")
    try:
        result = analyze_pcap_bytes(
            pcap_bytes=raw,
            filename=fname,
            run_inference_fn=_run_inference,
            input_size=input_size,
        )
        hub.broadcast("pcap_complete", {"filename": fname, "threats_detected": result["threats_detected"]})
        return result
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse PCAP file: {exc}")


@router.get("/api/reports/incident.pdf")
def api_incident_pdf():
    runtime_stats = alert_store.get_runtime_stats()
    chain_status = ledger.verify_chain()
    alerts_list, _ = alert_store.list_alerts(filter_type="all", limit=15)
    bench = _load_multidataset_benchmarks().get("benchmarks", [])
    pdf_bytes = build_incident_pdf(
        runtime=runtime_stats,
        evaluation=eval_metrics,
        blockchain=chain_status,
        soar_status=soar.get_status(),
        benchmarks=bench,
        alerts=alerts_list,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": 'attachment; filename="kavach_soc_incident_report.pdf"'},
    )


@router.get("/api/intel/ip/{ip_address}")
def api_ip_intel(ip_address: str):
    alerts_list, _ = alert_store.list_alerts(filter_type="all", limit=300)
    try:
        return lookup_ip_intelligence(
            ip_str=ip_address,
            alerts=alerts_list,
            soar_status=soar.get_status(),
            deception_snapshot=defense.get_deception_snapshot(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/soar/block")
def api_soar_block(req: UnblockRequest, _user: dict = Depends(require_soc_auth)):
    res = soar.enforce_host_block(req.ip, reason="Manual SOC Threat Intel Containment")
    ledger.append_block(
        event_type="MANUAL_SOAR_BLOCK",
        payload={"ip": req.ip, "mode": res.get("mode", "dry_run_audit")},
    )
    hub.broadcast("soar", soar.get_status())
    return res
