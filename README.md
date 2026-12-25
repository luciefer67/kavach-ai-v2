# Kavach AI v2 - ELAI Decentralized Cyber Defense Platform

Real-time Explainable & Lightweight AI (ELAI) cyber threat hunting platform combining:
- **arXiv:2504.16118 (ELAI Framework)**: Hybrid 1D-CNN + LSTM + Temporal Attention architecture (`16,211` params, `99.26%` accuracy, `23.2 KB` INT8 quantized footprint), real-time SHAP-style feature occlusion attribution, temporal attention weights, and zero-day anomaly scoring.
- **Kavach AI 6-Layer Architecture**:
  1. **Network & Mesh Layer**: LoRa Mesh, WiFi Mesh, and BATMAN/OLSR/libp2p telemetry routing.
  2. **ELAI Edge AI Layer**: Lightweight PyTorch 1D-CNN + LSTM + Temporal Attention classifier (`Benign` vs `PortScan`) with MITRE ATT&CK (`T1046`) mapping.
  3. **Blockchain Forensics Layer (`backend/blockchain/ledger.py`)**: SHA-256 hash-chained audit ledger with Merkle Tree root verification.
  4. **Ghost Mode Defense (`backend/defense/engine.py`)**: Toggleable passive stealth posture that redirects detected threats to deception sensors.
  5. **Deception Network**: Armed honeypot sensors including a live `/decoy-admin` portal that logs attacker probes directly to the forensic ledger.
  6. **SIEM & Observability**: Live SOC Web Dashboard (`/`), Grafana Loki log forwarding, and CLI collector agent (`agent/collector.py`).

## Quickstart (Windows PowerShell)

```powershell
cd C:\Users\Ruhaa\OneDrive\Desktop\kavachv2\kavach-ai-v2
Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
uvicorn backend.api.main:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000` in your browser for the SOC dashboard, `/docs` for Swagger UI, and `/decoy-admin` to test the live honeypot sensor.

## CLI Commands

- **Stream telemetry:** `.\.venv\Scripts\python.exe agent/collector.py --count 15 --interval 0.8`
- **Retrain ELAI model:** `.\.venv\Scripts\python.exe ml/train_lstm.py`
- **Evaluate model:** `.\.venv\Scripts\python.exe ml/evaluate_lstm.py`
- **Start Loki & Grafana (Docker):** `docker compose -f docker/loki.yaml -f docker/grafana.yaml up -d`
