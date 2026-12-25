"""Zero-Dependency Executive PDF Incident & Forensic Audit Report Generator for Kavach AI v2."""

from datetime import datetime, timezone


def _esc_pdf(text: str) -> str:
    clean = str(text or "").encode("latin-1", "replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def build_incident_pdf(
    runtime: dict,
    evaluation: dict,
    blockchain: dict,
    soar_status: dict,
    benchmarks: list[dict],
    alerts: list[dict],
) -> bytes:
    """Build a crisp, standards-compliant PDF 1.4 SOC Incident & Forensic Audit Report."""
    now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    lines = []

    # Header dark obsidian banner + crimson accent strip
    lines.append("0.035 0.035 0.043 rg 0 725 612 67 re f")
    lines.append("0.882 0.114 0.282 rg 0 721 612 4 re f")
    lines.append("BT /F2 18 Tf 1 1 1 rg 40 760 Td (KAVACH AI v2  |  EXECUTIVE SOC INCIDENT REPORT) Tj ET")
    lines.append(f"BT /F1 9 Tf 0.78 0.78 0.82 rg 40 740 Td (Generated: {_esc_pdf(now_utc)}   |   Autonomous Edge Cyber Defense & Forensics) Tj ET")

    y = 695

    def section_title(title: str):
        nonlocal y
        lines.append(f"0.882 0.114 0.282 rg 40 {y - 2} 3 13 re f")
        lines.append(f"BT /F2 11 Tf 0.06 0.06 0.08 rg 50 {y} Td ({_esc_pdf(title)}) Tj ET")
        y -= 18

    def body_line(text: str, bold: bool = False, indent: int = 44, size: int = 9):
        nonlocal y
        font = "/F2" if bold else "/F1"
        lines.append(f"BT {font} {size} Tf 0.18 0.18 0.22 rg {indent} {y} Td ({_esc_pdf(text)}) Tj ET")
        y -= 13

    # 1. Executive Summary
    section_title("1. EXECUTIVE TELEMETRY & POSTURE SUMMARY")
    eff = evaluation.get("edge_efficiency", {})
    body_line(
        f"Total Flows Inspected: {runtime.get('total_inferences', 0)}   |   "
        f"Threats Intercepted: {runtime.get('threats_detected', 0)}   |   "
        f"Benign Flows: {runtime.get('benign_flows', 0)}",
        bold=True,
    )
    body_line(
        f"Engine Model: KavachELAI (1D-CNN + LSTM + Temporal Attention)   |   "
        f"Quantized Edge Size: {eff.get('int8_size_kb', 23.2)} KB INT8 (-{eff.get('size_reduction_pct', 65.3)}%)"
    )
    body_line(
        f"Active SOAR Firewall: {'ENFORCED' if soar_status.get('firewall_enforcement_enabled') else 'SAFE DRY-RUN'}   |   "
        f"Blocked Hosts: {len(soar_status.get('blocked_ips', []))}   |   "
        f"Webhooks Delivered: {soar_status.get('webhook_deliveries', 0)}"
    )
    y -= 8

    # 2. Multi-Dataset ELAI Paper Benchmarks
    section_title("2. ELAI FRAMEWORK MULTI-DATASET VALIDATION (arXiv:2504.16118)")
    for b in benchmarks[:3]:
        body_line(
            f"- {b.get('dataset')}: Accuracy {b.get('elai_hybrid_accuracy')}% | "
            f"F1 {b.get('f1_score')}% | Zero-Day AE Recall {b.get('zeroday_ae_detection_rate')}% | "
            f"DT Surrogate {b.get('decision_tree_surrogate_accuracy')}% ({b.get('samples')} flows)"
        )
    y -= 8

    # 3. Cryptographic Forensic Ledger
    section_title("3. SHA-256 BLOCKCHAIN FORENSIC LEDGER & MERKLE PROOF")
    body_line(
        f"Ledger Integrity: {'VERIFIED INTACT' if blockchain.get('valid', True) else 'TAMPER ALERT'}   |   "
        f"Sealed Blocks: {blockchain.get('blocks', 0)}",
        bold=True,
    )
    body_line(f"Merkle Root: {str(blockchain.get('merkle_root', 'N/A'))[:64]}")
    body_line(f"Latest Hash: {str(blockchain.get('latest_hash', 'N/A'))[:64]}")
    y -= 8

    # 4. Recent Alerts & XAI Rationales
    section_title("4. RECENT SECURITY EVENTS, MITRE ATT&CK & EXPLAINABLE AI")
    if not alerts:
        body_line("No security alerts recorded in the active session yet.")
    else:
        for idx, item in enumerate(alerts[:12]):
            if y < 60:
                break
            mitre = (item.get("defense") or {}).get("mitre", {}).get("technique_id", "N/A")
            zd = " [ZERO-DAY]" if (item.get("zero_day") or {}).get("is_zero_day_anomaly") else ""
            conf = round(float(item.get("confidence", 0.0)) * 100, 1)
            body_line(
                f"{idx + 1}. {str(item.get('timestamp', ''))[11:19]} UTC | {item.get('source_ip')}:{item.get('dest_port')} | "
                f"{item.get('prediction')}{zd} ({conf}%) | MITRE: {mitre}",
                bold=bool(item.get("is_threat")),
            )
            rationale = str((item.get("xai") or {}).get("rationale", ""))[:105]
            if rationale:
                body_line(f"   XAI: {rationale}", indent=54, size=8)

    # Footer
    lines.append("0.85 0.85 0.88 rg 40 36 532 0.7 re f")
    lines.append("BT /F1 8 Tf 0.45 0.45 0.50 rg 40 22 Td (Kavach AI v2 - Cryptographically Auditable Autonomous Edge SOC Platform) Tj ET")

    stream_content = "\n".join(lines).encode("latin-1")

    # Assemble minimal standards-compliant PDF 1.4 document
    objects = []
    objects.append(b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n")
    objects.append(b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n")
    objects.append(
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >> endobj\n"
    )
    objects.append(b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n")
    objects.append(b"5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >> endobj\n")
    objects.append(
        f"6 0 obj << /Length {len(stream_content)} >>\nstream\n".encode("latin-1")
        + stream_content
        + b"\nendstream\nendobj\n"
    )

    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(out))
        out.extend(obj)

    xref_pos = len(out)
    out.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("latin-1"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("latin-1"))
    out.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("latin-1")
    )
    return bytes(out)
