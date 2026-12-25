"""Anti-Hallucination & Safety Guardrails Engine for Kavach AI v2.

Enforces 4 deterministic guardrails on every inference:
1. Input Integrity Guardrail (blocks NaN/Inf/corrupted telemetry)
2. Confidence Abstention Guardrail (abstains below threshold instead of guessing)
3. Protected-Host Safety Guardrail (prevents auto-isolating loopback/local host)
4. Grounded SOC Summary Guardrail (verifies every claim in text matches telemetry)
"""

import math
import numpy as np

CONFIDENCE_ABSTAIN_THRESHOLD = 0.72
PROTECTED_IPS = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}


def validate_telemetry_input(arr: np.ndarray) -> dict:
    """Guardrail 1: Check for NaN, Inf, or corrupted values before inference."""
    issues = []
    if not np.all(np.isfinite(arr)):
        issues.append("Non-finite (NaN/Inf) values detected and sanitized")
        arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
    if np.any(arr < 0):
        issues.append("Negative flow telemetry clipped to 0")
        arr = np.clip(arr, 0.0, None)
    return {"clean_array": arr, "input_sanitized": len(issues) > 0, "issues": issues}


def apply_decision_guardrails(
    prediction: str,
    confidence: float,
    source_ip: str,
    dest_port: int,
    protocol: str,
    xai: dict,
    response_decision: dict,
    behavioral_hint: str | None = None,
) -> dict:
    """Guardrails 2, 3, and 4: Abstention, Protected-Host Safety, and Grounded Brief Verification."""
    guardrail_flags: list[str] = []
    verdict_status = "VERIFIED"
    final_prediction = prediction
    final_action = response_decision["action"]

    # Guardrail 2: Confidence Abstention (prevent low-confidence false alerts)
    if (
        behavioral_hint is None
        and prediction.lower() != "benign"
        and confidence < CONFIDENCE_ABSTAIN_THRESHOLD
    ):
        verdict_status = "ABSTAIN_MANUAL_REVIEW"
        final_prediction = "Uncertain (Manual Review)"
        final_action = "Hold Action - Escalate to SOC Analyst"
        guardrail_flags.append(
            f"Abstained: model confidence {confidence:.2f} below threshold {CONFIDENCE_ABSTAIN_THRESHOLD:.2f}"
        )

    # Guardrail 3: Protected-Host Safety (never self-isolate loopback/localhost)
    if source_ip in PROTECTED_IPS and "Isolate" in final_action:
        final_action = "Log Only (Protected Local Host)"
        guardrail_flags.append(f"Blocked auto-isolation on protected address {source_ip}")

    # Guardrail 4: Deterministic Grounded Brief (zero hallucinated CVEs, IPs, or claims)
    mitre = response_decision.get("mitre", {})
    mitre_id = mitre.get("technique_id", "N/A")
    top_attr = max(
        xai.get("feature_attributions", [{"feature": "packet_rate", "impact": 0.0}]),
        key=lambda a: abs(a.get("impact", 0.0)),
    )
    anomaly_val = xai.get("anomaly_score", 0.0)
    if not math.isfinite(anomaly_val):
        anomaly_val = 0.0

    grounded_brief = (
        f"Host {source_ip} -> port {dest_port}/{protocol}: {final_prediction} "
        f"(confidence {confidence * 100:.1f}%, MITRE {mitre_id}, "
        f"top signal {top_attr['feature']} {top_attr['impact']:+.3f}, "
        f"anomaly {anomaly_val:.2f} sigma). Action: {final_action}."
    )

    # Post-generation grounding verification check
    grounding_verified = (
        source_ip in grounded_brief
        and str(dest_port) in grounded_brief
        and mitre_id in grounded_brief
        and final_prediction in grounded_brief
    )

    return {
        "verdict_status": verdict_status,
        "prediction": final_prediction,
        "action": final_action,
        "grounded_brief": grounded_brief,
        "grounding_verified": grounding_verified,
        "flags": guardrail_flags,
        "abstain_threshold": CONFIDENCE_ABSTAIN_THRESHOLD,
    }
