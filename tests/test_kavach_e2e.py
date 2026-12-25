"""Real End-to-End Test Suite for Kavach AI v2 (ELAI + XAI + Guardrails + Blockchain + Deception + SQLite)."""

import copy
import os
import tempfile
import unittest

import numpy as np

from backend.api.infer import (
    GhostModeRequest,
    LogSequence,
    api_deception,
    api_ghost_mode,
    api_health,
    api_samples,
    clear_alerts,
    infer_attack,
)
from backend.blockchain.ledger import ForensicLedger
from backend.guardrails.engine import apply_decision_guardrails, validate_telemetry_input


class TestKavachAIRealWorld(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        samples = api_samples()["samples"]
        cls.benign_sample = next(s for s in samples if s["ground_truth"] == "Benign")
        cls.portscan_sample = next(s for s in samples if s["ground_truth"] == "PortScan")

    def tearDown(self):
        api_ghost_mode(GhostModeRequest(enabled=False))

    def test_01_health_and_onnx_runtime(self):
        h = api_health()
        self.assertEqual(h["status"], "online")
        self.assertIn("ONNX Runtime", h["model"]["runtime"])
        self.assertEqual(h["model"]["xai_engine"], "Captum FeatureAblation")
        self.assertTrue(h["blockchain_valid"])

    def test_02_real_benign_flow(self):
        res = infer_attack(
            LogSequence(
                sequence=self.benign_sample["sequence"],
                source_ip="192.168.1.40",
                dest_port=443,
                source="e2e-test",
            )
        )
        self.assertEqual(res["prediction"], "Benign")
        self.assertFalse(res["is_threat"])
        self.assertGreaterEqual(res["confidence"], 0.85)
        self.assertTrue(res["guardrails"]["grounding_verified"])

    def test_03_real_portscan_mitre_and_captum_xai(self):
        res = infer_attack(
            LogSequence(
                sequence=self.portscan_sample["sequence"],
                source_ip="10.10.20.55",
                dest_port=8080,
                source="e2e-test",
            )
        )
        self.assertEqual(res["prediction"], "PortScan")
        self.assertTrue(res["is_threat"])
        self.assertEqual(res["defense"]["mitre"]["technique_id"], "T1046")
        self.assertEqual(len(res["xai"]["feature_attributions"]), 3)
        self.assertEqual(len(res["xai"]["attention_weights"]), 10)
        self.assertAlmostEqual(sum(res["xai"]["attention_weights"]), 1.0, places=2)
        self.assertIsNotNone(res["blockchain_hash"])

    def test_04_multi_attack_behavioral_guard(self):
        syn = infer_attack(
            LogSequence(
                sequence=self.portscan_sample["sequence"],
                source_ip="172.16.5.9",
                dest_port=80,
                source="live-sniffer",
                behavioral_hint="SYN Flood",
            )
        )
        self.assertEqual(syn["prediction"], "SYN Flood")
        self.assertEqual(syn["defense"]["mitre"]["technique_id"], "T1498")

        brute = infer_attack(
            LogSequence(
                sequence=self.portscan_sample["sequence"],
                source_ip="172.16.5.10",
                dest_port=22,
                source="live-sniffer",
                behavioral_hint="Brute Force",
            )
        )
        self.assertEqual(brute["prediction"], "Brute Force")
        self.assertEqual(brute["defense"]["mitre"]["technique_id"], "T1110")

    def test_05_anti_hallucination_and_safety_guardrails(self):
        # NaN/Inf/Negative input sanitization
        dirty = np.array([[float("nan"), -50.0, float("inf")]], dtype=np.float32)
        check = validate_telemetry_input(dirty)
        self.assertTrue(check["input_sanitized"])
        self.assertTrue(np.all(np.isfinite(check["clean_array"])))

        # Protected-host safety (127.0.0.1 must never be auto-isolated)
        local_res = infer_attack(
            LogSequence(
                sequence=self.portscan_sample["sequence"],
                source_ip="127.0.0.1",
                dest_port=80,
                source="e2e-test",
            )
        )
        self.assertIn("Protected Local Host", local_res["defense"]["action"])

        # Low-confidence abstention guardrail
        abstain = apply_decision_guardrails(
            prediction="PortScan",
            confidence=0.58,
            source_ip="192.168.1.99",
            dest_port=443,
            protocol="TCP",
            xai={"feature_attributions": [{"feature": "packet_rate", "impact": 0.1}], "anomaly_score": 1.2},
            response_decision={"action": "Isolate Host", "mitre": {"technique_id": "T1046"}},
            behavioral_hint=None,
        )
        self.assertEqual(abstain["verdict_status"], "ABSTAIN_MANUAL_REVIEW")
        self.assertEqual(abstain["prediction"], "Uncertain (Manual Review)")

    def test_06_ghost_mode_deception_redirect(self):
        before_hits = api_deception()["total_hits"]
        api_ghost_mode(GhostModeRequest(enabled=True))
        res = infer_attack(
            LogSequence(
                sequence=self.portscan_sample["sequence"],
                source_ip="10.20.30.40",
                dest_port=22,
                source="e2e-test",
            )
        )
        after_hits = api_deception()["total_hits"]
        self.assertIn("Stealth Redirect", res["defense"]["action"])
        self.assertGreater(after_hits, before_hits)

    def test_07_blockchain_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_file = os.path.join(tmp, "test_chain.json")
            led = ForensicLedger(ledger_file)
            led.append_block("THREAT_DETECTED", {"source_ip": "10.0.0.5", "prediction": "PortScan"})
            self.assertTrue(led.verify_chain()["valid"])

            # Simulate attacker tampering with historical forensic log
            tampered = copy.deepcopy(led.chain)
            tampered[1]["payload"]["prediction"] = "Benign"
            led.chain = tampered
            verify = led.verify_chain()
            self.assertFalse(verify["valid"])
            self.assertEqual(verify["error"], "Payload hash mismatch")


if __name__ == "__main__":
    unittest.main()
