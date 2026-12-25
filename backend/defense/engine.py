"""Defensive Autonomous Response, Ghost Mode Posture, Deception Network, and Mesh Layer state."""

import threading
from collections import deque
from datetime import datetime, timezone

MITRE_MAP = {
    "Benign": {
        "tactic": "None",
        "technique_id": "N/A",
        "technique_name": "Normal Network Traffic",
    },
    "PortScan": {
        "tactic": "Discovery (TA0007)",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "SYN Flood": {
        "tactic": "Impact (TA0040)",
        "technique_id": "T1498",
        "technique_name": "Network Denial of Service",
    },
    "Brute Force": {
        "tactic": "Credential Access (TA0006)",
        "technique_id": "T1110",
        "technique_name": "Brute Force Authentication Probe",
    },
    "Zero-Day Anomaly": {
        "tactic": "Unknown / Emerging",
        "technique_id": "T0000",
        "technique_name": "Anomalous Edge Behavior",
    },
}


class DefenseOrchestrator:
    def __init__(self):
        self._lock = threading.Lock()
        self.ghost_mode: bool = False
        self.deception_events: deque[dict] = deque(maxlen=100)
        self.isolated_hosts: dict[str, str] = {}
        self.mesh_nodes = [
            {
                "id": "mesh-node-1",
                "name": "Mesh Node 1",
                "transport": "LoRa Mesh",
                "protocol": "BATMAN-adv",
                "edge_hw": "Intel NCS / ONNX CPU",
                "status": "online",
                "packets_forwarded": 0,
            },
            {
                "id": "mesh-node-2",
                "name": "Mesh Node 2",
                "transport": "WiFi Mesh",
                "protocol": "OLSR",
                "edge_hw": "Jetson Nano / ONNX",
                "status": "online",
                "packets_forwarded": 0,
            },
            {
                "id": "mesh-node-3",
                "name": "Mesh Node 3",
                "transport": "Peer Mesh",
                "protocol": "libp2p",
                "edge_hw": "Raspberry Pi Zero",
                "status": "online",
                "packets_forwarded": 0,
            },
        ]
        self.traps = [
            {
                "id": "trap-admin",
                "name": "Decoy Admin Portal",
                "endpoint": "/decoy-admin",
                "port": 8000,
                "status": "armed",
                "hits": 0,
            },
            {
                "id": "trap-ssh",
                "name": "SSH Honeypot Sensor",
                "endpoint": "tcp://0.0.0.0:2222",
                "port": 2222,
                "status": "armed",
                "hits": 0,
            },
            {
                "id": "trap-telemetry",
                "name": "Fake Edge API Trap",
                "endpoint": "tcp://0.0.0.0:8443",
                "port": 8443,
                "status": "armed",
                "hits": 0,
            },
        ]

    def set_ghost_mode(self, enabled: bool) -> dict:
        with self._lock:
            self.ghost_mode = bool(enabled)
            return {
                "ghost_mode": self.ghost_mode,
                "posture": "Passive Stealth Cloaking (RAM-only / Obfuscated)" if self.ghost_mode else "Standard Active Defense",
            }

    def record_mesh_traffic(self, source_ip: str) -> str:
        with self._lock:
            idx = sum(ord(ch) for ch in source_ip) % len(self.mesh_nodes)
            self.mesh_nodes[idx]["packets_forwarded"] += 1
            return self.mesh_nodes[idx]["name"]

    def decide_response(self, prediction: str, confidence: float, anomaly_score: float, source_ip: str) -> dict:
        mitre = MITRE_MAP.get(prediction, MITRE_MAP["PortScan"])
        with self._lock:
            ghost = self.ghost_mode
            if prediction.lower() == "benign":
                action = "Allow & Monitor"
                if anomaly_score >= 3.5:
                    action = "Flag Zero-Day Watchlist"
            else:
                if ghost:
                    action = "Stealth Redirect to Deception Trap"
                elif confidence >= 0.85:
                    action = f"Isolate Host & Block {prediction}"
                    self.isolated_hosts[source_ip] = datetime.now(timezone.utc).isoformat()
                else:
                    action = "Rate-Limit & Deep Inspect"

        return {
            "action": action,
            "ghost_mode_active": ghost,
            "mitre": mitre,
        }

    def record_deception_hit(self, trap_id: str, source_ip: str, user_agent: str = "scanner", notes: str = "") -> dict:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            trap_name = "Decoy Sensor"
            for trap in self.traps:
                if trap["id"] == trap_id:
                    trap["hits"] += 1
                    trap_name = trap["name"]
                    break
            event = {
                "timestamp": now_iso,
                "trap_id": trap_id,
                "trap_name": trap_name,
                "source_ip": source_ip,
                "user_agent": user_agent[:120],
                "notes": notes or "Attacker interacted with deception sensor",
            }
            self.deception_events.appendleft(event)
            return event

    def get_deception_snapshot(self) -> dict:
        with self._lock:
            return {
                "traps": [dict(t) for t in self.traps],
                "recent_captures": list(self.deception_events)[:30],
                "total_hits": sum(t["hits"] for t in self.traps),
            }

    def get_mesh_snapshot(self) -> list[dict]:
        with self._lock:
            return [dict(n) for n in self.mesh_nodes]

    def get_isolated_hosts(self) -> list[dict]:
        with self._lock:
            return [{"ip": ip, "isolated_at": ts} for ip, ts in self.isolated_hosts.items()]
