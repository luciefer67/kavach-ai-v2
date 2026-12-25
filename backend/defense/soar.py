"""Active SOAR Engine: Real-Time Webhook Alerting & Opt-In OS Firewall Enforcement."""

import ipaddress
import os
import platform
import subprocess
import threading
from datetime import datetime, timezone
from typing import Any

import requests

PROTECTED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
]


def _is_protected_ip(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        if addr.is_loopback or addr.is_multicast or addr.is_unspecified:
            return True
        return any(addr in net for net in PROTECTED_NETWORKS)
    except ValueError:
        return True


class SOAREngine:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.webhook_url: str = os.getenv("KAVACH_WEBHOOK_URL", "").strip()
        self.firewall_enabled: bool = (
            os.getenv("KAVACH_ENABLE_FIREWALL_BLOCK", "false").strip().lower()
            in {"1", "true", "yes"}
        )
        self.blocked_ips: dict[str, dict[str, Any]] = {}
        self.webhook_deliveries: int = 0
        self.webhook_failures: int = 0
        self.last_webhook_status: str = "not_configured" if not self.webhook_url else "armed"

    def configure(self, webhook_url: str | None = None, firewall_enabled: bool | None = None) -> dict:
        with self._lock:
            if webhook_url is not None:
                self.webhook_url = webhook_url.strip()
                self.last_webhook_status = "armed" if self.webhook_url else "not_configured"
            if firewall_enabled is not None:
                self.firewall_enabled = bool(firewall_enabled)
        return self.get_status()

    def get_status(self) -> dict:
        with self._lock:
            return {
                "webhook_configured": bool(self.webhook_url),
                "webhook_deliveries": self.webhook_deliveries,
                "webhook_failures": self.webhook_failures,
                "last_webhook_status": self.last_webhook_status,
                "firewall_enforcement_enabled": self.firewall_enabled,
                "os_platform": platform.system(),
                "blocked_ips": list(self.blocked_ips.values()),
            }

    def dispatch_webhook_async(self, title: str, record: dict[str, Any]) -> None:
        with self._lock:
            url = self.webhook_url
        if not url:
            return
        threading.Thread(
            target=self._send_webhook,
            args=(url, title, record),
            daemon=True,
        ).start()

    def send_test_webhook(self) -> dict:
        with self._lock:
            url = self.webhook_url
        if not url:
            return {"sent": False, "detail": "No KAVACH_WEBHOOK_URL configured."}
        ok, detail = self._send_webhook(
            url,
            "Kavach AI SOC Webhook Verification",
            {
                "id": "TEST-0001",
                "prediction": "Webhook Connectivity Check",
                "confidence": 1.0,
                "source_ip": "0.0.0.0",
                "dest_port": 8000,
                "severity": "info",
                "defense": {"action": "Verified live webhook channel"},
            },
        )
        return {"sent": ok, "detail": detail}

    def _send_webhook(self, url: str, title: str, record: dict[str, Any]) -> tuple[bool, str]:
        summary = (
            f"[{title}] {record.get('id', 'EVT')} | "
            f"{record.get('prediction', 'Threat')} ({round(float(record.get('confidence', 0)) * 100, 1)}%) | "
            f"Source: {record.get('source_ip', '?')}:{record.get('dest_port', '?')} | "
            f"Action: {record.get('defense', {}).get('action', 'Monitor')}"
        )
        # Compatible with Slack ('text'), Discord ('content'), and generic JSON webhooks
        payload = {
            "text": summary,
            "content": summary,
            "kavach_event": {
                "id": record.get("id"),
                "prediction": record.get("prediction"),
                "severity": record.get("severity"),
                "confidence": record.get("confidence"),
                "source_ip": record.get("source_ip"),
                "dest_port": record.get("dest_port"),
                "action": record.get("defense", {}).get("action"),
                "blockchain_hash": record.get("blockchain_hash"),
            },
        }
        try:
            resp = requests.post(url, json=payload, timeout=4)
            with self._lock:
                if resp.ok:
                    self.webhook_deliveries += 1
                    self.last_webhook_status = f"delivered ({resp.status_code})"
                    return True, self.last_webhook_status
                self.webhook_failures += 1
                self.last_webhook_status = f"http_error ({resp.status_code})"
                return False, self.last_webhook_status
        except requests.RequestException as exc:
            with self._lock:
                self.webhook_failures += 1
                self.last_webhook_status = f"network_error ({exc.__class__.__name__})"
                return False, self.last_webhook_status

    def enforce_host_block(self, source_ip: str, reason: str) -> dict:
        """Applies OS firewall block only when KAVACH_ENABLE_FIREWALL_BLOCK=true and IP is non-protected."""
        if _is_protected_ip(source_ip):
            return {"enforced": False, "mode": "protected_skip", "ip": source_ip}

        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            enabled = self.firewall_enabled
            if source_ip in self.blocked_ips:
                return {"enforced": enabled, "mode": "already_blocked", "ip": source_ip}

        if not enabled:
            entry = {
                "ip": source_ip,
                "reason": reason,
                "blocked_at": now_iso,
                "mode": "dry_run_audit",
            }
            with self._lock:
                self.blocked_ips[source_ip] = entry
            return {"enforced": False, **entry}

        rule_name = f"KavachAI_Block_{source_ip.replace(':', '_')}"
        os_name = platform.system()
        enforced = False
        mode = "unsupported_os"

        try:
            if os_name == "Windows":
                res = subprocess.run(
                    [
                        "netsh",
                        "advfirewall",
                        "firewall",
                        "add",
                        "rule",
                        f"name={rule_name}",
                        "dir=in",
                        "action=block",
                        f"remoteip={source_ip}",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                enforced = res.returncode == 0
                mode = "windows_firewall" if enforced else "windows_firewall_requires_admin"
            elif os_name == "Linux":
                res = subprocess.run(
                    ["iptables", "-I", "INPUT", "-s", source_ip, "-j", "DROP"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                enforced = res.returncode == 0
                mode = "linux_iptables" if enforced else "linux_iptables_requires_root"
        except Exception:
            enforced = False
            mode = "firewall_exec_failed"

        entry = {
            "ip": source_ip,
            "reason": reason,
            "blocked_at": now_iso,
            "mode": mode,
            "enforced": enforced,
        }
        with self._lock:
            self.blocked_ips[source_ip] = entry
        return entry

    def unblock_host(self, source_ip: str) -> dict:
        with self._lock:
            existed = self.blocked_ips.pop(source_ip, None)
            enabled = self.firewall_enabled

        if enabled and platform.system() == "Windows":
            rule_name = f"KavachAI_Block_{source_ip.replace(':', '_')}"
            try:
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
            except Exception:
                pass
        return {"unblocked": bool(existed), "ip": source_ip}


soar = SOAREngine()
