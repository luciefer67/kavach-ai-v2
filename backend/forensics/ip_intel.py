"""Live IP Threat Intelligence & Reputation Lookup Engine for Kavach AI v2.

Combines:
1. Local Kavach SOC Telemetry (SQLite alert history, MITRE ATT&CK tags, Zero-Day anomalies)
2. Active SOAR & Deception Network status (Blocked hosts & honeypot hits)
3. Public GeoIP / ISP / ASN / Proxy-Hosting enrichment (graceful offline fallback)
4. Optional AbuseIPDB score when ABUSEIPDB_API_KEY is configured
"""

import ipaddress
import os
from typing import Any

import requests


def lookup_ip_intelligence(
    ip_str: str,
    alerts: list[dict[str, Any]],
    soar_status: dict[str, Any],
    deception_snapshot: dict[str, Any],
) -> dict[str, Any]:
    raw_ip = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        raise ValueError(f"Invalid IP address format: {raw_ip}")

    ip_type = (
        "Loopback"
        if ip_obj.is_loopback
        else "Private LAN (RFC1918)"
        if ip_obj.is_private
        else "Public Internet"
    )

    # 1. Local Kavach SOC telemetry correlation
    matching = [a for a in alerts if str(a.get("source_ip", "")).strip() == raw_ip]
    threats = [a for a in matching if a.get("is_threat")]
    zero_days = [a for a in matching if (a.get("zero_day") or {}).get("is_zero_day_anomaly")]
    mitre_ids = sorted(
        {
            (a.get("defense") or {}).get("mitre", {}).get("technique_id")
            for a in threats
            if (a.get("defense") or {}).get("mitre", {}).get("technique_id") not in {None, "", "N/A"}
        }
    )
    attack_labels = sorted({str(a.get("prediction")) for a in threats if a.get("prediction")})

    # 2. Deception & SOAR correlation
    blocked_list = soar_status.get("blocked_ips", [])
    is_blocked = any(str(b.get("ip")) == raw_ip for b in blocked_list)
    deception_hits = [
        ev
        for ev in deception_snapshot.get("recent_events", [])
        if str(ev.get("source_ip", "")).strip() == raw_ip
    ]

    # 3. Live Public GeoIP / ASN enrichment (only for public IPs, strict 2.5s timeout)
    geo = {
        "country": "Local Network" if ip_obj.is_private or ip_obj.is_loopback else "Unavailable",
        "city": "-",
        "isp": "Internal Infrastructure" if ip_obj.is_private or ip_obj.is_loopback else "Unknown",
        "asn": "-",
        "is_proxy_or_vpn": False,
        "is_hosting": False,
    }
    if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_multicast):
        try:
            resp = requests.get(
                f"http://ip-api.com/json/{raw_ip}?fields=status,country,city,isp,as,proxy,hosting",
                timeout=2.5,
            )
            if resp.ok:
                data = resp.json()
                if data.get("status") == "success":
                    geo = {
                        "country": data.get("country") or "Unknown",
                        "city": data.get("city") or "-",
                        "isp": data.get("isp") or "Unknown",
                        "asn": data.get("as") or "-",
                        "is_proxy_or_vpn": bool(data.get("proxy", False)),
                        "is_hosting": bool(data.get("hosting", False)),
                    }
        except Exception:
            pass

    # 4. Optional AbuseIPDB external reputation check
    abuse_score = None
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    if abuse_key and ip_type == "Public Internet":
        try:
            r = requests.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": abuse_key, "Accept": "application/json"},
                params={"ipAddress": raw_ip, "maxAgeInDays": 90},
                timeout=3.0,
            )
            if r.ok:
                abuse_score = int(r.json().get("data", {}).get("abuseConfidenceScore", 0))
        except Exception:
            abuse_score = None

    # 5. Calibrated Kavach Composite Risk Score (0-100)
    risk = 0
    if threats:
        risk += min(65, 35 + len(threats) * 10)
    if zero_days:
        risk += 20
    if deception_hits:
        risk += 35
    if is_blocked:
        risk = max(risk, 85)
    if geo["is_proxy_or_vpn"]:
        risk += 18
    if geo["is_hosting"]:
        risk += 10
    if abuse_score is not None:
        risk = max(risk, abuse_score)
    risk = min(100, risk)

    if is_blocked or risk >= 75:
        verdict = "Malicious — High Risk"
        severity = "critical"
    elif risk >= 35:
        verdict = "Suspicious Activity"
        severity = "high"
    elif matching:
        verdict = "Observed Benign"
        severity = "low"
    else:
        verdict = "Clean / No Local Threats"
        severity = "low"

    return {
        "ip": raw_ip,
        "ip_type": ip_type,
        "risk_score": risk,
        "verdict": verdict,
        "severity": severity,
        "is_blocked": is_blocked,
        "geo": geo,
        "abuseipdb_score": abuse_score,
        "local_telemetry": {
            "total_flows_seen": len(matching),
            "threats_detected": len(threats),
            "zero_day_anomalies": len(zero_days),
            "deception_trap_hits": len(deception_hits),
            "attack_types": attack_labels,
            "mitre_techniques": mitre_ids,
            "last_seen": matching[0].get("timestamp") if matching else None,
        },
    }
