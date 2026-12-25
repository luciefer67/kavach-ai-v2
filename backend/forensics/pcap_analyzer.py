"""PCAP / PCAPNG File Forensics Analyzer & Sample Attack PCAP Generator."""

import io
import os
import tempfile
from collections import defaultdict
from typing import Callable

from scapy.all import IP, TCP, UDP, rdpcap, wrpcap


def build_sample_attack_pcap() -> bytes:
    """Generate a real multi-flow .pcap file (Benign HTTPS + SYN PortScan + DDoS Flood) for instant testing."""
    packets = []
    t = 1700000000.0

    # 1. Benign normal web browsing (192.168.10.25 -> 10.0.0.5:443)
    for i in range(18):
        pkt = IP(src="192.168.10.25", dst="10.0.0.5") / TCP(sport=51000 + i, dport=443, flags="PA") / (b"GET /api/v1/status HTTP/1.1\r\n" * 2)
        pkt.time = t + i * 0.25
        packets.append(pkt)

    # 2. Stealth TCP SYN PortScan (185.220.101.44 scanning 22 distinct ports rapidly)
    for idx, port in enumerate([21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017]):
        pkt = IP(src="185.220.101.44", dst="10.0.0.5") / TCP(sport=44000 + idx, dport=port, flags="S")
        pkt.time = t + 5.0 + idx * 0.015
        packets.append(pkt)

    # 3. Volumetric UDP/TCP DDoS Flood (45.95.147.88 -> 10.0.0.5:80)
    for i in range(75):
        pkt = IP(src="45.95.147.88", dst="10.0.0.5") / UDP(sport=30000 + (i % 50), dport=80) / (b"X" * 640)
        pkt.time = t + 8.0 + i * 0.002
        packets.append(pkt)

    # 4. Suspicious SSH Brute Force burst (103.145.12.77 -> 10.0.0.5:22)
    for i in range(30):
        pkt = IP(src="103.145.12.77", dst="10.0.0.5") / TCP(sport=55000 + i, dport=22, flags="S") / (b"SSH-2.0-OpenSSH_8.9" * 3)
        pkt.time = t + 11.0 + i * 0.01
        packets.append(pkt)

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tmp:
        tmp_path = tmp.name
    try:
        wrpcap(tmp_path, packets)
        with open(tmp_path, "rb") as f:
            return f.read()
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


def analyze_pcap_bytes(
    pcap_bytes: bytes,
    filename: str,
    run_inference_fn: Callable[..., dict],
    input_size: int = 3,
) -> dict:
    """Parse uploaded .pcap/.pcapng bytes into behavioral flow sequences and score every flow."""
    suffix = ".pcapng" if filename.lower().endswith(".pcapng") else ".pcap"
    with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tmp:
        tmp.write(pcap_bytes)
        tmp_path = tmp.name

    try:
        packets = rdpcap(tmp_path)
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)

    grouped = defaultdict(list)
    ports_by_src = defaultdict(set)
    ip_packet_count = 0

    for pkt in packets:
        if IP not in pkt:
            continue
        ip_packet_count += 1
        src = str(pkt[IP].src)
        dst = str(pkt[IP].dst)
        proto = "OTHER"
        dport = 0
        flags = ""
        if TCP in pkt:
            proto = "TCP"
            dport = int(pkt[TCP].dport)
            flags = str(pkt[TCP].flags)
        elif UDP in pkt:
            proto = "UDP"
            dport = int(pkt[UDP].dport)

        ports_by_src[src].add(dport)
        grouped[(src, proto)].append(
            {
                "time": float(getattr(pkt, "time", 0.0)),
                "size": int(len(pkt)),
                "dport": dport,
                "dst": dst,
                "flags": flags,
            }
        )

    timeline = []
    threats_detected = 0
    zero_day_count = 0
    top_talkers = []

    for (src_ip, proto), evs in list(grouped.items())[:40]:
        evs.sort(key=lambda x: x["time"])
        total_pkts = len(evs)
        total_bytes = sum(e["size"] for e in evs)
        duration = max(evs[-1]["time"] - evs[0]["time"], 0.05)
        unique_ports = len(ports_by_src[src_ip])
        primary_dport = evs[0]["dport"] or 80

        # Partition flow into 10 temporal bins for 1D-CNN + LSTM + Attention
        bin_size = max(1, total_pkts // 10)
        seq = []
        for b in range(10):
            chunk = evs[b * bin_size : (b + 1) * bin_size] if b < 9 else evs[b * bin_size :]
            if not chunk:
                chunk = evs[-1:]
            c_pkts = float(len(chunk))
            c_dur = max(chunk[-1]["time"] - chunk[0]["time"], duration / 10.0, 0.01)
            c_bytes = float(sum(x["size"] for x in chunk))
            pkt_rate = c_pkts / c_dur
            byte_rate = c_bytes / c_dur
            row = [c_pkts, round(pkt_rate, 2), round(byte_rate, 2)]
            while len(row) < input_size:
                row.append(round(float(unique_ports), 2))
            seq.append(row[:input_size])

        # Behavioral hint for multi-class attribution
        hint = None
        if unique_ports >= 8:
            hint = "PortScan"
        elif (total_pkts / duration) >= 120 and total_bytes >= 15000:
            hint = "DDoS Flood"
        elif primary_dport == 22 and total_pkts >= 15:
            hint = "SSH Brute Force"

        verdict = run_inference_fn(
            sequence=seq,
            source_ip=src_ip,
            dest_port=primary_dport,
            protocol=proto,
            source=f"pcap:{filename}",
            behavioral_hint=hint,
            unique_ports=unique_ports,
        )

        if verdict.get("is_threat"):
            threats_detected += 1
        if verdict.get("zero_day", {}).get("is_zero_day_anomaly"):
            zero_day_count += 1

        top_talkers.append(
            {
                "source_ip": src_ip,
                "protocol": proto,
                "packets": total_pkts,
                "bytes": total_bytes,
                "unique_ports": unique_ports,
                "verdict": verdict.get("prediction", "Benign"),
                "is_threat": bool(verdict.get("is_threat")),
            }
        )
        timeline.append(verdict)

    top_talkers.sort(key=lambda x: (x["is_threat"], x["packets"]), reverse=True)
    return {
        "filename": filename,
        "packets_parsed": len(packets),
        "ip_packets": ip_packet_count,
        "flows_analyzed": len(timeline),
        "threats_detected": threats_detected,
        "zero_day_anomalies": zero_day_count,
        "top_talkers": top_talkers[:10],
        "timeline": timeline,
    }
