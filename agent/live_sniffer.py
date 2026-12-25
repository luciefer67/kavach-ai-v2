"""Kavach AI v2 - Real-Time Live Network Packet Sniffer (Scapy + Npcap).

Passively captures live TCP/UDP/ICMP packets from your network interface,
aggregates per-source-IP 1-second flow windows ([packet_count, packet_rate, byte_rate]),
applies lightweight behavioral multi-attack guards (PortScan, SYN Flood, Brute Force),
and streams 10-step sequences in real time to the Kavach AI FastAPI /infer engine.

Usage:
  python agent/live_sniffer.py                  # Auto-select active interface
  python agent/live_sniffer.py --list-ifaces    # List available Windows/Linux NICs
  python agent/live_sniffer.py --iface "Wi-Fi"  # Sniff specific interface
"""

import argparse
import os
import threading
import time
from collections import defaultdict, deque

import requests
from scapy.all import IP, TCP, UDP, ICMP, get_if_list, sniff  # type: ignore

AUTH_PORTS = {21, 22, 23, 445, 3389, 5900}


class LiveFlowAggregator:
    def __init__(self, base_url: str, window_sec: float = 1.0, seq_len: int = 10, api_key: str = ""):
        self.endpoint = base_url.rstrip("/") + "/infer"
        self.window_sec = window_sec
        self.seq_len = seq_len
        self.session = requests.Session()
        if api_key:
            self.session.headers.update({"X-API-Key": api_key})
        self._lock = threading.Lock()
        self.current_buckets = defaultdict(self._empty_bucket)
        self.host_windows: dict[str, deque] = defaultdict(lambda: deque(maxlen=seq_len))
        self.running = True

    @staticmethod
    def _empty_bucket() -> dict:
        return {
            "packets": 0,
            "bytes": 0,
            "syn_count": 0,
            "ack_count": 0,
            "dest_ports": set(),
            "last_dport": 80,
            "protocol": "TCP",
        }

    def handle_packet(self, pkt) -> None:
        if not pkt.haslayer(IP):
            return
        ip_layer = pkt[IP]
        src_ip = ip_layer.src
        pkt_len = len(pkt)

        dport = 0
        proto = "OTHER"
        is_syn = False
        is_ack = False

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            dport = int(tcp.dport)
            proto = "TCP"
            flags = int(tcp.flags)
            is_syn = bool(flags & 0x02) and not bool(flags & 0x10)
            is_ack = bool(flags & 0x10)
        elif pkt.haslayer(UDP):
            dport = int(pkt[UDP].dport)
            proto = "UDP"
        elif pkt.haslayer(ICMP):
            proto = "ICMP"

        with self._lock:
            b = self.current_buckets[src_ip]
            b["packets"] += 1
            b["bytes"] += pkt_len
            if is_syn:
                b["syn_count"] += 1
            if is_ack:
                b["ack_count"] += 1
            if dport > 0:
                b["dest_ports"].add(dport)
                b["last_dport"] = dport
            b["protocol"] = proto

    def _detect_behavioral_hint(self, b: dict) -> str | None:
        unique_ports = len(b["dest_ports"])
        if unique_ports >= 6 and b["syn_count"] >= 5:
            return "PortScan"
        if b["syn_count"] >= 40 and b["ack_count"] < 5:
            return "SYN Flood"
        if b["last_dport"] in AUTH_PORTS and b["syn_count"] >= 12:
            return "Brute Force"
        return None

    def flush_loop(self) -> None:
        while self.running:
            time.sleep(self.window_sec)
            with self._lock:
                snapshot = self.current_buckets
                self.current_buckets = defaultdict(self._empty_bucket)

            for src_ip, b in snapshot.items():
                if b["packets"] == 0:
                    continue
                pkt_count = float(b["packets"])
                pkt_rate = round(pkt_count / self.window_sec, 2)
                byte_rate = round(float(b["bytes"]) / self.window_sec, 2)
                feature_vec = [pkt_count, pkt_rate, byte_rate]

                win = self.host_windows[src_ip]
                win.append(feature_vec)

                hint = self._detect_behavioral_hint(b)
                # Send immediately on suspicious behavioral burst, or once 10-step window is ready
                if hint or len(win) >= self.seq_len:
                    seq = list(win)
                    while len(seq) < self.seq_len:
                        seq.insert(0, feature_vec)

                    payload = {
                        "sequence": seq,
                        "source_ip": src_ip,
                        "dest_port": b["last_dport"],
                        "protocol": b["protocol"],
                        "source": "live-sniffer",
                        "behavioral_hint": hint,
                        "unique_ports": len(b["dest_ports"]),
                    }
                    self._send(payload)

    def _send(self, payload: dict) -> None:
        try:
            resp = self.session.post(self.endpoint, json=payload, timeout=3)
            if resp.ok:
                data = resp.json()
                tag = "ALERT" if data.get("is_threat") else "OK   "
                print(
                    f"[{tag}] {payload['source_ip']}:{payload['dest_port']} ({payload['protocol']}) "
                    f"-> {data['prediction']} ({data['confidence'] * 100:.1f}%, {data['latency_ms']} ms) "
                    f"| Action: {data['defense']['action']}"
                )
        except requests.RequestException as exc:
            print(f"[ERR  ] Could not push to API: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Kavach AI v2 Live Network Packet Sniffer")
    parser.add_argument("--base-url", default=os.getenv("KAVACH_API_URL", "http://127.0.0.1:8000"), help="FastAPI base URL")
    parser.add_argument("--iface", default=None, help="Network interface name to sniff")
    parser.add_argument("--window", type=float, default=1.0, help="Aggregation window in seconds")
    parser.add_argument("--api-key", default=os.getenv("KAVACH_API_KEY", ""), help="Optional X-API-Key header for auth")
    parser.add_argument("--list-ifaces", action="store_true", help="List available network interfaces")
    args = parser.parse_args()

    if args.list_ifaces:
        print("Available network interfaces:")
        for idx, name in enumerate(get_if_list(), start=1):
            print(f"  {idx}. {name}")
        return

    aggregator = LiveFlowAggregator(base_url=args.base_url, window_sec=args.window, api_key=args.api_key)
    flusher = threading.Thread(target=aggregator.flush_loop, daemon=True)
    flusher.start()

    print(f"Kavach AI Live Sniffer active -> forwarding telemetry to {args.base_url}")
    print(f"Interface: {args.iface or 'default active NIC'} | Window: {args.window}s | Press Ctrl+C to stop")
    try:
        sniff(
            iface=args.iface,
            filter="ip",
            prn=aggregator.handle_packet,
            store=False,
        )
    except KeyboardInterrupt:
        aggregator.running = False
        print("\nLive sniffer stopped.")


if __name__ == "__main__":
    main()
