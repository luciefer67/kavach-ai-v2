"""Kavach AI v2 Telemetry Collector Agent.

Streams real CICIDS2017 flow windows to the Kavach AI FastAPI inference server.
"""

import argparse
import json
import os
import random
import time
import requests

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLES_PATH = os.path.join(BASE_DIR, "ml", "datasets", "processed", "samples.json")

SAMPLE_IPS = [
    "192.168.10.5",
    "192.168.10.14",
    "172.16.0.1",
    "10.0.0.42",
    "192.168.10.50",
    "10.12.4.19",
]


def load_samples():
    if os.path.exists(SAMPLES_PATH):
        with open(SAMPLES_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    return [
        {
            "name": "Synthetic Benign Flow",
            "ground_truth": "Benign",
            "dest_port": 443,
            "sequence": [[14, 18.5, 9200.0] for _ in range(10)],
        },
        {
            "name": "Synthetic PortScan Burst",
            "ground_truth": "PortScan",
            "dest_port": 8080,
            "sequence": [[2, 42000.0, 120000.0] for _ in range(10)],
        },
    ]


def stream_telemetry(base_url: str, count: int, interval: float) -> None:
    samples = load_samples()
    endpoint = base_url.rstrip("/") + "/infer"
    print(f"Kavach Collector Agent -> Streaming {count} flow windows to {endpoint}")

    for i in range(1, count + 1):
        sample = random.choice(samples)
        payload = {
            "sequence": sample["sequence"],
            "source_ip": random.choice(SAMPLE_IPS),
            "dest_port": sample.get("dest_port", random.choice([22, 80, 443, 8080])),
            "protocol": "TCP",
            "source": "collector-agent",
        }
        try:
            resp = requests.post(endpoint, json=payload, timeout=5)
            resp.raise_for_status()
            data = resp.json()
            print(
                f"[{i:02d}/{count}] {payload['source_ip']}:{payload['dest_port']} "
                f"-> {data['prediction']} ({data['confidence'] * 100:.1f}% conf, "
                f"{data['latency_ms']} ms) [truth={sample.get('ground_truth', 'N/A')}]"
            )
        except requests.RequestException as exc:
            print(f"[{i:02d}/{count}] Error sending telemetry: {exc}")

        if i < count:
            time.sleep(interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Kavach AI v2 Telemetry Collector Agent")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000", help="FastAPI base URL")
    parser.add_argument("--count", type=int, default=12, help="Number of flow windows to send")
    parser.add_argument("--interval", type=float, default=1.0, help="Seconds between events")
    args = parser.parse_args()
    stream_telemetry(args.base_url, args.count, args.interval)
