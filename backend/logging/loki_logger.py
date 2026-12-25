import json
import time
import requests

LOKI_URL = "http://localhost:3100/loki/api/v1/push"
LOKI_READY_URL = "http://localhost:3100/ready"


def check_loki_status() -> bool:
    try:
        resp = requests.get(LOKI_READY_URL, timeout=0.4)
        return resp.status_code == 200
    except requests.RequestException:
        return False


def send_to_loki(log) -> bool:
    severity = log.get("severity", "info") if isinstance(log, dict) else "info"
    payload = {
        "streams": [
            {
                "stream": {
                    "job": "kavach-ai",
                    "severity": str(severity),
                },
                "values": [[str(int(time.time() * 1e9)), json.dumps(log)]],
            }
        ]
    }
    try:
        resp = requests.post(LOKI_URL, json=payload, timeout=1.0)
        return resp.status_code in (200, 204)
    except requests.RequestException:
        return False
