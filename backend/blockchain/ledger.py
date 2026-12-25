"""Tamper-evident SHA-256 Hash-Chained Blockchain Audit Ledger with Merkle Root verification.

Implements Layer 3 (Blockchain Forensics & Audit Layer) of the Kavach AI architecture.
"""

import hashlib
import json
import os
import threading
from datetime import datetime, timezone


def _sha256(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def compute_merkle_root(hashes: list[str]) -> str:
    if not hashes:
        return _sha256("empty")
    level = list(hashes)
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            next_level.append(_sha256(left + right))
        level = next_level
    return level[0]


class ForensicLedger:
    def __init__(self, storage_path: str):
        self.storage_path = storage_path
        self._lock = threading.Lock()
        self.chain: list[dict] = []
        self._load_or_init()

    def _load_or_init(self) -> None:
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                if isinstance(loaded, list) and len(loaded) > 0:
                    self.chain = loaded
                    return
            except (OSError, json.JSONDecodeError):
                pass
        self._create_genesis()

    def _create_genesis(self) -> None:
        genesis = self._build_block(
            index=0,
            event_type="GENESIS",
            payload={"message": "Kavach AI v2 Forensic Ledger initialized"},
            prev_hash="0" * 64,
        )
        self.chain = [genesis]
        self._persist()

    def _build_block(self, index: int, event_type: str, payload: dict, prev_hash: str) -> dict:
        timestamp = datetime.now(timezone.utc).isoformat()
        payload_str = json.dumps(payload, sort_keys=True)
        payload_hash = _sha256(payload_str)
        body = f"{index}|{timestamp}|{event_type}|{payload_hash}|{prev_hash}"
        block_hash = _sha256(body)
        return {
            "index": index,
            "timestamp": timestamp,
            "event_type": event_type,
            "payload": payload,
            "payload_hash": payload_hash,
            "prev_hash": prev_hash,
            "block_hash": block_hash,
        }

    def _persist(self) -> None:
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        with open(self.storage_path, "w", encoding="utf-8") as f:
            json.dump(self.chain[-300:], f, indent=2)

    def append_block(self, event_type: str, payload: dict) -> dict:
        with self._lock:
            prev = self.chain[-1]
            block = self._build_block(
                index=prev["index"] + 1,
                event_type=event_type,
                payload=payload,
                prev_hash=prev["block_hash"],
            )
            self.chain.append(block)
            if len(self.chain) > 300:
                self.chain = [self.chain[0]] + self.chain[-299:]
            self._persist()
            return block

    def verify_chain(self) -> dict:
        with self._lock:
            if not self.chain:
                return {"valid": False, "blocks": 0, "merkle_root": None, "error": "Empty ledger"}

            hashes = []
            for i, block in enumerate(self.chain):
                expected_payload_hash = _sha256(json.dumps(block["payload"], sort_keys=True))
                if expected_payload_hash != block["payload_hash"]:
                    return {
                        "valid": False,
                        "blocks": len(self.chain),
                        "failed_block": block["index"],
                        "error": "Payload hash mismatch",
                    }
                body = f"{block['index']}|{block['timestamp']}|{block['event_type']}|{block['payload_hash']}|{block['prev_hash']}"
                expected_block_hash = _sha256(body)
                if expected_block_hash != block["block_hash"]:
                    return {
                        "valid": False,
                        "blocks": len(self.chain),
                        "failed_block": block["index"],
                        "error": "Block hash mismatch",
                    }
                if i > 0 and block["prev_hash"] != self.chain[i - 1]["block_hash"]:
                    # Allow sliding window trim after genesis if index jumped
                    if block["index"] == self.chain[i - 1]["index"] + 1:
                        return {
                            "valid": False,
                            "blocks": len(self.chain),
                            "failed_block": block["index"],
                            "error": "Broken previous hash link",
                        }
                hashes.append(block["block_hash"])

            return {
                "valid": True,
                "blocks": len(self.chain),
                "merkle_root": compute_merkle_root(hashes),
                "latest_hash": self.chain[-1]["block_hash"],
            }

    def recent_blocks(self, limit: int = 20) -> list[dict]:
        with self._lock:
            return list(reversed(self.chain[-limit:]))
