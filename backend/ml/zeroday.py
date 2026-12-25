"""Zero-Day Unsupervised Autoencoder, Exact SHAP, & Decision-Tree Surrogate (ELAI Paper Complete).

Completes the full XAI + Zero-Day triad from arXiv:2504.16118:
1. Unsupervised Autoencoder trained strictly on benign traffic (flags unseen zero-day anomalies via MSE).
2. Exact Shapley (SHAP) feature attributions over all 2^M feature coalitions in <1ms.
3. Interpretable Decision-Tree Surrogate providing human-readable IF/THEN detection rules.
"""

import itertools
import os
import pickle
from typing import Callable

import numpy as np
import torch
import torch.nn as nn


class ZeroDayAutoencoder(nn.Module):
    """Lightweight symmetric edge Autoencoder for unsupervised zero-day anomaly detection."""

    def __init__(self, input_size: int = 3):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_size, 16),
            nn.ReLU(),
            nn.Linear(16, 6),
            nn.ReLU(),
            nn.Linear(6, 2),
        )
        self.decoder = nn.Sequential(
            nn.Linear(2, 6),
            nn.ReLU(),
            nn.Linear(6, 16),
            nn.ReLU(),
            nn.Linear(16, input_size),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class ZeroDayAndShapEngine:
    """Runtime wrapper for Zero-Day Autoencoder, Exact SHAP, and Decision-Tree Surrogate."""

    def __init__(self, base_dir: str, input_size: int, feature_names: list[str], scaler_mean=None, scaler_std=None):
        self.base_dir = base_dir
        self.input_size = input_size
        self.feature_names = feature_names
        self.scaler_mean = scaler_mean
        self.scaler_std = scaler_std

        self.ae_path = os.path.join(base_dir, "ml", "kavach_zeroday_ae.pth")
        self.dt_path = os.path.join(base_dir, "ml", "kavach_dt_surrogate.pkl")

        self.ae_model = ZeroDayAutoencoder(input_size=input_size)
        self.ae_threshold = 0.85
        self.ae_loaded = False
        self.dt_model = None

        self._load_artifacts()

    def _load_artifacts(self) -> None:
        if os.path.exists(self.ae_path):
            try:
                ckpt = torch.load(self.ae_path, map_location="cpu", weights_only=False)
                if int(ckpt.get("input_size", self.input_size)) == self.input_size:
                    self.ae_model.load_state_dict(ckpt["model_state"])
                    self.ae_model.eval()
                    self.ae_threshold = float(ckpt.get("p99_threshold", 0.85))
                    self.ae_loaded = True
            except Exception:
                self.ae_loaded = False

        if os.path.exists(self.dt_path):
            try:
                with open(self.dt_path, "rb") as f:
                    self.dt_model = pickle.load(f)
            except Exception:
                self.dt_model = None

    def _normalize_mean_vector(self, raw_seq: np.ndarray) -> np.ndarray:
        log_seq = np.log1p(np.clip(raw_seq, 0.0, None)).astype(np.float32)
        vec = np.mean(log_seq, axis=0).astype(np.float32)
        if self.scaler_mean is not None and self.scaler_std is not None:
            safe_std = np.where(self.scaler_std < 1e-6, 1.0, self.scaler_std)
            vec = (vec - self.scaler_mean) / safe_std
        return np.clip(vec, -10.0, 10.0)

    def score_zero_day(self, raw_seq: np.ndarray) -> dict:
        """Compute unsupervised reconstruction MSE and flag unseen zero-day anomalies."""
        vec = self._normalize_mean_vector(raw_seq)
        with torch.no_grad():
            t = torch.tensor(vec, dtype=torch.float32).unsqueeze(0)
            recon = self.ae_model(t)
            mse = float(torch.mean((t - recon) ** 2).item())

        is_zero_day = bool(mse > self.ae_threshold)
        ratio = round(mse / max(self.ae_threshold, 1e-6), 2)
        return {
            "enabled": self.ae_loaded,
            "reconstruction_mse": round(mse, 5),
            "threshold_p99": round(self.ae_threshold, 5),
            "anomaly_ratio": ratio,
            "is_zero_day_anomaly": is_zero_day,
        }

    def explain_exact_shap(
        self,
        norm_seq: np.ndarray,
        predict_prob_fn: Callable[[np.ndarray], float],
    ) -> list[dict]:
        """Exact Shapley values across all 2^M feature subsets (mathematically exact SHAP)."""
        n_features = norm_seq.shape[1]
        baseline = np.zeros_like(norm_seq, dtype=np.float32)
        shap_vals = np.zeros(n_features, dtype=np.float64)
        all_idx = list(range(n_features))

        # Cache coalition predictions
        cache: dict[tuple[int, ...], float] = {}

        def eval_subset(subset: tuple[int, ...]) -> float:
            if subset in cache:
                return cache[subset]
            masked = baseline.copy()
            for idx in subset:
                masked[:, idx] = norm_seq[:, idx]
            val = float(predict_prob_fn(masked))
            cache[subset] = val
            return val

        import math

        fact_n = math.factorial(n_features)
        for i in all_idx:
            others = [j for j in all_idx if j != i]
            phi = 0.0
            for r in range(len(others) + 1):
                weight = (math.factorial(r) * math.factorial(n_features - r - 1)) / fact_n
                for comb in itertools.combinations(others, r):
                    s = tuple(sorted(comb))
                    s_with_i = tuple(sorted(comb + (i,)))
                    phi += weight * (eval_subset(s_with_i) - eval_subset(s))
            shap_vals[i] = phi

        max_abs = float(np.max(np.abs(shap_vals))) or 1.0
        results = []
        for idx, val in enumerate(shap_vals):
            fname = self.feature_names[idx] if idx < len(self.feature_names) else f"feature_{idx}"
            results.append(
                {
                    "feature": fname,
                    "shap_value": round(float(val), 5),
                    "normalized": round(float(val / max_abs), 4),
                }
            )
        results.sort(key=lambda x: abs(x["shap_value"]), reverse=True)
        return results

    def explain_decision_tree_rule(self, raw_seq: np.ndarray) -> dict:
        """Extract the exact human-readable Decision-Tree surrogate path for this flow."""
        if self.dt_model is None:
            return {"available": False, "prediction": "Unavailable", "rule_path": []}

        vec = self._normalize_mean_vector(raw_seq).reshape(1, -1)
        pred_idx = int(self.dt_model.predict(vec)[0])
        tree = self.dt_model.tree_
        node_indicator = self.dt_model.decision_path(vec)
        leaf_id = self.dt_model.apply(vec)[0]
        node_index = node_indicator.indices[node_indicator.indptr[0] : node_indicator.indptr[1]]

        rules = []
        for node_id in node_index:
            if leaf_id == node_id:
                continue
            feat_idx = int(tree.feature[node_id])
            thresh = float(tree.threshold[node_id])
            fname = self.feature_names[feat_idx] if feat_idx < len(self.feature_names) else f"f{feat_idx}"
            op = "<=" if vec[0, feat_idx] <= thresh else ">"
            rules.append(f"{fname}_z {op} {thresh:.2f}")

        return {
            "available": True,
            "surrogate_verdict": "Attack" if pred_idx == 1 else "Benign",
            "rule_path": rules,
            "rule_summary": " AND ".join(rules) if rules else "Root leaf decision",
        }
