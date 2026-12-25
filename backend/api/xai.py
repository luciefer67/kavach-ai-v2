"""Explainable AI (XAI) module for Kavach AI v2 (arXiv:2504.16118 ELAI framework).

Uses PyTorch Captum FeatureAblation for formal feature attribution across
packet_count, packet_rate, and byte_rate, paired with Temporal Attention weights
and Zero-Day Anomaly Scoring.
"""

import numpy as np
import torch

try:
    from captum.attr import FeatureAblation

    HAS_CAPTUM = True
except Exception:
    HAS_CAPTUM = False


def explain_prediction(
    model: torch.nn.Module,
    arr_scaled: np.ndarray,
    feature_names: list[str],
    pred_idx: int,
    class_names: list[str],
    benign_mean: np.ndarray | None = None,
    benign_std: np.ndarray | None = None,
    precomputed_attn: list[float] | None = None,
) -> dict:
    """Compute Captum FeatureAblation attributions, temporal attention weights, and anomaly score."""
    x_tensor = torch.tensor(arr_scaled, dtype=torch.float32).unsqueeze(0)  # [1, T, F]

    with torch.no_grad():
        if precomputed_attn is not None:
            attn_weights = [round(float(w), 4) for w in precomputed_attn]
        elif hasattr(model, "attention"):
            _, attn = model(x_tensor, return_attention=True)
            attn_weights = [round(float(w), 4) for w in attn[0].cpu().numpy().tolist()]
        else:
            T = arr_scaled.shape[0]
            attn_weights = [round(1.0 / T, 4)] * T

    attributions = []
    method_name = "Captum FeatureAblation" if HAS_CAPTUM else "Feature Occlusion"

    if HAS_CAPTUM:
        def _forward_prob(inp: torch.Tensor) -> torch.Tensor:
            logits = model(inp)
            return torch.softmax(logits, dim=1)

        # Group each feature across all timesteps so Captum computes feature-level attribution
        T, F = arr_scaled.shape
        feature_mask = torch.arange(F, dtype=torch.long).view(1, 1, F).expand(1, T, F)
        ablator = FeatureAblation(_forward_prob)
        with torch.no_grad():
            attr_tensor = ablator.attribute(
                x_tensor,
                target=pred_idx,
                feature_mask=feature_mask,
                baselines=0.0,
            )
        # All timesteps in a feature group share the same attribution value
        raw_impacts = [
            (feature_names[f_idx], float(attr_tensor[0, 0, f_idx].item()))
            for f_idx in range(F)
        ]
    else:
        with torch.no_grad():
            base_logits = model(x_tensor)
            base_prob = float(torch.softmax(base_logits, dim=1)[0][pred_idx].item())
            raw_impacts = []
            for f_idx, fname in enumerate(feature_names):
                perturbed = arr_scaled.copy()
                perturbed[:, f_idx] = 0.0
                p_logits = model(torch.tensor(perturbed, dtype=torch.float32).unsqueeze(0))
                p_prob = float(torch.softmax(p_logits, dim=1)[0][pred_idx].item())
                raw_impacts.append((fname, base_prob - p_prob))

    max_abs = max((abs(d) for _, d in raw_impacts), default=1e-6)
    norm_denom = max(max_abs, 1e-4)

    for fname, delta in raw_impacts:
        attributions.append(
            {
                "feature": fname,
                "impact": round(float(delta), 4),
                "normalized": round(float(delta / norm_denom), 3),
                "direction": "increases_confidence" if delta >= 0 else "reduces_confidence",
            }
        )

    if benign_mean is not None and benign_std is not None:
        z_dist = np.abs((arr_scaled - benign_mean) / np.maximum(benign_std, 1e-4))
        anomaly_score = round(float(np.mean(z_dist)), 2)
    else:
        anomaly_score = round(float(np.mean(np.abs(arr_scaled))), 2)

    peak_step = int(np.argmax(attn_weights)) + 1 if attn_weights else 1
    top_feat = max(attributions, key=lambda a: abs(a["impact"]))
    pred_name = class_names[pred_idx] if pred_idx < len(class_names) else str(pred_idx)

    if pred_name.lower() != "benign":
        rationale = (
            f"[{method_name}] Classified as {pred_name} primarily driven by {top_feat['feature']} "
            f"(impact {top_feat['impact']:+.3f}), peak temporal attention at T{peak_step}, "
            f"and anomaly distance {anomaly_score:.2f} sigma from benign baseline."
        )
    else:
        rationale = (
            f"[{method_name}] Classified as Benign traffic with strongest signal from {top_feat['feature']} "
            f"(impact {top_feat['impact']:+.3f}); peak attention at T{peak_step}, anomaly score {anomaly_score:.2f}."
        )

    return {
        "method": method_name,
        "feature_attributions": attributions,
        "attention_weights": attn_weights,
        "peak_timestep": peak_step,
        "anomaly_score": anomaly_score,
        "rationale": rationale,
    }
