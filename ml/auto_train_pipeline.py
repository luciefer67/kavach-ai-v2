"""Automated Multi-Dataset Ingestion, Training, Quality Gate & ONNX Deployment Pipeline.

Drop any UNB CIC / UNSW-NB15 CSV files into `ml/datasets/raw/` and run:
    python -m ml.auto_train_pipeline

The pipeline automatically:
1. Discovers all CSVs in `ml/datasets/raw/`
2. Normalizes headers and maps multi-class attack labels (Benign, PortScan, DDoS, BruteForce, WebAttack, Other)
3. Trains KavachELAI (1D-CNN + LSTM + Attention)
4. Enforces a strict quality guardrail (min accuracy >= 90%, F1 >= 88%) before promoting the model
5. Exports the verified checkpoint to `ml/kavach_elai.onnx`
"""

import glob
import json
import os
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder

from ml.train_lstm import KavachELAI, MODEL_PATH, scale_sequences
from ml.export_onnx import export_onnx

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_DIR = os.path.join(BASE_DIR, "ml", "datasets", "raw")
PROCESSED_DIR = os.path.join(BASE_DIR, "ml", "datasets", "processed")

MIN_PROMOTION_ACCURACY = 0.90
MIN_PROMOTION_F1 = 0.88
WINDOW_SIZE = 10
MAX_ROWS_PER_CSV = 80000


def _pick(df: pd.DataFrame, names: list[str]) -> pd.Series:
    for n in names:
        if n in df.columns:
            return pd.to_numeric(df[n], errors="coerce").fillna(0.0)
    return pd.Series(0.0, index=df.index)


def _normalize_attack_label(raw: object) -> str:
    txt = str(raw).strip().lower()
    if txt in {"benign", "normal", "0", "non-tor", "nonvpn"}:
        return "Benign"
    if "portscan" in txt or "recon" in txt or "scan" in txt:
        return "PortScan"
    if "ddos" in txt or "dos" in txt or "flood" in txt:
        return "DDoS"
    if "brute" in txt or "patator" in txt or "ssh" in txt or "ftp" in txt:
        return "BruteForce"
    if "web" in txt or "sql" in txt or "xss" in txt or "phish" in txt:
        return "WebAttack"
    if "bot" in txt or "mal" in txt or "infiltration" in txt:
        return "Malware"
    return "OtherAttack"


def load_all_raw_csvs() -> tuple[np.ndarray, np.ndarray, list[str]]:
    csv_files = sorted(glob.glob(os.path.join(RAW_DIR, "*.csv")))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {RAW_DIR}")

    X_parts, y_parts = [], []
    print(f"Found {len(csv_files)} dataset CSV(s) in {RAW_DIR}")

    for path in csv_files:
        print(f"  -> Reading {os.path.basename(path)} ...")
        df = pd.read_csv(path, nrows=MAX_ROWS_PER_CSV)
        df.columns = df.columns.str.strip()
        df = df.replace([np.inf, -np.inf], np.nan).fillna(0)

        label_col = None
        for cand in ["Label", "label", "Attack", "attack_cat", "Class"]:
            if cand in df.columns:
                label_col = df[cand]
                break
        if label_col is None:
            print(f"     Skipping {os.path.basename(path)} (no Label column detected)")
            continue

        fwd = _pick(df, ["Total Fwd Packets", "Tot Fwd Pkts", "spkts", "Fwd Packets"])
        bwd = _pick(df, ["Total Backward Packets", "Tot Bwd Pkts", "dpkts", "Bwd Packets"])
        prate = _pick(df, ["Flow Packets/s", "Flow Pkts/s", "rate"])
        brate = _pick(df, ["Flow Bytes/s", "Flow Byts/s", "sload"])

        feat = np.stack(
            [
                np.clip((fwd + bwd).to_numpy(dtype=np.float32), 0.0, None),
                np.clip(prate.to_numpy(dtype=np.float32), 0.0, None),
                np.clip(brate.to_numpy(dtype=np.float32), 0.0, None),
            ],
            axis=1,
        )
        labels = label_col.apply(_normalize_attack_label).to_numpy()

        if len(feat) <= WINDOW_SIZE:
            continue

        n_seq = len(feat) - WINDOW_SIZE
        s0, s1 = feat.strides
        X_w = np.lib.stride_tricks.as_strided(
            feat, shape=(n_seq, WINDOW_SIZE, 3), strides=(s0, s0, s1)
        ).copy()
        y_w = labels[WINDOW_SIZE - 1 : WINDOW_SIZE - 1 + n_seq].copy()

        X_parts.append(X_w)
        y_parts.append(y_w)

    X_all = np.concatenate(X_parts, axis=0)
    y_all_str = np.concatenate(y_parts, axis=0)
    classes = sorted(list(set(y_all_str.tolist())))
    return X_all, y_all_str, classes


def run_automated_pipeline() -> None:
    X_all, y_all_str, class_names = load_all_raw_csvs()
    le = LabelEncoder()
    le.fit(class_names)
    y_all = le.transform(y_all_str)

    # Balanced sampling per class
    rng = np.random.default_rng(42)
    selected = []
    for cls_id in np.unique(y_all):
        idxs = np.where(y_all == cls_id)[0]
        take = min(15000, len(idxs))
        selected.append(rng.choice(idxs, size=take, replace=False))
    idx_all = np.concatenate(selected)
    rng.shuffle(idx_all)

    X_sub, y_sub = X_all[idx_all], y_all[idx_all]
    X_train_raw, X_test_raw, y_train, y_test = train_test_split(
        X_sub, y_sub, test_size=0.2, random_state=42, stratify=y_sub
    )

    X_train, mean, std = scale_sequences(X_train_raw)
    X_test, _, _ = scale_sequences(X_test_raw, mean, std)

    num_classes = len(class_names)
    model = KavachELAI(input_size=3, conv_channels=32, hidden_size=48, num_classes=num_classes)
    loader = DataLoader(
        TensorDataset(torch.tensor(X_train, dtype=torch.float32), torch.tensor(y_train, dtype=torch.long)),
        batch_size=128,
        shuffle=True,
    )
    opt = torch.optim.Adam(model.parameters(), lr=0.002)
    loss_fn = nn.CrossEntropyLoss()

    for epoch in range(6):
        model.train()
        tot = 0.0
        for xb, yb in loader:
            opt.zero_grad()
            loss = loss_fn(model(xb), yb)
            loss.backward()
            opt.step()
            tot += loss.item()
        print(f"AutoTrain Epoch {epoch + 1}/6 | Loss: {tot / len(loader):.4f}")

    model.eval()
    with torch.no_grad():
        preds = torch.argmax(model(torch.tensor(X_test, dtype=torch.float32)), dim=1).numpy()

    acc = float(accuracy_score(y_test, preds))
    prec, rec, f1, _ = precision_recall_fscore_support(y_test, preds, average="weighted", zero_division=0)
    print(f"Quality Gate Evaluation -> Accuracy: {acc:.4f} | F1: {f1:.4f} | Classes: {class_names}")

    if acc < MIN_PROMOTION_ACCURACY or f1 < MIN_PROMOTION_F1:
        print(
            f"GUARDRAIL BLOCKED PROMOTION: Accuracy ({acc:.4f}) or F1 ({f1:.4f}) "
            f"below threshold ({MIN_PROMOTION_ACCURACY}/{MIN_PROMOTION_F1}). Keeping existing model."
        )
        return

    benign_id = int(le.transform(["Benign"])[0]) if "Benign" in class_names else 0
    b_mask = y_train == benign_id
    b_flat = X_train[b_mask].reshape(-1, 3) if np.any(b_mask) else X_train.reshape(-1, 3)
    b_mean = b_flat.mean(axis=0).astype(np.float32)
    b_std = np.where(b_flat.std(axis=0) < 1e-6, 1.0, b_flat.std(axis=0)).astype(np.float32)

    torch.save(
        {
            "architecture": "KavachELAI (1D-CNN + LSTM + Temporal Attention)",
            "model_state": model.state_dict(),
            "label_encoder": le,
            "class_names": class_names,
            "feature_names": ["packet_count", "packet_rate", "byte_rate"],
            "input_size": 3,
            "conv_channels": 32,
            "hidden_size": 48,
            "num_classes": num_classes,
            "scaler_mean": mean.tolist(),
            "scaler_std": std.tolist(),
            "benign_mean": b_mean.tolist(),
            "benign_std": b_std.tolist(),
            "metrics": {
                "accuracy": round(acc, 4),
                "precision": round(float(prec), 4),
                "recall": round(float(rec), 4),
                "f1_score": round(float(f1), 4),
                "confusion_matrix": confusion_matrix(y_test, preds).tolist(),
                "train_samples": int(len(X_train)),
                "test_samples": int(len(X_test)),
                "epochs": 6,
            },
        },
        MODEL_PATH,
    )
    print("Quality Gate PASSED. Model promoted and exporting to ONNX...")
    export_onnx()


if __name__ == "__main__":
    run_automated_pipeline()
