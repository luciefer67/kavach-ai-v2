import json
import os
import numpy as np
import pandas as pd

# --------------------------------------------------
# PATH SETUP (SAFE)
# --------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_CSV = os.path.join(
    BASE_DIR,
    "ml",
    "datasets",
    "raw",
    "Friday-WorkingHours-Afternoon-PortScan.csv",
)
OUT_DIR = os.path.join(BASE_DIR, "ml", "datasets", "processed")

WINDOW_SIZE = 10
FEATURE_COLS = ["packet_count", "packet_rate", "byte_rate"]
CLASS_NAMES = ["Benign", "PortScan"]


def pick_column(df: pd.DataFrame, possible_names: list[str]) -> pd.Series:
    for col in possible_names:
        if col in df.columns:
            return pd.to_numeric(df[col], errors="coerce").fillna(0.0)
    return pd.Series(0.0, index=df.index)


def label_to_int(label: object) -> int:
    text = str(label).strip().lower()
    if text == "benign":
        return 0
    if "portscan" in text:
        return 1
    return 1


def main() -> None:
    print("Looking for CSV at:", RAW_CSV)
    if not os.path.exists(RAW_CSV):
        raise FileNotFoundError(f"CSV file not found at: {RAW_CSV}")

    df = pd.read_csv(RAW_CSV)
    # Strip leading/trailing whitespace from CICIDS2017 column names
    df.columns = df.columns.str.strip()
    df = df.replace([np.inf, -np.inf], np.nan).fillna(0)

    fwd_pkts = pick_column(df, ["Total Fwd Packets", "Tot Fwd Pkts", "Fwd Packets"])
    bwd_pkts = pick_column(df, ["Total Backward Packets", "Tot Bwd Pkts", "Bwd Packets"])
    flow_pkts_rate = pick_column(df, ["Flow Packets/s", "Flow Pkts/s"])
    flow_bytes_rate = pick_column(df, ["Flow Bytes/s", "Flow Byts/s"])

    label_col = None
    for candidate in ["Label", "Attack", "Class"]:
        if candidate in df.columns:
            label_col = df[candidate]
            break
    if label_col is None:
        raise KeyError("Could not find Label column in dataset.")

    features = pd.DataFrame(
        {
            "packet_count": np.clip((fwd_pkts + bwd_pkts).to_numpy(dtype=np.float32), 0.0, None),
            "packet_rate": np.clip(flow_pkts_rate.to_numpy(dtype=np.float32), 0.0, None),
            "byte_rate": np.clip(flow_bytes_rate.to_numpy(dtype=np.float32), 0.0, None),
        }
    )
    labels = label_col.apply(label_to_int).to_numpy(dtype=np.int64)
    dest_ports = pick_column(df, ["Destination Port", "Dst Port"]).to_numpy(dtype=np.int64)

    # Vectorized sliding window construction for speed and memory efficiency
    feat_arr = features[FEATURE_COLS].to_numpy(dtype=np.float32)
    n_seq = len(feat_arr) - WINDOW_SIZE
    stride_0, stride_1 = feat_arr.strides
    X_seq = np.lib.stride_tricks.as_strided(
        feat_arr,
        shape=(n_seq, WINDOW_SIZE, len(FEATURE_COLS)),
        strides=(stride_0, stride_0, stride_1),
    ).copy()
    y_seq = labels[WINDOW_SIZE - 1 : WINDOW_SIZE - 1 + n_seq].copy()

    os.makedirs(OUT_DIR, exist_ok=True)
    np.save(os.path.join(OUT_DIR, "X_seq.npy"), X_seq)
    np.save(os.path.join(OUT_DIR, "y_seq.npy"), y_seq)

    # Extract real representative samples for API & dashboard testing
    benign_idx = np.where(y_seq == 0)[0]
    portscan_idx = np.where(y_seq == 1)[0]
    rng = np.random.default_rng(42)

    samples = []
    for label_id, label_name, pool in [
        (0, "Benign", benign_idx),
        (1, "PortScan", portscan_idx),
    ]:
        chosen = rng.choice(pool, size=min(8, len(pool)), replace=False)
        for rank, idx in enumerate(chosen, start=1):
            seq_raw = X_seq[idx].tolist()
            port_val = int(dest_ports[idx + WINDOW_SIZE - 1])
            samples.append(
                {
                    "id": f"{label_name.lower()}_{rank}",
                    "name": f"{label_name} Flow #{rank} (Port {port_val})",
                    "ground_truth": label_name,
                    "dest_port": port_val,
                    "sequence": [[round(float(v), 2) for v in row] for row in seq_raw],
                }
            )

    with open(os.path.join(OUT_DIR, "samples.json"), "w", encoding="utf-8") as f:
        json.dump(samples, f, indent=2)

    unique, counts = np.unique(y_seq, return_counts=True)
    print("Sequence dataset ready")
    print("X shape:", X_seq.shape)
    print("y shape:", y_seq.shape)
    print("Class counts:", dict(zip([CLASS_NAMES[int(u)] for u in unique], counts.tolist())))


if __name__ == "__main__":
    main()
