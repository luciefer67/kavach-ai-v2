"""Federated Learning (FedAvg) Edge Simulation for KavachELAI using Flower (flwr) concepts.

Demonstrates decentralized training across 3 edge mesh nodes without centralizing raw traffic
as proposed in arXiv:2504.16118 (ELAI).
"""

import copy
import os
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

from ml.train_lstm import KavachELAI, X_PATH, Y_PATH, scale_sequences


def train_local_node(global_state: dict, X_node: np.ndarray, y_node: np.ndarray, epochs: int = 2) -> dict:
    model = KavachELAI(input_size=3, conv_channels=32, hidden_size=48, num_classes=2)
    model.load_state_dict(copy.deepcopy(global_state))
    loader = DataLoader(
        TensorDataset(torch.tensor(X_node, dtype=torch.float32), torch.tensor(y_node, dtype=torch.long)),
        batch_size=64,
        shuffle=True,
    )
    opt = torch.optim.Adam(model.parameters(), lr=0.002)
    loss_fn = nn.CrossEntropyLoss()
    model.train()
    for _ in range(epochs):
        for xb, yb in loader:
            opt.zero_grad()
            loss_fn(model(xb), yb).backward()
            opt.step()
    return model.state_dict()


def fedavg(state_dicts: list[dict]) -> dict:
    avg_state = copy.deepcopy(state_dicts[0])
    for key in avg_state:
        for sd in state_dicts[1:]:
            avg_state[key] += sd[key]
        avg_state[key] = avg_state[key] / float(len(state_dicts))
    return avg_state


def main() -> None:
    if not (os.path.exists(X_PATH) and os.path.exists(Y_PATH)):
        raise FileNotFoundError("Run ml/preprocess.py first.")

    X = np.load(X_PATH)
    y = np.load(Y_PATH)
    rng = np.random.default_rng(42)
    idx = rng.choice(len(X), size=6000, replace=False)
    X_s, _, _ = scale_sequences(X[idx])
    y_s = y[idx]

    # Partition across 3 simulated edge mesh nodes
    splits_x = np.array_split(X_s, 3)
    splits_y = np.array_split(y_s, 3)

    global_model = KavachELAI(input_size=3, conv_channels=32, hidden_size=48, num_classes=2)
    global_state = global_model.state_dict()

    for rnd in range(1, 4):
        node_states = [
            train_local_node(global_state, splits_x[i], splits_y[i], epochs=2)
            for i in range(3)
        ]
        global_state = fedavg(node_states)
        global_model.load_state_dict(global_state)
        global_model.eval()
        with torch.no_grad():
            preds = torch.argmax(global_model(torch.tensor(X_s[:1000], dtype=torch.float32)), dim=1).numpy()
            acc = float((preds == y_s[:1000]).mean())
        print(f"Federated Round {rnd}/3 (3 Edge Nodes, FedAvg) | Global Accuracy: {acc * 100:.2f}%")


if __name__ == "__main__":
    main()
