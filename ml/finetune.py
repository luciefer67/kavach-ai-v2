"""Fine-tune the saved KavachLSTM checkpoint for additional epochs at a lower learning rate."""

import os
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset
from ml.train_lstm import KavachLSTM, MODEL_PATH, X_PATH, Y_PATH, scale_sequences


def finetune(epochs: int = 3, lr: float = 5e-4, batch_size: int = 128) -> None:
    if not os.path.exists(MODEL_PATH):
        raise FileNotFoundError("Base checkpoint not found. Run ml/train_lstm.py first.")

    ckpt = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
    model = KavachLSTM(
        input_size=ckpt["input_size"],
        hidden_size=ckpt["hidden_size"],
        num_classes=ckpt["num_classes"],
    )
    model.load_state_dict(ckpt["model_state"])

    X = np.load(X_PATH)
    y = np.load(Y_PATH)
    rng = np.random.default_rng(123)
    idx = rng.choice(len(X), size=min(10000, len(X)), replace=False)

    mean = np.array(ckpt["scaler_mean"], dtype=np.float32)
    std = np.array(ckpt["scaler_std"], dtype=np.float32)
    X_scaled, _, _ = scale_sequences(X[idx], mean, std)
    y_sub = y[idx]

    loader = DataLoader(
        TensorDataset(torch.tensor(X_scaled, dtype=torch.float32), torch.tensor(y_sub, dtype=torch.long)),
        batch_size=batch_size,
        shuffle=True,
    )

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)
    criterion = nn.CrossEntropyLoss()

    for epoch in range(epochs):
        model.train()
        total_loss = 0.0
        for xb, yb in loader:
            xb, yb = xb.to(device), yb.to(device)
            optimizer.zero_grad()
            loss = criterion(model(xb), yb)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
        print(f"Fine-tune Epoch {epoch + 1}/{epochs} | Loss: {total_loss / len(loader):.4f}")

    ckpt["model_state"] = model.cpu().state_dict()
    torch.save(ckpt, MODEL_PATH)
    print("Fine-tuned checkpoint saved to:", MODEL_PATH)


if __name__ == "__main__":
    finetune()
