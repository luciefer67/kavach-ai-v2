import os
import numpy as np
import torch
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
from ml.train_lstm import KavachELAI

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
X_PATH = os.path.join(BASE_DIR, "ml", "datasets", "processed", "X_seq.npy")
Y_PATH = os.path.join(BASE_DIR, "ml", "datasets", "processed", "y_seq.npy")
MODEL_PATH = os.path.join(BASE_DIR, "ml", "kavach_lstm_v2.pth")


def main() -> None:
    X = np.load(X_PATH)
    y = np.load(Y_PATH)

    checkpoint = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
    class_names = checkpoint.get("class_names", ["Benign", "PortScan"])
    mean = np.array(checkpoint["scaler_mean"], dtype=np.float32)
    std = np.array(checkpoint["scaler_std"], dtype=np.float32)

    model = KavachELAI(
        input_size=checkpoint.get("input_size", X.shape[2]),
        conv_channels=checkpoint.get("conv_channels", 32),
        hidden_size=checkpoint.get("hidden_size", 48),
        num_classes=checkpoint.get("num_classes", len(class_names)),
    )
    model.load_state_dict(checkpoint["model_state"])
    model.eval()

    rng = np.random.default_rng(7)
    idx = rng.choice(len(X), size=min(20000, len(X)), replace=False)
    X_eval = (np.log1p(np.clip(X[idx].astype(np.float32), 0.0, None)) - mean) / std
    y_eval = y[idx]

    with torch.no_grad():
        preds = model(torch.tensor(X_eval, dtype=torch.float32))
        y_pred = torch.argmax(preds, dim=1).numpy()

    print("Architecture:", checkpoint.get("architecture", "KavachELAI"))
    print("Accuracy:", round(float(accuracy_score(y_eval, y_pred)), 4))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_eval, y_pred))
    print("\nClassification Report:")
    print(classification_report(y_eval, y_pred, target_names=class_names))


if __name__ == "__main__":
    main()
