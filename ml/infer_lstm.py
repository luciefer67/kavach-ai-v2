import torch
import numpy as np


def predict_sequence(model, seq, scaler_mean=None, scaler_std=None):
    """Run inference on a single [timesteps, features] sequence."""
    arr = np.asarray(seq, dtype=np.float32)
    if scaler_mean is not None and scaler_std is not None:
        arr = (np.log1p(np.clip(arr, 0.0, None)) - np.asarray(scaler_mean, dtype=np.float32)) / np.asarray(
            scaler_std, dtype=np.float32
        )
    model.eval()
    with torch.no_grad():
        tensor = torch.tensor(arr, dtype=torch.float32).unsqueeze(0)
        out = model(tensor)
        prob = torch.softmax(out, dim=1)
        cls = int(torch.argmax(prob, dim=1).item())
        return cls, float(prob[0][cls].item())
