import json
import os
import sys
import numpy as np
import torch
from ml.train_lstm import KavachLSTM

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "ml", "kavach_lstm_v2.pth")
SAMPLES_PATH = os.path.join(BASE_DIR, "ml", "datasets", "processed", "samples.json")


def load_model_bundle():
    checkpoint = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
    model = KavachLSTM(
        input_size=checkpoint.get("input_size", 3),
        hidden_size=checkpoint.get("hidden_size", 64),
        num_classes=checkpoint.get("num_classes", 2),
    )
    model.load_state_dict(checkpoint["model_state"])
    model.eval()
    return model, checkpoint


def predict(sequence):
    model, ckpt = load_model_bundle()
    mean = np.array(ckpt["scaler_mean"], dtype=np.float32)
    std = np.array(ckpt["scaler_std"], dtype=np.float32)
    class_names = ckpt.get("class_names", ["Benign", "PortScan"])

    arr = np.asarray(sequence, dtype=np.float32)
    arr_scaled = (np.log1p(np.clip(arr, 0.0, None)) - mean) / std
    with torch.no_grad():
        logits = model(torch.tensor(arr_scaled, dtype=torch.float32).unsqueeze(0))
        probs = torch.softmax(logits, dim=1)[0].numpy()
        idx = int(np.argmax(probs))

    return {
        "prediction": class_names[idx],
        "confidence": round(float(probs[idx]), 4),
        "probabilities": {name: round(float(probs[i]), 4) for i, name in enumerate(class_names)},
    }


if __name__ == "__main__":
    if len(sys.argv) > 1:
        seq = json.loads(sys.argv[1])
        print(json.dumps(predict(seq), indent=2))
    elif os.path.exists(SAMPLES_PATH):
        with open(SAMPLES_PATH, "r", encoding="utf-8") as f:
            samples = json.load(f)
        for sample in samples[:4]:
            result = predict(sample["sequence"])
            print(f"{sample['name']} | Ground Truth: {sample['ground_truth']} | Predicted: {result}")
    else:
        print("Run ml/preprocess.py and ml/train_lstm.py first.")
