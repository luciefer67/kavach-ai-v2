"""Export trained KavachELAI (1D-CNN + LSTM + Attention) model to ONNX for Edge Runtime."""

import os
import numpy as np
import torch
import onnxruntime as ort
from ml.train_lstm import KavachELAI

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODEL_PATH = os.path.join(BASE_DIR, "ml", "kavach_lstm_v2.pth")
ONNX_PATH = os.path.join(BASE_DIR, "ml", "kavach_elai.onnx")


class KavachELAIOnnxWrapper(torch.nn.Module):
    def __init__(self, core: KavachELAI):
        super().__init__()
        self.core = core

    def forward(self, x: torch.Tensor):
        return self.core(x, return_attention=True)


def export_onnx() -> dict:
    ckpt = torch.load(MODEL_PATH, map_location="cpu", weights_only=False)
    core = KavachELAI(
        input_size=int(ckpt.get("input_size", 3)),
        conv_channels=int(ckpt.get("conv_channels", 32)),
        hidden_size=int(ckpt.get("hidden_size", 48)),
        num_classes=int(ckpt.get("num_classes", 2)),
    )
    core.load_state_dict(ckpt["model_state"])
    core.eval()

    wrapper = KavachELAIOnnxWrapper(core).eval()
    dummy = torch.randn(1, 10, int(ckpt.get("input_size", 3)), dtype=torch.float32)

    torch.onnx.export(
        wrapper,
        dummy,
        ONNX_PATH,
        export_params=True,
        opset_version=17,
        do_constant_folding=True,
        input_names=["sequence"],
        output_names=["logits", "attention_weights"],
        dynamic_axes={
            "sequence": {0: "batch", 1: "timesteps"},
            "logits": {0: "batch"},
            "attention_weights": {0: "batch", 1: "timesteps"},
        },
        dynamo=False,
    )

    # Verify with ONNX Runtime
    session = ort.InferenceSession(ONNX_PATH, providers=["CPUExecutionProvider"])
    ort_logits, ort_attn = session.run(None, {"sequence": dummy.numpy()})
    with torch.no_grad():
        pt_logits, pt_attn = wrapper(dummy)

    max_diff = float(np.max(np.abs(ort_logits - pt_logits.numpy())))
    size_kb = round(os.path.getsize(ONNX_PATH) / 1024.0, 1)
    print(f"Exported ONNX model to {ONNX_PATH} ({size_kb} KB) | Max PyTorch vs ORT diff: {max_diff:.6f}")
    return {"onnx_path": ONNX_PATH, "size_kb": size_kb, "max_diff": round(max_diff, 6)}


if __name__ == "__main__":
    export_onnx()
