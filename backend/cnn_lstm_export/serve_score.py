import sys
from pathlib import Path

import numpy as np
import torch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from m8_model import build_model, tokenize
from normalize import N

CUTOFF = 0.8440940976142883
BATCH = 2048


def load(device="cpu"):
    model = build_model()
    model.load_state_dict(torch.load(HERE / "m8-cnnlstm-weights.pt", map_location="cpu", weights_only=True))
    return model.to(device).eval()


def score_urls(urls, model, device="cpu"):
    norm = [N(u) for u in urls]
    tok = torch.from_numpy(np.stack([tokenize(s) for s in norm]).astype(np.uint8))
    out = []
    with torch.no_grad():
        for i in range(0, len(tok), BATCH):
            out.append(torch.sigmoid(model(tok[i:i + BATCH, :256].to(device).long())).float().cpu())
    return torch.cat(out).numpy()
