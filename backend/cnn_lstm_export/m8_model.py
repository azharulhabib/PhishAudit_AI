"""M8 frozen tokenizer and model class (Amendment 6 sections 3 and 4). Hashed before training; must not change."""
import numpy as np

VOCAB = 97          # 0 pad, 1 unknown char, 2..96 = printable ASCII 32..126 (id = ord(c) - 30)
MAXLEN_DEFAULT = 256


def tokenize(s, maxlen=MAXLEN_DEFAULT):
    """N(u) string -> uint8 ids, truncated to the first maxlen characters, right-padded with 0."""
    out = np.zeros(maxlen, dtype=np.uint8)
    for i, ch in enumerate(s[:maxlen]):
        o = ord(ch)
        out[i] = o - 30 if 32 <= o <= 126 else 1
    return out


def build_model():
    import torch
    from torch import nn

    class CharCnnLstm(nn.Module):
        def __init__(self):
            super().__init__()
            self.emb = nn.Embedding(VOCAB, 32, padding_idx=0)
            self.conv = nn.Conv1d(32, 128, kernel_size=5, padding=2)
            self.pool = nn.MaxPool1d(2)
            self.lstm = nn.LSTM(128, 64, num_layers=1, batch_first=True, bidirectional=True)
            self.fc = nn.Linear(128, 64)
            self.drop = nn.Dropout(0.3)
            self.out = nn.Linear(64, 1)

        def forward(self, x):                      # x: (B, L) long ids; no masking, no packing (D9)
            h = self.emb(x).transpose(1, 2)        # (B, 32, L)
            h = self.pool(torch.relu(self.conv(h)))  # (B, 128, L/2)
            h, _ = self.lstm(h.transpose(1, 2))    # (B, L/2, 128)
            h = h.max(dim=1).values                # max over time
            h = self.drop(torch.relu(self.fc(h)))
            return self.out(h).squeeze(-1)         # logit

    return CharCnnLstm()
