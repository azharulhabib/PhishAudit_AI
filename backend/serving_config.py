"""Single source of truth for the served model and its model-stage cutoff.

The cutoff is the scheme-blind retrain's own 1% false-warning budget cutoff,
selected from validation scores only (research M2, Stage B). It is a validation
estimate, not a guarantee, and has not been tested on held-out data.
"""
import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
MODEL_VERSION = "scheme-blind-rf-v1"
MODEL_FILENAME = "scheme_blind_rf_v1.joblib"
EXPECTED_MODEL_SHA256 = "14b852f7390467fd34b447aa4eab77171a26018dbae5b686e514bc7c33a024c8"
SERVING_CUTOFF = 0.7411850967153485
EXPECTED_FEATURE_COUNT = 37


def model_path() -> Path:
    override = os.environ.get("PHISHAUDIT_MODEL_PATH")
    return Path(override) if override else BACKEND_DIR / "models" / MODEL_FILENAME


def expected_model_sha256() -> str:
    return os.environ.get("PHISHAUDIT_MODEL_SHA256", EXPECTED_MODEL_SHA256).strip().lower()


SCORER_ENV = "PHISHAUDIT_SCORER"
SCORER_RF = "rf"
SCORER_CNN_LSTM = "cnn_lstm"
CNN_THREADS_ENV = "PHISHAUDIT_CNN_THREADS"
CNN_MODEL_VERSION = "m8-cnnlstm-v1"
CNN_EXPORT_DIRNAME = "cnn_lstm_export"
CNN_WEIGHTS_FILENAME = "m8-cnnlstm-weights.pt"
CNN_MODEL_CODE_FILENAME = "m8_model.py"
CNN_NORMALIZE_FILENAME = "normalize.py"
CNN_MANIFEST_FILENAME = "MANIFEST.md"
CNN_EXPECTED_WEIGHTS_SHA256 = "8824508398220c2af3abde2e9ad9c1e43cdd3ddf6d08c313b235397b6fcf1ab8"
CNN_CUTOFF = 0.8440940976142883
CNN_MAX_LENGTH = 256


def scorer() -> str:
    value = os.environ.get(SCORER_ENV, SCORER_RF).strip().lower()
    if value not in (SCORER_RF, SCORER_CNN_LSTM):
        raise ValueError("%s must be '%s' or '%s'." % (SCORER_ENV, SCORER_RF, SCORER_CNN_LSTM))
    return value


ALLOWED_MODELS = (SCORER_RF, SCORER_CNN_LSTM)


def resolve_model(requested=None) -> str:
    if requested is None:
        return scorer()
    if requested not in ALLOWED_MODELS:
        raise ValueError("model must be '%s' or '%s'." % ALLOWED_MODELS)
    return requested


def cnn_threads() -> int:
    raw = os.environ.get(CNN_THREADS_ENV, "1").strip()
    try:
        threads = int(raw)
    except ValueError:
        raise ValueError("%s must be a positive integer." % CNN_THREADS_ENV) from None
    if threads < 1:
        raise ValueError("%s must be a positive integer." % CNN_THREADS_ENV)
    return threads


def cnn_export_dir() -> Path:
    override = os.environ.get("PHISHAUDIT_CNN_EXPORT_DIR")
    return Path(override) if override else BACKEND_DIR / CNN_EXPORT_DIRNAME


def cnn_expected_weights_sha256() -> str:
    return os.environ.get("PHISHAUDIT_CNN_WEIGHTS_SHA256", CNN_EXPECTED_WEIGHTS_SHA256).strip().lower()
