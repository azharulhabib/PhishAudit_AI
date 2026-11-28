import hashlib
import logging
import math
import re
import time
import types

import numpy as np

import serving_config as config

logger = logging.getLogger("phishaudit")

_state = {
    "attempted": False,
    "model": None,
    "sha256": None,
    "error": None,
    "load_seconds": None,
    "tokenize": None,
    "normalize": None,
    "torch": None,
}

_MANIFEST_ROW = re.compile(r"^\|\s*(\S+)\s*\|[^|]*\|\s*([0-9a-f]{64})\s*\|", re.MULTILINE)


def _reset():
    _state.update(attempted=True, model=None, sha256=None, error=None, load_seconds=None,
                  tokenize=None, normalize=None, torch=None)


def _refuse(message: str, detail: str = "") -> bool:
    _state.update(model=None, sha256=None, error=message, tokenize=None, normalize=None, torch=None)
    logger.error("CNN-LSTM model not loaded: %s %s", message, detail)
    return False


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _manifest_hashes(manifest_bytes: bytes) -> dict:
    return {name: digest for name, digest in _MANIFEST_ROW.findall(manifest_bytes.decode("utf-8"))}


def _module_from_verified_source(name: str, source: bytes, filename: str):
    module = types.ModuleType(name)
    module.__file__ = filename
    exec(compile(source, filename, "exec"), module.__dict__)
    return module


def load_model() -> bool:
    _reset()
    started = time.monotonic()
    export_dir = config.cnn_export_dir()
    try:
        manifest = _manifest_hashes((export_dir / config.CNN_MANIFEST_FILENAME).read_bytes())
        weights_bytes = (export_dir / config.CNN_WEIGHTS_FILENAME).read_bytes()
        model_code = (export_dir / config.CNN_MODEL_CODE_FILENAME).read_bytes()
        normalize_code = (export_dir / config.CNN_NORMALIZE_FILENAME).read_bytes()
    except (OSError, UnicodeDecodeError):
        return _refuse("CNN-LSTM export could not be read.", str(export_dir))

    actual = {
        config.CNN_WEIGHTS_FILENAME: _sha256_bytes(weights_bytes),
        config.CNN_MODEL_CODE_FILENAME: _sha256_bytes(model_code),
        config.CNN_NORMALIZE_FILENAME: _sha256_bytes(normalize_code),
    }
    for name, digest in actual.items():
        if manifest.get(name) != digest:
            return _refuse("CNN-LSTM export failed the integrity check.", "%s does not match the manifest." % name)
    if actual[config.CNN_WEIGHTS_FILENAME] != config.cnn_expected_weights_sha256():
        return _refuse("CNN-LSTM export failed the integrity check.", "weights hash differs from the configured hash.")

    try:
        import io
        import torch

        torch.set_num_threads(config.cnn_threads())
        m8 = _module_from_verified_source("m8_model_frozen", model_code, config.CNN_MODEL_CODE_FILENAME)
        norm = _module_from_verified_source("normalize_frozen", normalize_code, config.CNN_NORMALIZE_FILENAME)
        model = m8.build_model()
        state_dict = torch.load(io.BytesIO(weights_bytes), map_location="cpu", weights_only=True)
        model.load_state_dict(state_dict)
        model = model.to("cpu").float().eval()
    except Exception:
        return _refuse("CNN-LSTM model could not be loaded.")

    _state.update(model=model, sha256=actual[config.CNN_WEIGHTS_FILENAME], tokenize=m8.tokenize,
                  normalize=norm.N, torch=torch, load_seconds=time.monotonic() - started)
    logger.info("CNN-LSTM model loaded and verified (sha256 %s, cutoff %r).", _state["sha256"], config.CNN_CUTOFF)
    return True


def model_info() -> dict:
    return {
        "model_loaded":              _state["model"] is not None,
        "model_version":             config.CNN_MODEL_VERSION,
        "model_sha256":              _state["sha256"],
        "model_error":               _state["error"],
        "model_load_seconds":        _state["load_seconds"],
        "serving_cutoff":            config.CNN_CUTOFF,
        "normalizer":                "N(u): strip leading http(s):// and www.",
        "max_length":                config.CNN_MAX_LENGTH,
        "threads":                   config.cnn_threads(),
    }


def _error(message: str) -> dict:
    return {
        "status":    "Error",
        "score":     0.0,
        "threshold": config.CNN_CUTOFF,
        "features":  {},
        "error":     message
    }


def predict(url: str) -> dict:
    if not _state["attempted"]:
        load_model()
    model = _state["model"]
    if model is None:
        return _error("Model unavailable.")
    try:
        normalized = _state["normalize"](url)
        if normalized == "":
            return _error("Empty input after normalization.")
        tokens = _state["tokenize"](normalized, config.CNN_MAX_LENGTH)
        if tokens.shape != (config.CNN_MAX_LENGTH,):
            raise ValueError("unexpected token shape")
        torch = _state["torch"]
        batch = torch.from_numpy(np.ascontiguousarray(tokens)).unsqueeze(0).long()
        with torch.no_grad():
            score = float(torch.sigmoid(model(batch)).float().cpu().reshape(-1)[0].item())
        if not math.isfinite(score) or not 0.0 <= score <= 1.0:
            raise ValueError("score out of range")
        return {
            "status":    "Phishing" if score >= config.CNN_CUTOFF else "Safe",
            "score":     score,
            "threshold": config.CNN_CUTOFF,
            "features":  {},
            "error":     None
        }
    except Exception:
        logger.error("CNN-LSTM prediction failed.")
        return _error("Prediction failed.")
