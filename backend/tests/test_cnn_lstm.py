import csv
import hashlib
import logging
import math
import shutil
import sys

import pytest

import cnn_lstm_engine
import main
import ml_engine
import serving_config as config
from database.models import AuditLog

EXPORT = config.BACKEND_DIR / "cnn_lstm_export"
CUTOFF = 0.8440940976142883


def _rows(name):
    with open(EXPORT / name, newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


@pytest.fixture(autouse=True)
def cnn_env(monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_SCORER", "cnn_lstm")
    monkeypatch.delenv("PHISHAUDIT_CNN_EXPORT_DIR", raising=False)
    monkeypatch.delenv("PHISHAUDIT_CNN_WEIGHTS_SHA256", raising=False)
    cnn_lstm_engine._state.update(attempted=False, model=None, sha256=None, error=None)
    yield
    cnn_lstm_engine._state.update(attempted=False, model=None, sha256=None, error=None)


def _ensure_loaded():
    if cnn_lstm_engine._state["model"] is None:
        assert ml_engine.load_model() is True


def test_config_constants():
    assert config.CNN_CUTOFF == CUTOFF
    assert config.CNN_EXPECTED_WEIGHTS_SHA256 == hashlib.sha256((EXPORT / "m8-cnnlstm-weights.pt").read_bytes()).hexdigest()
    assert config.cnn_threads() == 1


def test_threads_env(monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_CNN_THREADS", "2")
    assert config.cnn_threads() == 2
    monkeypatch.setenv("PHISHAUDIT_CNN_THREADS", "0")
    with pytest.raises(ValueError):
        config.cnn_threads()


def test_scorer_flag_rejects_unknown_value(monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_SCORER", "other")
    with pytest.raises(ValueError):
        config.scorer()


def test_fixture_parity_scores_and_verdicts():
    _ensure_loaded()
    rows = _rows("parity_fixture_frozen.csv")
    assert len(rows) == 50
    for row in rows:
        result = ml_engine.predict(row["url"])
        expected = float(row["score"])
        assert result["error"] is None
        assert abs(result["score"] - expected) <= 1e-5
        assert (result["status"] == "Phishing") == (expected >= CUTOFF)
        assert result["threshold"] == CUTOFF
        assert result["features"] == {}


def test_edge_cases_match_frozen_results():
    _ensure_loaded()
    rows = _rows("parity_edge.csv")
    assert len(rows) == 5
    for row in rows:
        result = ml_engine.predict(row["url"])
        if row["frozen_result"] == "Unknown":
            assert result["status"] == "Error" and result["error"]
            assert result["score"] == 0.0
        else:
            assert result["error"] is None
            assert abs(result["score"] - float(row["cnn_raw_score"])) <= 1e-5
            assert result["status"] == ("Phishing" if row["frozen_result"] == "phishing" else "Safe")


def test_empty_normalized_url_never_scores_the_padding_row():
    _ensure_loaded()
    for url in ("", "https://", "www.", "HTTP://WWW."):
        result = ml_engine.predict(url)
        assert result["status"] == "Error"
        assert result["score"] != pytest.approx(0.8150510191917419)


def test_url_is_passed_untouched():
    _ensure_loaded()
    seen = []
    original = cnn_lstm_engine._state["normalize"]
    cnn_lstm_engine._state["normalize"] = lambda u: (seen.append(u), original(u))[1]
    try:
        raw = "  https://example.invalid/é́  "
        ml_engine.predict(raw)
    finally:
        cnn_lstm_engine._state["normalize"] = original
    assert seen == [raw]


def test_only_first_256_characters_are_scored():
    _ensure_loaded()
    base = "https://example.invalid/" + "a" * 300
    one = ml_engine.predict(base)
    two = ml_engine.predict(base + "zzzz-different-tail")
    assert one["score"] == two["score"]


@pytest.mark.parametrize("target", ["m8-cnnlstm-weights.pt", "m8_model.py", "normalize.py"])
def test_altered_export_file_is_refused(monkeypatch, tmp_path, target):
    copy = tmp_path / "export"
    shutil.copytree(EXPORT, copy)
    path = copy / target
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0xFF
    path.write_bytes(bytes(data))
    monkeypatch.setenv("PHISHAUDIT_CNN_EXPORT_DIR", str(copy))
    assert ml_engine.load_model() is False
    info = ml_engine.model_info()
    assert info["model_loaded"] is False
    assert info["model_error"] == "CNN-LSTM export failed the integrity check."
    result = ml_engine.predict("https://example.invalid/")
    assert result["status"] == "Error" and result["error"] == "Model unavailable."


def test_configured_weights_hash_mismatch_is_refused(monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_CNN_WEIGHTS_SHA256", "0" * 64)
    assert ml_engine.load_model() is False
    assert ml_engine.model_info()["model_error"] == "CNN-LSTM export failed the integrity check."


def test_hash_refusal_never_imports_torch_or_loads(monkeypatch, tmp_path):
    copy = tmp_path / "export"
    shutil.copytree(EXPORT, copy)
    (copy / "normalize.py").write_bytes(b"x = 1\n")
    monkeypatch.setenv("PHISHAUDIT_CNN_EXPORT_DIR", str(copy))
    monkeypatch.setattr(cnn_lstm_engine, "_module_from_verified_source",
                        lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not execute")))
    assert cnn_lstm_engine.load_model() is False


def test_missing_export_is_refused(monkeypatch, tmp_path):
    monkeypatch.setenv("PHISHAUDIT_CNN_EXPORT_DIR", str(tmp_path / "missing"))
    assert ml_engine.load_model() is False


def test_non_finite_score_is_unknown(monkeypatch):
    _ensure_loaded()
    import torch

    class Nan:
        def __call__(self, batch):
            return torch.tensor([float("nan")])

    original = cnn_lstm_engine._state["model"]
    cnn_lstm_engine._state["model"] = Nan()
    try:
        result = ml_engine.predict("https://example.invalid/")
    finally:
        cnn_lstm_engine._state["model"] = original
    assert result["status"] == "Error" and result["error"] == "Prediction failed."


def test_exception_is_unknown_and_log_has_no_url(caplog):
    _ensure_loaded()
    secret = "https://example.invalid/?token=SECRET-TOKEN-123"
    original = cnn_lstm_engine._state["model"]

    def boom(batch):
        raise RuntimeError("boom " + secret)

    cnn_lstm_engine._state["model"] = boom
    try:
        with caplog.at_level(logging.DEBUG, logger="phishaudit"):
            result = ml_engine.predict(secret)
    finally:
        cnn_lstm_engine._state["model"] = original
    assert result["status"] == "Error"
    assert "SECRET-TOKEN-123" not in caplog.text


def test_endpoint_unknown_fails_closed_and_persists_nothing(client, session_factory, monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_CNN_WEIGHTS_SHA256", "0" * 64)
    assert ml_engine.load_model() is False
    body = client.post("/audit", json={"url": "https://example.invalid/?token=SECRET-TOKEN-123"}).json()
    assert body["status"] == "Unknown" and body["score"] is None
    assert body["recommendation"] == "unavailable" and body["db_id"] is None
    assert body["scorer"] == "cnn_lstm"
    db = session_factory()
    try:
        assert db.query(AuditLog).count() == 0
    finally:
        db.close()


def test_endpoint_empty_normalized_url_is_unknown(client, session_factory):
    _ensure_loaded()
    body = client.post("/audit", json={"url": "https://www."}).json()
    assert body["status"] == "Unknown" and body["score"] is None
    db = session_factory()
    try:
        assert db.query(AuditLog).count() == 0
    finally:
        db.close()


def test_endpoint_uses_single_cutoff_no_bypass_and_records_scorer(client, session_factory, monkeypatch):
    _ensure_loaded()
    phishing_edge = "http://münchen.example.invalid/путь/日本語?x=é́&e=\U0001F600"
    body = client.post("/audit", json={"url": phishing_edge}).json()
    assert body["status"] == "Phishing" and body["recommendation"] == "block"
    assert body["threshold_used"] == CUTOFF and body["scorer"] == "cnn_lstm" and body["source"] == "cnn_lstm"
    assert body["tier"] is None and body["combo_brand"] is None and body["keywords_found"] == []

    trusted = client.post("/audit", json={"url": "https://www.google.com/"}).json()
    assert trusted["source"] == "cnn_lstm" and trusted["score"] != 0.0 and trusted["db_id"] is not None
    assert trusted["status"] == "Safe"

    db = session_factory()
    try:
        logs = db.query(AuditLog).all()
        assert len(logs) == 2
        assert all(log.features_used == {"scorer": "cnn_lstm"} for log in logs)
    finally:
        db.close()


def test_status_is_phishing_at_exactly_the_cutoff(client, monkeypatch):
    monkeypatch.setattr(main, "predict", lambda url, model=None: {"status": "Safe", "score": CUTOFF, "threshold": CUTOFF,
                                                      "features": {}, "error": None})
    assert client.post("/audit", json={"url": "https://example.invalid/"}).json()["status"] == "Phishing"
    below = math.nextafter(CUTOFF, 0.0)
    monkeypatch.setattr(main, "predict", lambda url, model=None: {"status": "Safe", "score": below, "threshold": CUTOFF,
                                                      "features": {}, "error": None})
    assert client.post("/audit", json={"url": "https://example.invalid/"}).json()["status"] == "Safe"


def test_default_scorer_is_rf_and_does_not_import_torch(monkeypatch):
    import subprocess
    code = (
        "import os, sys\n"
        "os.environ.pop('PHISHAUDIT_SCORER', None)\n"
        "import ml_engine, serving_config\n"
        "assert serving_config.scorer() == 'rf'\n"
        "assert 'torch' not in sys.modules and 'cnn_lstm_engine' not in sys.modules\n"
        "info = ml_engine.model_info()\n"
        "assert info['scorer'] == 'rf' and info['serving_cutoff'] == 0.7411850967153485\n"
        "assert 'torch' not in sys.modules and 'cnn_lstm_engine' not in sys.modules\n"
    )
    done = subprocess.run([sys.executable, "-c", code], cwd=str(config.BACKEND_DIR), capture_output=True, text=True)
    assert done.returncode == 0, done.stderr


def test_default_rf_path_unchanged(client, monkeypatch):
    monkeypatch.delenv("PHISHAUDIT_SCORER", raising=False)
    monkeypatch.setattr(main, "predict", lambda url, model=None: {"status": "Safe", "score": 0.5, "threshold": 0.74,
                                                      "features": {"f": 1.0}, "error": None})
    body = client.post("/audit", json={"url": "http://zz-unlisted-example-host.test/page"}).json()
    assert body["scorer"] == "rf" and body["source"] == "ml_model" and body["tier"] is not None
    assert body["score"] == 0.5
    trusted = client.post("/audit", json={"url": "https://www.google.com/"}).json()
    assert trusted["source"] == "trusted_domain" and trusted["score"] == 0.0 and trusted["tier"] == 1
