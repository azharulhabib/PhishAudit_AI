import sys

import pytest

import cnn_lstm_engine
import main
import ml_engine
import serving_config as config
from database.models import AuditLog

PLAIN_URL = "http://zz-unlisted-example-host.test/page"
TRUSTED_URL = "https://www.google.com/"
CNN_CUTOFF = config.CNN_CUTOFF


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    monkeypatch.delenv("PHISHAUDIT_SCORER", raising=False)
    monkeypatch.delenv("PHISHAUDIT_CNN_EXPORT_DIR", raising=False)
    monkeypatch.delenv("PHISHAUDIT_CNN_WEIGHTS_SHA256", raising=False)
    cnn_lstm_engine._state.update(attempted=False, model=None, sha256=None, error=None)
    yield
    cnn_lstm_engine._state.update(attempted=False, model=None, sha256=None, error=None)


@pytest.fixture()
def calls(monkeypatch):
    seen = []

    def fake(url, model=None):
        seen.append(config.resolve_model(model))
        score = 0.5 if seen[-1] == "rf" else 0.2
        return {"status": "Safe", "score": score, "threshold": 0.7, "features": {"f": 1.0}, "error": None}

    monkeypatch.setattr(main, "predict", fake)
    return seen


def _logs(session_factory):
    db = session_factory()
    try:
        return db.query(AuditLog).all()
    finally:
        db.close()


def test_default_model_is_rf_when_field_missing(client, calls):
    body = client.post("/audit", json={"url": PLAIN_URL}).json()
    assert calls == ["rf"]
    assert body["model"] == "rf" and body["scorer"] == "rf" and body["source"] == "ml_model"


def test_default_follows_env_flag_when_field_missing(client, calls, monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_SCORER", "cnn_lstm")
    body = client.post("/audit", json={"url": PLAIN_URL}).json()
    assert calls == ["cnn_lstm"]
    assert body["model"] == "cnn_lstm"


def test_explicit_rf_keeps_trusted_bypass_and_cascade(client, calls, monkeypatch):
    monkeypatch.setenv("PHISHAUDIT_SCORER", "cnn_lstm")
    trusted = client.post("/audit", json={"url": TRUSTED_URL, "model": "rf"}).json()
    assert trusted["model"] == "rf" and trusted["source"] == "trusted_domain" and trusted["score"] == 0.0
    assert calls == []
    plain = client.post("/audit", json={"url": PLAIN_URL, "model": "rf"}).json()
    assert plain["model"] == "rf" and plain["tier"] is not None and plain["source"] == "ml_model"
    assert calls == ["rf"]


def test_explicit_cnn_lstm_has_no_bypass_and_single_cutoff(client, calls):
    body = client.post("/audit", json={"url": TRUSTED_URL, "model": "cnn_lstm"}).json()
    assert calls == ["cnn_lstm"]
    assert body["model"] == "cnn_lstm" and body["source"] == "cnn_lstm"
    assert body["tier"] is None and body["threshold_used"] == CNN_CUTOFF
    assert body["score"] == 0.2 and body["status"] == "Safe"


@pytest.mark.parametrize("value", ["RF", "cnn", "xgboost", "", 1, None.__class__.__name__])
def test_invalid_model_is_rejected_without_fallback(client, session_factory, calls, value):
    response = client.post("/audit", json={"url": PLAIN_URL, "model": value})
    assert response.status_code == 422
    assert "model" in response.text
    assert calls == []
    assert _logs(session_factory) == []


def test_resolve_model_rejects_unknown_value():
    with pytest.raises(ValueError):
        config.resolve_model("other")


def test_cnn_unavailable_missing_export_returns_unknown(client, session_factory, monkeypatch, tmp_path):
    monkeypatch.setenv("PHISHAUDIT_CNN_EXPORT_DIR", str(tmp_path / "missing"))
    body = client.post("/audit", json={"url": PLAIN_URL, "model": "cnn_lstm"}).json()
    assert body["status"] == "Unknown" and body["score"] is None
    assert body["recommendation"] == "unavailable" and body["model"] == "cnn_lstm"
    assert body["error"] == "Model unavailable."
    assert _logs(session_factory) == []


def test_cnn_unavailable_torch_missing_returns_unknown(client, session_factory, monkeypatch):
    monkeypatch.setitem(sys.modules, "torch", None)
    body = client.post("/audit", json={"url": PLAIN_URL, "model": "cnn_lstm"}).json()
    assert body["status"] == "Unknown" and body["score"] is None
    assert body["recommendation"] == "unavailable" and body["db_id"] is None
    assert cnn_lstm_engine.model_info()["model_error"] == "CNN-LSTM model could not be loaded."
    assert _logs(session_factory) == []


def test_rf_request_does_not_load_cnn(client, monkeypatch):
    def must_not_load():
        raise AssertionError("CNN-LSTM must not load for an RF request")

    monkeypatch.setattr(cnn_lstm_engine, "load_model", must_not_load)
    monkeypatch.setattr(ml_engine, "_load_rf", lambda: False)
    body = client.post("/audit", json={"url": PLAIN_URL, "model": "rf"}).json()
    assert body["status"] == "Unknown" and body["model"] == "rf"


def test_logs_record_and_return_the_model(client, session_factory, calls):
    client.post("/audit", json={"url": PLAIN_URL, "model": "rf"})
    client.post("/audit", json={"url": PLAIN_URL, "model": "cnn_lstm"})
    rows = {log.id: log for log in _logs(session_factory)}
    assert rows[1].features_used["scorer"] == "rf" and rows[1].features_used["f"] == 1.0
    assert rows[2].features_used == {"scorer": "cnn_lstm"}
    models = {entry["id"]: entry["model"] for entry in client.get("/logs").json()["logs"]}
    assert models == {1: "rf", 2: "cnn_lstm"}


def test_old_rf_rows_without_scorer_read_as_rf(client, session_factory):
    db = session_factory()
    db.add(AuditLog(url=PLAIN_URL, result="Safe", score=0.1, features_used={"f": 1.0}))
    db.add(AuditLog(url=PLAIN_URL, result="Safe", score=0.1, features_used=None))
    db.commit()
    db.close()
    assert [entry["model"] for entry in client.get("/logs").json()["logs"]] == ["rf", "rf"]
