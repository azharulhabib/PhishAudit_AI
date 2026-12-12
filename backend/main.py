import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Depends
from fastapi.middleware.cors import CORSMiddleware
from typing import Literal, Optional
from pydantic import BaseModel
from sqlalchemy.orm import Session
from urllib.parse import urlparse
from connection import SessionLocal, engine, get_db

from database.models import AuditLog, Base, ModelMetrics
import ml_engine
import serving_config
from ml_engine import predict
from domain_gate import classify_domain
from hvt_domains import detect_combo_squatting, detect_high_risk_keywords


logger = logging.getLogger("phishaudit")
startup_logger = logging.getLogger("uvicorn.error")

Base.metadata.create_all(bind=engine)


@asynccontextmanager
async def lifespan(app):
    if ml_engine.load_model():
        info = ml_engine.model_info()
        startup_logger.info("Model verified and loaded (sha256 %s, cutoff %r).", info["model_sha256"], info["serving_cutoff"])
    else:
        startup_logger.error(
            "MODEL UNAVAILABLE (%s). Audits that reach the model will return Unknown until this is fixed.",
            ml_engine.model_info()["model_error"],
        )
    yield


app = FastAPI(title="PhishAudit AI API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "chrome-extension://*"
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLAuditRequest(BaseModel):
    url: str
    model: Optional[Literal["rf", "cnn_lstm"]] = None

@app.get("/")
def home():
    return {
        "status": "online",
        "service": "PhishAudit AI API",
        "model": ml_engine.model_info()
    }

def audit_cnn_lstm(url: str, db: Session):
    cutoff = serving_config.CNN_CUTOFF
    scorer = serving_config.SCORER_CNN_LSTM
    try:
        result = predict(url, scorer)
    except Exception:
        result = {"status": "Error", "score": None, "error": "Prediction failed."}

    if result.get("error") or result.get("status") == "Error":
        logger.error("Prediction failed; returning Unknown (not persisted).")
        return {
            "url":            url,
            "status":         "Unknown",
            "score":          None,
            "db_id":          None,
            "recommendation": "unavailable",
            "tier":           None,
            "threshold_used": cutoff,
            "source":         scorer,
            "scorer":         scorer,
            "model":          scorer,
            "combo_brand":    None,
            "keywords_found": [],
            "closest_match":  None,
            "error":          result.get("error") or "Prediction failed."
        }

    status = "Phishing" if result["score"] >= cutoff else "Safe"
    display_score = round(result["score"], 4)

    audit_log = AuditLog(
        url=url,
        result=status,
        score=display_score,
        features_used={"scorer": scorer}
    )
    db.add(audit_log)
    db.commit()
    db.refresh(audit_log)

    return {
        "url":            url,
        "status":         status,
        "score":          display_score,
        "db_id":          audit_log.id,
        "recommendation": "block" if status == "Phishing" else "allow",
        "tier":           None,
        "threshold_used": cutoff,
        "source":         scorer,
        "scorer":         scorer,
        "model":          scorer,
        "combo_brand":    None,
        "keywords_found": [],
        "closest_match":  None,
        "error":          None
    }

@app.post("/audit")
async def audit_url(
    request: URLAuditRequest,
    db: Session = Depends(get_db)
):
    url      = request.url
    model    = serving_config.resolve_model(request.model)
    if model == serving_config.SCORER_CNN_LSTM:
        return audit_cnn_lstm(url, db)
    parsed   = urlparse(url)
    hostname = parsed.hostname or ""


    gate = classify_domain(hostname)

    if gate["bypass"]:
        return {
            "url":            url,
            "status":         "Safe",
            "score":          0.0,
            "db_id":          None,
            "recommendation": "allow",
            "tier":           1,
            "threshold_used": 1.0,
            "source":         "trusted_domain",
            "scorer":         serving_config.SCORER_RF,
            "model":          serving_config.SCORER_RF,
            "combo_brand":    None,
            "keywords_found": [],
            "closest_match":  gate["closest_match"],
            "error":          None
        }


    combo = detect_combo_squatting(hostname, url)

    if combo["detected"]:
        threshold = 0.25
        tier      = 4
        source    = "hvt_combo_squatting"
    else:
        threshold = gate["threshold"]
        tier      = gate["tier"]
        source    = "ml_model"


    keyword_result = detect_high_risk_keywords(url)

    if tier == 3 and keyword_result["detected"]:
        if keyword_result["count"] >= 3:
            threshold = 0.35
        elif keyword_result["count"] >= 1:
            threshold = 0.50
        source = "keyword_context"


    try:
        result = predict(url, serving_config.SCORER_RF)
    except Exception:
        result = {"status": "Error", "score": None, "error": "Prediction failed."}

    # Fail closed: a failed prediction must never be reported as Safe/allow.
    # It is not written to audit_logs (no Unknown handling without a schema
    # migration); the failure is logged server-side without the URL, which
    # can contain credentials or tokens.
    if result.get("error") or result.get("status") == "Error":
        logger.error("Prediction failed; returning Unknown (not persisted).")
        return {
            "url":            url,
            "status":         "Unknown",
            "score":          None,
            "db_id":          None,
            "recommendation": "unavailable",
            "tier":           tier,
            "threshold_used": threshold,
            "source":         source,
            "scorer":         serving_config.SCORER_RF,
            "model":          serving_config.SCORER_RF,
            "combo_brand":    combo.get("brand"),
            "keywords_found": keyword_result.get("keywords_found"),
            "closest_match":  gate.get("closest_match"),
            "error":          result.get("error") or "Prediction failed."
        }

    status = "Phishing" if result["score"] >= threshold else "Safe"
    display_score = round(result["score"], 4)


    audit_log = AuditLog(
        url=url,
        result=status,
        score=display_score,
        features_used={**result["features"], "scorer": serving_config.SCORER_RF}
    )
    db.add(audit_log)
    db.commit()
    db.refresh(audit_log)

    return {
        "url":            url,
        "status":         status,
        "score":          display_score,
        "db_id":          audit_log.id,
        "recommendation": "block" if status == "Phishing" else "allow",
        "tier":           tier,
        "threshold_used": threshold,
        "source":         source,
        "scorer":         serving_config.SCORER_RF,
        "model":          serving_config.SCORER_RF,
        "combo_brand":    combo.get("brand"),
        "keywords_found": keyword_result.get("keywords_found"),
        "closest_match":  gate.get("closest_match"),
        "error":          result.get("error")
    }

def _log_model(log):
    features = log.features_used
    if isinstance(features, dict):
        return features.get("scorer", serving_config.SCORER_RF)
    return serving_config.SCORER_RF


@app.get("/logs")
def get_logs(db: Session = Depends(get_db)):
    logs = db.query(AuditLog).order_by(
        AuditLog.timestamp.desc()
    ).limit(100).all()

    return {
        "logs": [
            {
                "id":        log.id,
                "url":       log.url,
                "result":    log.result,
                "score":     log.score,
                "model":     _log_model(log),
                "timestamp": log.timestamp.isoformat()
                             if log.timestamp else None
            }
            for log in logs
        ]
    }


# save_metrics.py evaluates the saved model on the full dataset (all rows,
# including the rows the model was trained on), so the stored values are
# in-sample and are not held-out results.
METRICS_CAVEAT = (
    "Stored metrics were computed on the full dataset including training "
    "rows; they are not held-out results."
)


@app.get("/metrics")
def get_metrics(db: Session = Depends(get_db)):
    latest = db.query(ModelMetrics).order_by(
        ModelMetrics.evaluated_at.desc()
    ).first()

    if not latest:
        return {
            "available":     False,
            "message":       "No model metrics recorded yet. Run the evaluation script to populate metrics.",
            "model_version": None,
            "accuracy":      None,
            "precision":     None,
            "recall":        None,
            "f1_score":      None,
            "roc_auc":       None,
        }

    return {
        "available":     True,
        "model_version": latest.model_version,
        # model_metrics has no accuracy column (M1 adds none), so accuracy is
        # reported as null rather than mislabelling precision as accuracy.
        "accuracy":      None,
        "precision":     latest.precision,
        "recall":        latest.recall,
        "f1_score":      latest.f1_score,
        "roc_auc":       latest.roc_auc,
        "source":        "database",
        "caveat":        METRICS_CAVEAT
    }