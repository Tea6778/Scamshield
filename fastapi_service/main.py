"""
FastAPI backend service exposing POST /analyze for phishing & scam classification.
Run with: uvicorn main:app --host 0.0.0.0 --port 8000
"""

from pathlib import Path
from typing import Literal, Optional
import joblib
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

MODEL_PATH = Path(__file__).resolve().parent / "phishing_model.joblib"

app = FastAPI(
    title="SentinelMail Phishing Detection Service",
    version="1.0.0",
    description="Scores emails and messages against a model trained on naserabdullahalam/phishing-email-dataset.",
)

_model = None


def get_model():
    global _model
    if _model is None:
        if not MODEL_PATH.exists():
            raise HTTPException(
                status_code=503,
                detail="Trained model artifact phishing_model.joblib not found. Run train_model.py first.",
            )
        _model = joblib.load(MODEL_PATH)
    return _model


class AnalyzeRequest(BaseModel):
    email_text: str = Field(..., min_length=1, max_length=20000)
    subject: Optional[str] = Field(default="", max_length=300)
    sender: Optional[str] = Field(default="", max_length=256)
    urls: Optional[str] = Field(default="", max_length=2000)


class AnalyzeResponse(BaseModel):
    risk_score: int
    classification: Literal["legitimate", "suspicious", "phishing"]
    phishing_probability: float
    confidence: float


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_email(payload: AnalyzeRequest) -> AnalyzeResponse:
    model = get_model()
    combined = (
        f"Sender: {payload.sender or ''}\n"
        f"Subject: {payload.subject or ''}\n"
        f"URLs: {payload.urls or ''}\n"
        f"{payload.email_text}"
    )
    proba = model.predict_proba([combined])[0]
    phishing_prob = float(proba[1])
    risk_score = round(phishing_prob * 100)

    if phishing_prob >= 0.72:
        classification = "phishing"
    elif phishing_prob >= 0.35:
        classification = "suspicious"
    else:
        classification = "legitimate"

    return AnalyzeResponse(
        risk_score=risk_score,
        classification=classification,
        phishing_probability=round(phishing_prob, 4),
        confidence=round(max(phishing_prob, 1.0 - phishing_prob), 4),
    )


@app.get("/health")
def health():
    return {"status": "ok", "model_loaded": MODEL_PATH.exists()}
