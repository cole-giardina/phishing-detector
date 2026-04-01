"""
FastAPI surface for the phishing analysis pipeline.

Flow: validate body → extract features (untrusted input handled locally) →
classify via pluggable detector. Errors from the LLM layer bubble as 502/500
with minimal detail to avoid leaking internals.
"""

from __future__ import annotations

import json
import logging
import os
from functools import lru_cache
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from pydantic import ValidationError

from detector import (
    ClaudePhishingDetector,
    OfflinePhishingDetector,
    PhishingClassifier,
)
from extractor import extract_features
from models import AnalyzeRequest, AnalyzeResponse

_log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
logging.basicConfig(level=getattr(logging, _log_level, logging.INFO))
logger = logging.getLogger(__name__)

app = FastAPI(
    title="Phishing feature analyzer",
    description="Extracts email features and classifies via Claude (swappable classifier).",
    version="0.1.0",
)


@lru_cache(maxsize=1)
def get_classifier() -> PhishingClassifier:
    # Dependency injection point: PHISHING_CLASSIFIER=offline avoids API keys (tests, local eval).
    mode = os.environ.get("PHISHING_CLASSIFIER", "claude").strip().lower()
    if mode == "offline":
        return OfflinePhishingDetector()
    return ClaudePhishingDetector(api_key=os.environ.get("ANTHROPIC_API_KEY"))


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(
    req: AnalyzeRequest,
    classifier: Annotated[PhishingClassifier, Depends(get_classifier)],
) -> AnalyzeResponse:
    try:
        features = extract_features(req.raw_email)
        detection = classifier.classify(features)
    except ValueError as e:
        # Missing API key or bad configuration
        raise HTTPException(status_code=503, detail=str(e)) from e
    except json.JSONDecodeError as e:
        logger.exception("Classifier returned non-JSON")
        raise HTTPException(
            status_code=502,
            detail="Classifier returned invalid JSON.",
        ) from e
    except ValidationError as e:
        logger.exception("Classifier JSON did not match schema")
        raise HTTPException(
            status_code=502,
            detail="Classifier output failed validation.",
        ) from e
    except Exception as e:
        # Anthropic API errors, network failures, validation errors from model output
        logger.exception("Analysis failed")
        raise HTTPException(
            status_code=502,
            detail="Classification failed. Check logs and API availability.",
        ) from e

    return AnalyzeResponse(features=features, detection=detection)
