"""HTTP API tests with dependency overrides (no real Anthropic calls)."""

from __future__ import annotations

from typing import Any

import pytest
from fastapi.testclient import TestClient

from main import app, get_classifier
from models import DetectionResult, ExtractedFeatures


class _FixedClassifier:
    def classify(self, features: ExtractedFeatures) -> DetectionResult:
        _ = features
        return DetectionResult(
            verdict="safe",
            confidence=1.0,
            signals=["test"],
            explanation="stub",
        )


@pytest.fixture
def client() -> Any:
    get_classifier.cache_clear()
    app.dependency_overrides[get_classifier] = lambda: _FixedClassifier()
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()
    get_classifier.cache_clear()


def test_health_ok(client: TestClient) -> None:
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_analyze_returns_features_and_detection(client: TestClient) -> None:
    raw = "From: a@b.com\nSubject: Hi\n\nClick https://example.com/path\n"
    r = client.post("/analyze", json={"raw_email": raw})
    assert r.status_code == 200
    data = r.json()
    assert "features" in data and "detection" in data
    assert data["detection"]["verdict"] == "safe"
    assert data["detection"]["explanation"] == "stub"
    assert "example.com" in data["features"]["unique_registered_domains"]


def test_analyze_rejects_empty_body(client: TestClient) -> None:
    r = client.post("/analyze", json={"raw_email": ""})
    assert r.status_code == 422
