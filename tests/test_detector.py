"""Tests for classifier JSON parsing and offline rules (no Anthropic network)."""

from __future__ import annotations

import json
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from detector import ClaudePhishingDetector, OfflinePhishingDetector, parse_detection_json
from models import ExtractedFeatures, LinkMismatch


def test_parse_detection_json_valid() -> None:
    raw = (
        '{"verdict":"safe","confidence":0.9,"signals":["x"],"explanation":"ok"}'
    )
    r = parse_detection_json(raw)
    assert r.verdict == "safe"
    assert r.confidence == 0.9


def test_parse_detection_json_strips_whitespace() -> None:
    raw = '\n  {"verdict":"suspicious","confidence":0.5,"signals":[],"explanation":"maybe"}\n  '
    r = parse_detection_json(raw)
    assert r.verdict == "suspicious"


def test_parse_detection_json_invalid_schema() -> None:
    raw = '{"verdict":"nope","confidence":2,"explanation":"bad"}'
    with pytest.raises(ValidationError):
        parse_detection_json(raw)


def test_parse_detection_json_malformed_json() -> None:
    with pytest.raises(json.JSONDecodeError):
        parse_detection_json("not json")


def test_offline_phishing_on_link_mismatch() -> None:
    clf = OfflinePhishingDetector()
    feats = ExtractedFeatures(
        link_mismatches=[
            LinkMismatch(
                anchor_text="paypal.com",
                href="https://evil.com",
                display_domain_guess="paypal.com",
                href_host="evil.com",
                note="test",
            )
        ]
    )
    out = clf.classify(feats)
    assert out.verdict == "phishing"


def test_claude_classify_uses_mocked_anthropic() -> None:
    detector = ClaudePhishingDetector.__new__(ClaudePhishingDetector)
    detector._model = "test-model"
    detector._max_tokens = 100
    detector._client = MagicMock()
    fake_json = (
        '{"verdict":"safe","confidence":0.8,"signals":[],"explanation":"fine"}'
    )
    block = MagicMock()
    block.type = "text"
    block.text = fake_json
    msg = MagicMock()
    msg.content = [block]
    detector._client.messages.create.return_value = msg

    feats = ExtractedFeatures(body_snippet="hi")
    out = ClaudePhishingDetector.classify(detector, feats)
    assert out.verdict == "safe"
    detector._client.messages.create.assert_called_once()
