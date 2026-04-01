"""
Phishing classification via structured prompts to Claude.

Design: `ClaudePhishingDetector` implements a small protocol so you can drop in
a sklearn/onnx model later that maps `ExtractedFeatures` → `DetectionResult`
without touching FastAPI routes.
"""

from __future__ import annotations

import json
import os
from typing import Protocol, runtime_checkable

from anthropic import Anthropic

from models import DetectionResult, ExtractedFeatures


@runtime_checkable
class PhishingClassifier(Protocol):
    """Future non-LLM classifiers should expose this shape."""

    def classify(self, features: ExtractedFeatures) -> DetectionResult: ...


def _features_payload(features: ExtractedFeatures) -> str:
    """
    Serialize extracted features for the model.

    We deliberately omit raw full-message replay; the JSON here is the trust
    boundary for prompt injection — only derived fields cross it.
    """
    return features.model_dump_json(indent=2)


SYSTEM_PROMPT = (
    "You are an email security analyst. You receive structured JSON features "
    "extracted from an email (sender, subject snippets, URLs, urgency keyword "
    "hits, and link display/href mismatches). You do not receive the full raw "
    "message.\n\n"
    "Your task:\n"
    '1. Classify the message as exactly one of: "phishing", "suspicious", or "safe".\n'
    "2. Assign confidence between 0 and 1 based on how strong the evidence is.\n"
    "3. List concise \"signals\" — short bullet-style strings citing specific "
    "features (e.g. mismatched domains, urgency language, suspicious TLD patterns).\n"
    "4. Provide a brief explanation tying signals to the verdict.\n\n"
    "Respond with ONLY a single JSON object. No markdown fences, no prose before "
    "or after. The JSON must match this schema:\n"
    '{"verdict":"phishing"|"suspicious"|"safe","confidence":0.0,'
    '"signals":["..."],"explanation":"..."}\n'
)


def _build_user_prompt(features: ExtractedFeatures) -> str:
    return (
        "Analyze the following extracted features and produce your JSON response.\n\n"
        f"{_features_payload(features)}"
    )


def parse_detection_json(text: str) -> DetectionResult:
    """Parse classifier JSON output (used by Claude path and tests)."""
    cleaned = text.strip()
    data = json.loads(cleaned)
    return DetectionResult.model_validate(data)


class ClaudePhishingDetector:
    """
    LLM-backed classifier. Swap for another implementation of
    `PhishingClassifier` to remove API dependency in tests or production.
    """

    def __init__(
        self,
        api_key: str | None = None,
        model: str | None = None,
        max_tokens: int = 1500,
    ) -> None:
        key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise ValueError(
                "ANTHROPIC_API_KEY is not set; export it or pass api_key= "
                "to ClaudePhishingDetector."
            )
        self._client = Anthropic(api_key=key)
        self._model = model or os.environ.get(
            "ANTHROPIC_MODEL",
            "claude-sonnet-4-20250514",
        )
        self._max_tokens = max_tokens

    def classify(self, features: ExtractedFeatures) -> DetectionResult:
        user_prompt = _build_user_prompt(features)
        # System prompt anchors format; user carries the feature JSON only.
        msg = self._client.messages.create(
            model=self._model,
            max_tokens=self._max_tokens,
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_prompt}],
        )
        # Anthropic returns a list of content blocks; concatenate text parts.
        text_parts: list[str] = []
        for block in msg.content:
            if block.type == "text":
                text_parts.append(block.text)
        raw = "".join(text_parts)
        return parse_detection_json(raw)


class OfflinePhishingDetector:
    """
    Rule-based classifier: no API keys, useful for CI and offline evaluation.
    Implements `PhishingClassifier`.
    """

    def classify(self, features: ExtractedFeatures) -> DetectionResult:
        signals: list[str] = []
        if features.link_mismatches:
            signals.append("Anchor text references a domain that differs from the link host.")
            return DetectionResult(
                verdict="phishing",
                confidence=0.88,
                signals=signals,
                explanation="Link display/target mismatch is a strong deception signal.",
            )
        if features.urgency_keyword_hits and features.unique_registered_domains:
            signals.append("Urgency language combined with outbound links.")
            return DetectionResult(
                verdict="suspicious",
                confidence=0.62,
                signals=signals,
                explanation="Pressure cues and links warrant manual review.",
            )
        if features.unique_registered_domains:
            return DetectionResult(
                verdict="suspicious",
                confidence=0.45,
                signals=[
                    "Message contains external URLs; verify sender and destination.",
                ],
                explanation=(
                    "URLs present without stronger deception signals; "
                    "treat as low-confidence risk."
                ),
            )
        return DetectionResult(
            verdict="safe",
            confidence=0.72,
            signals=[
                "No strong structural or lexical phishing signals in extracted features.",
            ],
            explanation=(
                "No link mismatches or urgency+URL combinations detected "
                "in the extracted features."
            ),
        )
