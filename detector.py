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


SYSTEM_PROMPT = """You are an email security analyst. You receive structured JSON features extracted from an email (sender, subject snippets, URLs, urgency keyword hits, and link display/href mismatches). You do not receive the full raw message.

Your task:
1. Classify the message as exactly one of: "phishing", "suspicious", or "safe".
2. Assign confidence between 0 and 1 based on how strong the evidence is.
3. List concise "signals" — short bullet-style strings citing specific features (e.g. mismatched domains, urgency language, suspicious TLD patterns).
4. Provide a brief explanation tying signals to the verdict.

Respond with ONLY a single JSON object. No markdown fences, no prose before or after. The JSON must match this schema:
{"verdict":"phishing"|"suspicious"|"safe","confidence":0.0,"signals":["..."],"explanation":"..."}
"""


def _build_user_prompt(features: ExtractedFeatures) -> str:
    return (
        "Analyze the following extracted features and produce your JSON response.\n\n"
        f"{_features_payload(features)}"
    )


def _parse_detection_json(text: str) -> DetectionResult:
    # Model is instructed to emit raw JSON; trim defensively.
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
        model: str = "claude-sonnet-4-20250514",
        max_tokens: int = 1500,
    ) -> None:
        key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            raise ValueError(
                "ANTHROPIC_API_KEY is not set; export it or pass api_key= to ClaudePhishingDetector."
            )
        self._client = Anthropic(api_key=key)
        self._model = model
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
        return _parse_detection_json(raw)
