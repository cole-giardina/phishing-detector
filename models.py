"""
Pydantic models for API I/O and the internal feature → verdict pipeline.

Keeping schemas explicit makes it easier to swap the LLM for a classical
classifier later without changing the HTTP contract.
"""

from typing import Literal

from pydantic import BaseModel, Field


class AnalyzeRequest(BaseModel):
    """Inbound payload: raw email bytes-as-text from the client."""

    raw_email: str = Field(
        ...,
        min_length=1,
        max_length=256_000,
        description="Full or partial RFC 822–style message, or unstructured text.",
    )


class LinkMismatch(BaseModel):
    """
    A display URL or brand-like string in anchor text that does not align
    with the href host — a common phishing tactic (typosquatting, open redirects).
    """

    anchor_text: str
    href: str
    display_domain_guess: str | None
    href_host: str
    note: str


class ExtractedFeatures(BaseModel):
    """
    Structured signals produced before any model invocation.

    The detector should reason over these fields — not replay the entire
    raw message — to limit prompt injection surface and keep analysis auditable.
    """

    sender: str | None = None
    subject: str | None = None
    body_char_count: int = 0
    body_snippet: str = Field(
        default="",
        description="Truncated excerpt; full body is intentionally not passed to the LLM.",
    )
    urls: list[str] = Field(default_factory=list)
    unique_registered_domains: list[str] = Field(
        default_factory=list,
        description="Best-effort registrable domains from extracted URLs.",
    )
    urgency_keyword_hits: list[str] = Field(default_factory=list)
    link_mismatches: list[LinkMismatch] = Field(default_factory=list)
    parsing_notes: list[str] = Field(
        default_factory=list,
        description="Non-fatal issues (e.g. fallback parsing) for transparency.",
    )


Verdict = Literal["phishing", "suspicious", "safe"]


class DetectionResult(BaseModel):
    """Normalized output from the classifier layer (LLM or future replacement)."""

    verdict: Verdict
    confidence: float = Field(..., ge=0.0, le=1.0)
    signals: list[str] = Field(
        default_factory=list,
        description="Short, human-readable indicators supporting the verdict.",
    )
    explanation: str = Field(
        ...,
        description="Plain-language rationale grounded in the supplied features.",
    )


class AnalyzeResponse(BaseModel):
    """Response envelope for POST /analyze."""

    features: ExtractedFeatures
    detection: DetectionResult
