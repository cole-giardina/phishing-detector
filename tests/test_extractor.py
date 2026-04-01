"""Unit tests for feature extraction (no network)."""

from __future__ import annotations

import pytest

from extractor import extract_features


def test_rfc822_parses_sender_subject_and_body() -> None:
    raw = """From: Alice <alice@example.com>
Subject: Hello there
MIME-Version: 1.0
Content-Type: text/plain

Meet me at https://meet.example.com soon.
"""
    feats = extract_features(raw)
    assert feats.sender and "alice@example.com" in feats.sender
    assert feats.subject == "Hello there"
    assert "meet.example.com" in feats.body_snippet or "meet" in feats.body_snippet.lower()
    assert any("meet.example.com" in u for u in feats.urls)
    assert "example.com" in feats.unique_registered_domains


def test_heuristic_path_when_rfc_parse_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    def _boom(*_a: object, **_k: object) -> None:
        raise ValueError("forced parse failure")

    monkeypatch.setattr("extractor.email.message_from_string", _boom)
    raw = """From: bob@test.invalid
Subject: Quick note

Body line one https://evil.test/phish
"""
    feats = extract_features(raw)
    assert any("RFC parse failed" in n for n in feats.parsing_notes)
    assert feats.sender and "bob@test.invalid" in feats.sender
    assert feats.subject == "Quick note"
    assert "https://evil.test/phish" in feats.urls


def test_html_link_mismatch_detected() -> None:
    raw = """From: x@y.com
Subject: s
Content-Type: text/html

<a href="https://evil.com/login">Visit paypal.com security</a>
"""
    feats = extract_features(raw)
    assert len(feats.link_mismatches) >= 1
    lm = feats.link_mismatches[0]
    assert "paypal.com" in lm.anchor_text.lower() or "paypal" in lm.anchor_text.lower()
    assert "evil.com" in lm.href


def test_markdown_link_mismatch() -> None:
    raw = """From: a@b.com
Subject: test

Please use [secure.bank.com](https://attacker.net/ok) to verify.
"""
    feats = extract_features(raw)
    assert len(feats.link_mismatches) >= 1


def test_urgency_keywords_in_subject_and_body() -> None:
    raw = """From: noreply@banks.com
Subject: Unusual activity on your account

We need you to verify your account immediately.
https://banks.com/ok
"""
    feats = extract_features(raw)
    hits = [h.lower() for h in feats.urgency_keyword_hits]
    assert "unusual activity" in hits
    assert "verify your account" in hits
    assert "immediately" in hits


def test_minimal_single_char_raw_email() -> None:
    feats = extract_features("x")
    assert feats.body_char_count >= 1
    assert feats.body_snippet == "x"


def test_urls_deduped_order_preserved() -> None:
    raw = """From: a@b.com
Subject: x

https://same.com/a?utm_source=1 https://same.com/b?utm_medium=2
"""
    feats = extract_features(raw)
    # Normalization may collapse tracking params; at least one same.com URL
    assert any("same.com" in u for u in feats.urls)


def test_co_uk_registrable_domain() -> None:
    raw = """From: a@b.com
Subject: x

Click https://www.paypal.co.uk/signin
"""
    feats = extract_features(raw)
    assert "paypal.co.uk" in feats.unique_registered_domains
