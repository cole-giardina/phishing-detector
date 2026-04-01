# AI-assisted phishing detector (portfolio)

A small service that **extracts security-relevant features from email text** and **classifies** the message as phishing, suspicious, or safe using the **Anthropic Claude API** (or an **offline rule-based classifier**), with **explainable signals** rather than a bare label.

## Architecture

| Layer | Role |
|--------|------|
| **`extractor.py`** | Parses raw input (RFC 822 when possible), pulls URLs, urgency keywords, and **display vs. href** mismatches. Uses **tldextract** (PSL-backed) for registrable domains. Runs entirely locally — no model calls. |
| **`detector.py`** | `PhishingClassifier` protocol: **`ClaudePhishingDetector`** (Claude + JSON parse) or **`OfflinePhishingDetector`** (heuristics, no API). |
| **`main.py`** | FastAPI: `POST /analyze`, `GET /health`; classifier chosen via **`PHISHING_CLASSIFIER`**. |
| **`models.py`** | Pydantic models for request/response and internal feature/result shapes. |

Data flows **one way**: raw email → `ExtractedFeatures` → classifier. The Claude prompt does **not** embed the full raw message, only the extracted JSON — reducing prompt-injection surface and keeping reasoning tied to auditable fields.

## Detection approach

1. **Structural parsing**: Prefer `email` stdlib parsing; fall back to heuristics for messy paste.
2. **URL and domain rollup**: Collect URLs and registrable domains via the public suffix list (`tldextract`).
3. **Deception signals**: Compare domains mentioned in anchor text to link targets where detectable.
4. **Lexical pressure cues**: Match a small set of urgency phrases common in social engineering.
5. **Classification**: Claude maps features to `verdict`, `confidence`, `signals[]`, and `explanation` (JSON only), or the offline classifier applies fixed rules.

## Configuration

Copy [`.env.example`](.env.example) to `.env` and set variables as needed:

| Variable | Meaning |
|----------|---------|
| `ANTHROPIC_API_KEY` | Required when `PHISHING_CLASSIFIER=claude` (default). |
| `ANTHROPIC_MODEL` | Optional Claude model id (see Anthropic docs). |
| `PHISHING_CLASSIFIER` | `claude` (default) or `offline` (no API key; rule-based). |
| `LOG_LEVEL` | Optional: `DEBUG`, `INFO`, etc., for app logging. |

Request bodies: `raw_email` is capped at **256,000** characters.

## Running locally

```bash
cd phishing-detector
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=your_key
uvicorn main:app --reload
```

**Without** Anthropic (offline classifier):

```bash
export PHISHING_CLASSIFIER=offline
uvicorn main:app --reload
```

Example:

```bash
curl -s -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"raw_email":"From: alerts@bank.com\nSubject: Verify now\n\nClick https://evil.example/login"}' | jq
```

Health check (no classification):

```bash
curl -s http://127.0.0.1:8000/health
```

OpenAPI docs: `http://127.0.0.1:8000/docs`

## Docker

```bash
docker build -t phishing-detector .
docker run --rm -p 8000:8000 -e ANTHROPIC_API_KEY=your_key phishing-detector
```

For offline mode, pass `-e PHISHING_CLASSIFIER=offline` instead of the API key.

## Tests and CI

```bash
pip install -r requirements.txt -r requirements-dev.txt
ruff check .
pytest tests/ -v
```

GitHub Actions runs **ruff** and **pytest** on Python 3.11–3.13 (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Offline evaluation

[`scripts/evaluate.py`](scripts/evaluate.py) reads **JSONL** lines with `raw_email` and `label` (`phishing` \| `suspicious` \| `safe`), runs extraction + `OfflinePhishingDetector`, and prints accuracy:

```bash
printf '%s\n' '{"raw_email":"From: a@b.com\n\nHello","label":"safe"}' | python scripts/evaluate.py
```

## Known limitations

- **Link mismatch** detection depends on visible domain-like strings in anchor text; pure image links or obfuscated text are missed.
- **LLM variability** (Claude mode): Same features may get slightly different wording; confidence is model-estimated, not calibrated probability.
- **Offline classifier** is a coarse demo; it is not a substitute for trained models or vendor email security.
- **No delivery-chain signals**: SPF/DKIM/DMARC, attachment analysis, and sandboxing are out of scope for this text-only demo.
- **Training data bias** (Claude mode): The model may reflect generic web-mail patterns; it is **not** a substitute for enterprise email security products.

## License

Use freely for learning and portfolio use; add your own license if you redistribute.
