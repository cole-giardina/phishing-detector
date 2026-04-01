# AI-assisted phishing detector (portfolio)

A small service that **extracts security-relevant features from email text** and **classifies** the message as phishing, suspicious, or safe using the **Anthropic Claude API**, with **explainable signals** rather than a bare label.

## Architecture

| Layer | Role |
|--------|------|
| **`extractor.py`** | Parses raw input (RFC 822 when possible), pulls URLs, urgency keywords, and **display vs. href** mismatches. Runs entirely locally — no model calls. |
| **`detector.py`** | Implements `PhishingClassifier`: builds a structured prompt from `ExtractedFeatures`, calls Claude, parses JSON into `DetectionResult`. Designed so a **non-LLM classifier** can implement the same protocol later. |
| **`main.py`** | FastAPI app: `POST /analyze` accepts raw email text, runs extract → classify, returns features + detection. |
| **`models.py`** | Pydantic models for request/response and internal feature/result shapes. |

Data flows **one way**: raw email → `ExtractedFeatures` → LLM (or future model). The prompt does **not** embed the full raw message, only the extracted JSON — reducing prompt-injection surface and keeping reasoning tied to auditable fields.

## Detection approach

1. **Structural parsing**: Prefer `email` stdlib parsing; fall back to heuristics for messy paste.
2. **URL and domain rollup**: Collect URLs and approximate registrable domains (heuristic, not a full public suffix list).
3. **Deception signals**: Compare domains mentioned in anchor text to link targets where detectable.
4. **Lexical pressure cues**: Match a small set of urgency phrases common in social engineering.
5. **LLM synthesis**: Claude maps these features to `verdict`, `confidence`, `signals[]`, and `explanation`, instructed to return **only JSON** (no markdown).

## Running locally

```bash
cd portfolio/phishing-detector
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export ANTHROPIC_API_KEY=your_key
uvicorn main:app --reload
```

Example:

```bash
curl -s -X POST http://127.0.0.1:8000/analyze \
  -H "Content-Type: application/json" \
  -d '{"raw_email":"From: alerts@bank.com\nSubject: Verify now\n\nClick https://evil.example/login"}' | jq
```

OpenAPI docs: `http://127.0.0.1:8000/docs`

## Known limitations

- **Domain extraction** uses a simple last-two-label heuristic; it is not Public Suffix List–accurate and can mis-bin multi-part TLDs (e.g. `co.uk`).
- **Link mismatch** detection depends on visible domain-like strings in anchor text; pure image links or obfuscated text are missed.
- **LLM variability**: Same features may get slightly different wording; confidence is model-estimated, not calibrated probability.
- **No delivery-chain signals**: SPF/DKIM/DMARC, attachment analysis, and sandboxing are out of scope for this text-only demo.
- **Training data bias**: The model may reflect generic web-mail patterns; it is **not** a substitute for enterprise email security products.

## License

Use freely for learning and portfolio use; add your own license if you redistribute.
