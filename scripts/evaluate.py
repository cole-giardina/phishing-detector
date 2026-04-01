#!/usr/bin/env python3
"""
Offline evaluation: JSONL with `raw_email` and `label` (phishing|suspicious|safe).
Runs `extract_features` + `OfflinePhishingDetector` and prints simple accuracy.

Example:
  printf '%s\n' '{"raw_email":"From: a@b.com\\n\\nhttps://x.com","label":"safe"}' \\
    | python scripts/evaluate.py
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Project root on path when run as `python scripts/evaluate.py` from repo root
_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from detector import OfflinePhishingDetector
from extractor import extract_features


def main() -> None:
    p = argparse.ArgumentParser(description="Evaluate offline classifier on JSONL.")
    p.add_argument(
        "path",
        nargs="?",
        type=Path,
        help="JSONL file (default: stdin)",
    )
    args = p.parse_args()
    clf = OfflinePhishingDetector()
    lines = args.path.read_text().splitlines() if args.path else sys.stdin.read().splitlines()
    ok = 0
    n = 0
    for line in lines:
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        raw = row["raw_email"]
        label = row["label"]
        feats = extract_features(raw)
        pred = clf.classify(feats).verdict
        n += 1
        if pred == label:
            ok += 1
        else:
            print(f"mismatch: expected={label!r} got={pred!r}", file=sys.stderr)
    if n == 0:
        print("No samples.", file=sys.stderr)
        sys.exit(1)
    print(f"accuracy: {ok}/{n} ({100.0 * ok / n:.1f}%)")


if __name__ == "__main__":
    main()
