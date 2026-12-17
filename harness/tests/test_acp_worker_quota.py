#!/usr/bin/env python3
# author: deepseek créé 2026-12-20
"""Offline regression tests for acp-worker prompt-error classification.

Covers provider quota/429 responses (fallback + requeue) vs provider 5xx and
generic errors. Run: python3 harness/tests/test_acp_worker_quota.py
"""
import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "harness" / "scripts" / "acp-worker.py"


def load_worker():
    spec = importlib.util.spec_from_file_location("acp_worker_tested", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    w = load_worker()
    cases = [
        # OpenCode Go subscription limit (observed 2026-12)
        ({"code": -32603, "message": "Internal error: OpenCode Go 5 hour usage limit reached. Switch to a free model.",
          "data": {"errorName": "provider.go-limit", "status": 429, "retryAfterMs": 9554000}}, "quota"),
        ({"code": -32011, "message": "quota"}, "quota"),
        ({"message": "provider.quota", "data": {"errorName": "provider.quota"}}, "quota"),
        ({"message": "rate limit exceeded", "data": {"status": 429}}, "quota"),
        ({"message": "too many requests"}, "quota"),
        ({"message": "usage limit reached"}, "quota"),
        ({"message": "upstream failed", "data": {"errorName": "provider.internal"}}, "provider_unavailable"),
        ({"message": "bad gateway", "data": {"status": 503}}, "provider_unavailable"),
        ({"message": "authentication is unavailable"}, "provider_unavailable"),
        ({"code": -32603, "message": "unexpected failure"}, "error"),
        ("not-a-dict", "error"),
    ]
    for err, expected in cases:
        got = w.classify_prompt_error(err)
        if got != expected:
            sys.exit(f"FAIL: {err!r}: expected {expected}, got {got}")
    print("acp-worker quota classification tests passed")


if __name__ == "__main__":
    main()
