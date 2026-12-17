#!/usr/bin/env python3
"""Offline regression tests for usage-stats.py (parser/dedupe/sanity fixtures).

Run: python3 harness/tests/test_usage_stats.py
"""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "harness" / "scripts" / "usage-stats.py"


def main():
    r = subprocess.run([sys.executable, str(SCRIPT), "--self-test"],
                       capture_output=True, text=True)
    out = (r.stdout or r.stderr).strip()
    if out:
        print(out)
    if r.returncode != 0:
        sys.exit("usage-stats --self-test failed")
    print("usage-stats tests passed")


if __name__ == "__main__":
    main()
