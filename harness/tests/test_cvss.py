#!/usr/bin/env python3
"""Unit tests for the vendored CVSS 3.1 / 4.0 base-score calculators.

Expected 4.0 values are official FIRST reference results (cross-checked
against the RedHatProductSecurity cvss-v4-calculator data). Run:
    python3 harness/tests/test_cvss.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
from findings import cvss31_base, cvss40_base  # noqa: E402

CVSS31_VECTORS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.8),
]

CVSS40_VECTORS = [
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H", 10.0),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.3),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:H/SI:H/SA:H", 7.9),
    ("CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:L/SI:L/SA:N", 7.1),
    ("CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:P/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", 1.0),
    ("CVSS:4.0/AV:P/AC:H/AT:P/PR:H/UI:P/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N", 0.0),
]


def main():
    fails = 0
    for vec, exp in CVSS31_VECTORS + CVSS40_VECTORS:
        fn = cvss31_base if vec.startswith("CVSS:3.1") else cvss40_base
        got = fn(vec)
        ok = abs(got - exp) < 1e-9
        fails += 0 if ok else 1
        print(("OK  " if ok else "FAIL"), vec, "->", got, "(expected", exp, ")")
    # invalid metric values must raise ValueError (never KeyError/crash)
    for bad in ("CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"):
        fn = cvss31_base if bad.startswith("CVSS:3.1") else cvss40_base
        try:
            fn(bad)
            print("FAIL", bad, "-> no error"); fails += 1
        except ValueError:
            print("OK  ", bad, "-> ValueError")
    if fails:
        sys.exit(f"{fails} test(s) failed")
    print("all CVSS tests passed")


if __name__ == "__main__":
    main()
