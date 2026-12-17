#!/usr/bin/env python3
"""Fail on broken intra-repo markdown links: every `](path)` target in a .md
file must exist (relative to the file). External URLs are ignored.

Run: python3 harness/scripts/check-links.py
"""
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
SKIP_DIRS = {".git", "__pycache__", "node_modules"}


CONSUMER_DIRS = ("data/", "notes/", "private-reports/", "public-reports/",
                 "archive/", "harness/local/", "harness/scripts/local/",
                 "harness/methods/local/")


def md_files():
    """Tracked markdown of the HARNESS DOCS only (git ls-files, consumer
    content excluded): an audit-target clone or report folders vendored in
    the repo must not produce noise. Falls back to a full walk (same scope)
    when not inside a git repo."""
    try:
        out = subprocess.run(["git", "-C", ROOT, "ls-files", "*.md"],
                             capture_output=True, text=True, check=True).stdout
        files = [os.path.join(ROOT, p) for p in out.splitlines()
                 if p.strip() and not p.startswith(CONSUMER_DIRS)]
        if files:
            return files
    except Exception:
        pass
    files = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        rel = os.path.relpath(dirpath, ROOT) + "/"
        if rel != "./" and rel.startswith(CONSUMER_DIRS):
            dirnames[:] = []
            continue
        for fn in filenames:
            if fn.endswith(".md"):
                files.append(os.path.join(dirpath, fn))
    return files


def main():
    bad = []
    for path in md_files():
        dirpath = os.path.dirname(path)
        with open(path, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                for m in LINK_RE.finditer(line):
                    tgt = m.group(1)
                    if tgt.startswith(("http://", "https://", "#", "mailto:")):
                        continue
                    tgt = tgt.split("#")[0]
                    if not tgt:
                        continue
                    if not os.path.exists(os.path.normpath(os.path.join(dirpath, tgt))):
                        bad.append(f"{os.path.relpath(path, ROOT)}:{i}: {tgt}")
    for b in bad:
        print("BROKEN", b)
    if bad:
        sys.exit(f"{len(bad)} broken markdown link(s)")
    print("all intra-repo markdown links resolve")


if __name__ == "__main__":
    main()
