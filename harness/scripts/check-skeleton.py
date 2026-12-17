#!/usr/bin/env python3
"""check-skeleton.py - the ENGINE repo must ship empty consumer state.

galinette is the engine; a working instance lives in a private repo. A sync
from an instance back to the engine can carry real state (claims, findings,
queue, reports) that would disclose undisclosed vulnerabilities once the
engine is public. This check reads the tracked tree of a revision and fails
when consumer state is not the empty skeleton:

- data/: only the known state files and templates; each of the state JSON
  files holds empty top-level lists;
- data/programs/: only the shipped example profiles;
- private-reports/, public-reports/, notes/, archive/: only .gitkeep.

Used by CI and by the pre-push hook in engine mode
(`git config galinette.role engine`). Not meant for an instance.

Usage: check-skeleton.py [--rev REV]   (default HEAD)
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import repo_root  # noqa: E402

ROOT = repo_root()
STATE_DIRS = ("private-reports/", "public-reports/", "notes/", "archive/")
PROGRAM_EXAMPLES = {"data/programs/ghsa.yaml",
                    "data/programs/hackerone.example.yaml"}
STATE_JSON = {"data/queue.json", "data/claims.json", "data/export/findings.json",
              "data/harness-feedback.json"}
DATA_TEMPLATES = {"data/export/kanban.html", "data/usage/README.md"}


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rev", default="HEAD")
    a = ap.parse_args()
    ls = git("ls-tree", "-r", "--name-only", a.rev)
    if ls.returncode != 0:
        print(f"check-skeleton: cannot list {a.rev}: {ls.stderr.strip()[:200]}", file=sys.stderr)
        return 1
    problems = []
    for path in ls.stdout.splitlines():
        if path.startswith(STATE_DIRS):
            if Path(path).name != ".gitkeep":
                problems.append(f"{path}: consumer state in the engine tree")
            continue
        if not path.startswith("data/"):
            continue
        if path.startswith("data/programs/"):
            if path not in PROGRAM_EXAMPLES:
                problems.append(f"{path}: program profile beyond the shipped example")
            continue
        if path in STATE_JSON:
            raw = git("show", f"{a.rev}:{path}").stdout
            try:
                doc = json.loads(raw)
            except ValueError as e:
                problems.append(f"{path}: not valid JSON ({e})")
                continue
            if not isinstance(doc, dict):
                problems.append(f"{path}: expected a JSON object")
                continue
            for key, val in doc.items():
                if isinstance(val, list) and val:
                    problems.append(f"{path}: '{key}' holds {len(val)} entr(y/ies), expected []")
            continue
        if path not in DATA_TEMPLATES:
            problems.append(f"{path}: unexpected file under data/")
    if problems:
        print(f"check-skeleton: {a.rev} is not an empty engine skeleton:")
        for p in problems:
            print(f"  - {p}")
        return 1
    print(f"check-skeleton: {a.rev} OK (empty consumer state)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
