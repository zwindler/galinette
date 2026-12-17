#!/usr/bin/env python3
"""Data schema migrations (data/*.json, "version" field).

 Contract: each data/*.json file carries a "version" field (schema_version).
 This script applies version -> version+1 migrations. At this stage: no
 migration (initial version 1); the mechanism exists for backward compat.

 Usage: python3 harness/scripts/migrate.py [--dry-run]
"""
import argparse
import json
import os
import pathlib
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
FILES = ["data/queue.json", "data/claims.json", "data/export/findings.json", "data/harness-feedback.json"]
# Lockfile convention = the one each writer uses (queue: <file>.lock,
# others: <stem>.lock), so a migration never races a live write.
LOCKFILE = {
    "data/queue.json": "data/queue.json.lock",
    "data/claims.json": "data/claims.lock",
    "data/export/findings.json": "data/export/findings.lock",
    "data/harness-feedback.json": "data/harness-feedback.lock",
}
CURRENT = 1

MIGRATIONS = {}  # (from_version) -> function(data); e.g. {1: mig_1_to_2}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()
    dry = args.dry_run
    for rel in FILES:
        p = pathlib.Path(os.path.join(ROOT, rel))
        if not os.path.exists(p):
            continue
        with open(p) as f:
            data = json.load(f)
        v = data.get("version", 0)
        if v > CURRENT:
            print(f"{rel}: version {v} > known {CURRENT}: data from a newer harness, skipping", file=sys.stderr)
            continue
        migrated = False
        while v < CURRENT:
            mig = MIGRATIONS.get(v)
            if not mig:
                print(f"{rel}: no migration from {v} -> {v+1}, stopping", file=sys.stderr)
                break
            data = mig(data)
            data["version"] = v + 1
            v += 1
            migrated = True
        if not dry and migrated:
            import fcntl
            lockf = open(os.path.join(ROOT, LOCKFILE[rel]), "w")
            fcntl.flock(lockf, fcntl.LOCK_EX)
            tmp = p.with_suffix(p.suffix + ".tmp")
            with open(tmp, "w") as f:
                json.dump(data, f, indent=1, ensure_ascii=False)
                f.write("\n")
            tmp.replace(p)  # atomic
            fcntl.flock(lockf, fcntl.LOCK_UN)
            lockf.close()
        print(f"{rel}: version {data.get('version')} (dry-run={dry})")


if __name__ == "__main__":
    main()
