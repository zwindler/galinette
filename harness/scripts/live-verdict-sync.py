#!/usr/bin/env python3
"""live-verdict-sync.py - apply live-repro verdicts to the findings/claims DBs.

Scans private-reports/*/repro/live/LIVE-VERDICT.md. The verdict is on the
first line: POSITIF (reproduced live) or NEGATIF (not reproduced live).

  POSITIF -> findings.py set <fid> status=contre_expertise
             + queue.py ce-add <fid> (counter-expertise task)
  NEGATIF -> findings.py set <fid> status=ferme final_status=informative
             + claims.py kill <claim> --revive default-change (-> dormant,
               re-swept if the default changes)

Idempotent: only findings still in status candidat/hold are touched - a more
advanced status means already handled (by a human or a previous run).

Usage:
  python3 harness/scripts/live-verdict-sync.py           # dry-run (default)
  python3 harness/scripts/live-verdict-sync.py --apply   # execute the changes
"""

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import repo_root  # noqa: E402

ROOT = repo_root()
SCRIPTS = ROOT / "harness" / "scripts"
VERDICT_RE = re.compile(r"\b(POSITIF|POSITIVE|NEGATIF|NEGATIVE)\b", re.I)
# claims.py validates --reason against its own DEATH_REASON list; when the
# preferred live-verdict reason is not accepted, fall back to the closest
# dormant reason and keep the live-verdict provenance in --detail.
KILL_REASON = "live-verdict-negatif"
KILL_REASON_FALLBACK = "config-dependent"


def run(args, capture=True):
    return subprocess.run(args, cwd=ROOT, capture_output=capture, text=True)


def show_json(script, cid):
    r = run([sys.executable, str(SCRIPTS / script), "show", cid])
    try:
        return json.loads(r.stdout)
    except Exception:
        return None


def parse_verdict(path):
    """Verdict = first line carrying POSITIF/NEGATIF (fallback: first 40 lines)."""
    lines = path.read_text(errors="replace").splitlines()
    for line in lines[:1]:
        m = VERDICT_RE.search(line)
        if m:
            return m.group(1).upper(), line.strip()
    for line in lines[:40]:
        if "verdict" in line.lower() or VERDICT_RE.search(line):
            m = VERDICT_RE.search(line)
            if m:
                return m.group(1).upper(), line.strip()
    return None, None


def kill_claim(claim_id, verdict_line, dry_run):
    """Kill the claim as dormant with revive_on=default-change. The preferred
    reason is live-verdict-negatif; claims.py only accepts reasons from its
    DEATH_REASON list, so fall back to config-dependent + detail."""
    base = [sys.executable, str(SCRIPTS / "claims.py"), "kill", claim_id,
            "--revive", "default-change"]
    if dry_run:
        print(f"      -> [dry-run] claims.py kill {claim_id} "
              f"--reason {KILL_REASON} --revive default-change")
        return
    r = run(base + ["--reason", KILL_REASON])
    if r.returncode == 0:
        print(f"      -> claim killed ({KILL_REASON}, dormant, revive default-change)")
        return
    out = (r.stdout + r.stderr)
    if "invalid reason" in out:
        r = run(base + ["--reason", KILL_REASON_FALLBACK,
                        "--detail", f"{KILL_REASON}: {verdict_line[:200]}"])
        if r.returncode == 0:
            print(f"      -> claim killed ({KILL_REASON_FALLBACK}, dormant, "
                  f"revive default-change; detail carries {KILL_REASON})")
            return
        out = (r.stdout + r.stderr)
    print(f"      -> kill error on {claim_id}: {out.strip()[:120]}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--apply", action="store_true",
                    help="execute the changes (default: dry-run)")
    args = ap.parse_args()
    dry_run = not args.apply

    done = 0
    for vd in sorted(ROOT.glob("private-reports/*/repro/live/LIVE-VERDICT.md")):
        slug = vd.parents[2].name  # private-reports/<slug>/repro/live
        verdict, line = parse_verdict(vd)
        if not verdict:
            print(f"? {slug}: no verdict found in {vd.name}")
            continue

        claim = show_json("claims.py", slug)
        fid = (claim or {}).get("finding_id") or slug
        f = show_json("findings.py", fid)
        if not f:
            print(f"? {slug}: no claim nor finding ({fid})")
            continue
        status = f.get("status")
        if status not in ("candidat", "hold"):
            print(f"- {fid}: status={status} already handled, skip")
            continue

        reserve = f"live-verdict ({slug}): {line[:400]}"
        if verdict.startswith("POSITIF"):
            print(f"+ {fid}: POSITIF -> contre_expertise + ce-add")
            if not dry_run:
                run([sys.executable, str(SCRIPTS / "findings.py"), "set", fid,
                     "status=contre_expertise", f"reserve={reserve}"])
                # findings.py set already auto-enqueues ce-<fid> on the
                # transition; the explicit ce-add is kept for clarity and is
                # idempotent when the task already exists.
                r = run([sys.executable, str(SCRIPTS / "queue.py"), "ce-add", fid,
                         "--if-active-ok"])
                out = (r.stdout + r.stderr).strip()
                if r.returncode != 0:
                    print(f"      -> ce-add error: {out[:120]}", file=sys.stderr)
        else:
            print(f"- {fid}: NEGATIF -> ferme/informative + claim dormant")
            if not dry_run:
                run([sys.executable, str(SCRIPTS / "findings.py"), "set", fid,
                     "status=ferme", "final_status=informative",
                     f"reserve={reserve}"])
                if claim:
                    kill_claim(slug, line, dry_run)
        done += 1
    print(f"{done} verdict(s) processed"
          f"{'' if not dry_run else ' (dry-run, --apply to execute)'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
