#!/usr/bin/env python3
"""watch-k8s-cve.py - watch the official Kubernetes CVE feed (kubernetes core).

Primary source: the official JSON Feed
https://k8s.io/docs/reference/issues-security/official-cve-feed/index.json
(one item per CVE, fields id / summary / date_published / status / url /
_kubernetes_io.issue_number). Fallback: GitHub issues API on
kubernetes/kubernetes with label official-cve-feed (CVE ids extracted from
the issue titles; one issue can cover several CVEs).

For every CVE not seen yet (state: data/watch-k8s-cve-state.json) a
`postmortem-cve-<id>` task (type watch) is enqueued. Golden rule: a public CVE
is NEVER submitted (too late) - the task is process-only (why did we miss it,
what changes in the next sweep). This script never creates findings nor
submissions.

Anti-spam baseline: CVEs published before the baseline date are recorded
without a postmortem on the first run (retro-postmortems of the whole history
would be noise). Override with --baseline YYYY-MM-DD or watchers.baseline_date.

Usage:
  python3 harness/scripts/watch-k8s-cve.py               # delta since last run
  python3 harness/scripts/watch-k8s-cve.py --dry-run     # print, no enqueue, no state write
  python3 harness/scripts/watch-k8s-cve.py --no-enqueue  # print + write state
  python3 harness/scripts/watch-k8s-cve.py --all         # re-evaluate all unseen CVEs
  python3 harness/scripts/watch-k8s-cve.py --baseline 2026-11-01

Config (harness.yaml, see config.example.yaml):
  watchers:
    k8s_cve_feed: true          # set false to disable this watcher
    baseline_date: 2026-12-09   # optional anti-spam baseline override

State: data/watch-k8s-cve-state.json (seen CVE ids, metadata cache, baseline).
"""

import argparse
import json
import re
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import data_envelope, load_config, repo_root  # noqa: E402

ROOT = repo_root()
SCRIPTS = ROOT / "harness" / "scripts"
STATE = ROOT / "data" / "watch-k8s-cve-state.json"

FEED = "https://k8s.io/docs/reference/issues-security/official-cve-feed/index.json"
ISSUES_API = ("https://api.github.com/repos/kubernetes/kubernetes/issues"
              "?labels=official-cve-feed&state=all&per_page=100")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
DEFAULT_BASELINE = "2026-12-09"

CFG = load_config()
WATCHERS = CFG.get("watchers") or {}


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "watch-k8s-cve"})
    return json.loads(urllib.request.urlopen(req, timeout=30).read())


def cves_from_feed():
    """Official feed (JSON Feed): one item per CVE, id field = the CVE."""
    out = {}
    for it in get(FEED).get("items", []):
        cve = (it.get("id") or "").strip()
        if not CVE_RE.fullmatch(cve):
            continue
        out[cve] = {
            "summary": it.get("summary") or "",
            "url": it.get("url") or "",
            "issue": (it.get("_kubernetes_io") or {}).get("issue_number"),
            "published_at": (it.get("date_published") or "")[:10],
            "status": it.get("status") or "",
        }
    return out


def cves_from_issues():
    """Fallback GitHub API: CVE ids extracted from the titles of the labeled
    issues (one issue can cover several CVEs)."""
    out = {}
    for iss in get(ISSUES_API):
        title = iss.get("title") or ""
        for cve in CVE_RE.findall(title):
            out.setdefault(cve, {
                "summary": title.split(":", 1)[-1].strip()[:200],
                "url": iss.get("html_url") or "",
                "issue": iss.get("number"),
                "published_at": (iss.get("created_at") or "")[:10],
                "status": "closed" if iss.get("state") == "closed" else iss.get("state", ""),
            })
    return out


def enqueue_postmortem(cve, meta, dry_run):
    """Process-only postmortem: never a finding, never a submission."""
    tid = "postmortem-" + cve.lower()
    prompt = (
        f"POSTMORTEM CVE kubernetes core - {cve}\n"
        + data_envelope("CVE", (
            f"{meta.get('summary') or '?'} "
            f"(published {meta.get('published_at') or '?'}, "
            f"status {meta.get('status') or '?'})\n"
            f"Issue: {meta.get('url') or '?'}"))
        + "\nOfficial feed: https://k8s.io/docs/reference/issues-security/official-cve-feed/\n\n"
        f"GOLDEN RULE: never submit a bug on a public CVE, it is too late. The "
        f"information is used ONLY to not miss the next bugs. Do NOT create a "
        f"finding, do NOT submit. Process-only task.\n\n"
        f"DOCUMENT IN THE TASK RESULT (postmortem in notes/audit-plans/ if the "
        f"case is instructive):\n"
        f"1) Sweep coverage: was the vulnerable component/package inside the "
        f"scope of a sweep already done (claims.py coverage / coverage maps)? "
        f"Was it read? Was there a dormant claim on it?\n"
        f"2) Why no finding: if partially seen, where did we stop (threshold, "
        f"prioritization, repro false negative, bug class invisible to the "
        f"scanner, post-fix version audited)?\n"
        f"3) Concrete process action (widen the next sweep to such package, add "
        f"a class, fix a routing, dedicated pass on such a target).\n"
    )
    if dry_run:
        print(f"      -> [dry-run] would enqueue: {tid}")
        return
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "queue.py"), "add", tid,
         "--type", "watch", "--titre",
         f"postmortem {cve} (kubernetes core): why did we miss it",
         "--prompt", prompt],
        capture_output=True, text=True, cwd=str(ROOT))
    out = (r.stdout + r.stderr)
    if r.returncode == 0:
        print(f"      -> postmortem task enqueued: {tid}")
    elif "already used" in out:
        print(f"      -> task {tid} already in queue, skip")
    else:
        print(f"      -> enqueue error {tid}: {out.strip()[:120]}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--all", action="store_true",
                    help="re-evaluate every unseen CVE (including pre-baseline)")
    ap.add_argument("--dry-run", action="store_true",
                    help="print without enqueueing nor writing state")
    ap.add_argument("--no-enqueue", action="store_true",
                    help="enqueue nothing (display only), still writes state")
    ap.add_argument("--baseline", default="",
                    help="ignore CVEs published before this date "
                         f"(default: watchers.baseline_date or {DEFAULT_BASELINE})")
    args = ap.parse_args()

    if WATCHERS.get("k8s_cve_feed") is False:
        print("watcher disabled via watchers.k8s_cve_feed: false", file=sys.stderr)
        return 0

    first_run = not STATE.exists()
    baseline = args.baseline or str(WATCHERS.get("baseline_date") or DEFAULT_BASELINE)
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    seen = set(state.get("cves", {}))
    meta_cache = state.get("meta", {})

    try:
        cves = cves_from_feed()
        source = "official k8s.io feed"
    except Exception as e:
        print(f"[warn] official feed unavailable ({e}) -> GitHub issues fallback",
              file=sys.stderr)
        try:
            cves = cves_from_issues()
            source = "GitHub issues API"
        except Exception as e2:
            print(f"[error] both sources failed: {e2}", file=sys.stderr)
            return 1
    print(f"source: {source} - {len(cves)} CVE(s) listed, {len(seen)} already seen")

    old = sorted(c for c in cves
                 if c not in seen and (cves[c].get("published_at") or "9999") < baseline)
    if old:
        print(f"  {len(old)} CVE(s) older than baseline {baseline}: "
              f"recorded without postmortem")
    new = sorted(c for c in cves
                 if c not in seen and (args.all or c not in old))
    if first_run and not args.all and not args.dry_run:
        print(f"  first run: baseline applied ({baseline})")
    for cve in new:
        meta_cache[cve] = cves[cve]
    if not new:
        print("no new CVE")
    else:
        print(f"\n=== {len(new)} new CVE(s) ===")
        for cve in new:
            m = cves[cve]
            print(f"  {cve} [{m.get('status') or '?'}] {m.get('published_at') or '?'} "
                  f"{(m.get('summary') or '')[:90]}")
            if not args.no_enqueue:
                enqueue_postmortem(cve, m, args.dry_run)

    if not args.dry_run:
        state = {"cves": {c: True for c in sorted(set(seen) | set(cves))},
                 "meta": meta_cache, "baseline": baseline,
                 "last_run": now_iso()}
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
