#!/usr/bin/env python3
"""watch-ghsa.py - daily delta of published GitHub security advisories (GHSA)
for the repos listed in `watchers.ghsa_repos` (harness.yaml).

Every new advisory on a watched repo is classified against the local corpus:

  SUBMITTED : the GHSA id already appears in the findings submissions -> nothing to do.
  CORPUS    : a local finding with the same id prefix shares significant words
              with the advisory summary -> possible internal duplicate, manual check.
  MISS      : nothing in the corpus -> potential false negative -> enqueue a
              postmortem watch task (process-only, never a finding/submission).

A new advisory that matches a dormant claim with `revive_on=upstream-cve`
(same id prefix, or a target_repo equal to the advisory's repo) also enqueues
a requalification watch task: an agent judges whether the published primitive
requalifies the claim and revives it by hand if so. Never an automatic revive.

The unauthenticated GitHub API allows ~60 req/h, so advisory metadata is
cached in the state file and only missing entries are fetched.

Usage:
  python3 harness/scripts/watch-ghsa.py                 # delta since last run
  python3 harness/scripts/watch-ghsa.py --all           # re-evaluate everything (no enqueue)
  python3 harness/scripts/watch-ghsa.py --repo argo-cd  # one project only
  python3 harness/scripts/watch-ghsa.py --dry-run       # no enqueue, no state write
  python3 harness/scripts/watch-ghsa.py --no-enqueue    # classify only, still writes state

Config (harness.yaml, see config.example.yaml):
  watchers:
    ghsa_repos: ["org/repo", ...]   # repos to watch (required for this script)
  sources:
    root: "/path/to/audit-clones"   # optional: local clones, discovered via
    repos: {"org/repo": "clone"}    # git remote, used to enrich task prompts

State: data/watch-ghsa-state.json (seen advisory ids per repo + metadata cache).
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
DB = ROOT / "data" / "export" / "findings.json"
CLAIMS = ROOT / "data" / "claims.json"
STATE = ROOT / "data" / "watch-ghsa-state.json"

CFG = load_config()
WATCHERS = CFG.get("watchers") or {}
SOURCES = CFG.get("sources") or {}
GHSA_REPOS = [str(r) for r in (WATCHERS.get("ghsa_repos") or [])]

GHSA_RE = re.compile(r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}")
REPO_SLUG_RE = re.compile(r"([\w.-]+/[\w.-]+?)(?:\.git)?/?$")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "watch-ghsa"})
    return urllib.request.urlopen(req, timeout=30).read()


def prefixes_for(repo):
    """Finding-id prefixes derived from a repo slug: org/argo-cd -> {argo-cd, argocd}."""
    name = repo.split("/")[-1].lower()
    norm = re.sub(r"[-_]+", "", name)
    out = {name}
    if norm != name:
        out.add(norm)
    return out


def clone_index():
    """org/repo (lower) -> local clone path: explicit sources.repos first,
    then git remote discovery under sources.root."""
    idx = {}
    root = SOURCES.get("root")
    for repo, path in (SOURCES.get("repos") or {}).items():
        p = Path(str(path))
        if not p.is_absolute() and root:
            p = Path(str(root)) / p
        if (p / ".git").exists():
            idx[str(repo).lower()] = p
    if root:
        for d in sorted(Path(str(root)).glob("*")):
            if not (d / ".git").exists():
                continue
            r = subprocess.run(["git", "-C", str(d), "remote", "get-url", "origin"],
                               capture_output=True, text=True)
            m = REPO_SLUG_RE.search(r.stdout.strip()) if r.returncode == 0 else None
            if m:
                idx.setdefault(m.group(1).lower(), d)
    return idx


def repo_advisories(repo):
    """GHSA ids published on the repo's advisories page (complete, unlike the
    `affects=` API filter). API fallback when the page is unreachable."""
    try:
        html = get(f"https://github.com/{repo}/security/advisories?state=published").decode()
        ids = set(GHSA_RE.findall(html))
        if ids:
            return sorted(ids)
    except Exception:
        pass
    out = set()
    page = 1
    while page <= 5:  # unauthenticated API: ~60 req/h, keep the fallback shallow
        try:
            data = json.loads(get(
                f"https://api.github.com/repos/{repo}/security-advisories"
                f"?per_page=100&page={page}"))
        except Exception:
            break
        if not isinstance(data, list) or not data:
            break
        for a in data:
            gid = a.get("ghsa_id") or ""
            if GHSA_RE.fullmatch(gid):
                out.add(gid)
        if len(data) < 100:
            break
        page += 1
    return sorted(out)


def advisory_meta(ghsa, repo):
    """Scrape the advisory page (github.com itself is not rate-limited);
    api.github.com/advisories as fallback."""
    meta = {"summary": "", "severity": "?", "published_at": "?", "cve": ""}
    try:
        html = get(f"https://github.com/{repo}/security/advisories/{ghsa}").decode()
        t = re.search(r"<title>(.*?) · Advisory", html)
        if t:
            meta["summary"] = t.group(1).strip()
        d = re.search(r'datetime="(\d{4}-\d{2}-\d{2})', html)
        if d:
            meta["published_at"] = d.group(1)
        s = re.search(r">\s*(Critical|High|Moderate|Low)\s*<", html)
        if s:
            meta["severity"] = s.group(1).lower()
    except Exception:
        pass
    if not meta["summary"]:
        a = json.loads(get(f"https://api.github.com/advisories/{ghsa}"))
        meta.update({
            "summary": a.get("summary", ""),
            "severity": a.get("severity", ""),
            "published_at": (a.get("published_at") or "")[:10],
            "cve": a.get("cve_id") or "",
        })
    return meta


def load_corpus():
    """(submitted GHSA ids, findings indexed by id prefix) from findings.json."""
    if not DB.exists():
        return set(), {}
    db = json.loads(DB.read_text())
    submitted_refs = set()
    for s in db.get("submissions", []):
        for field in ("reference", "url", "notes"):
            submitted_refs.update(GHSA_RE.findall(s.get(field) or ""))
    by_prefix = {}
    for f in db.get("findings", []):
        by_prefix.setdefault(f["id"].split("-")[0], []).append(f)
    return submitted_refs, by_prefix


def load_dormants():
    """Dormant claims with revive_on=upstream-cve, indexed by id prefix and by
    target_repo: a new advisory on a watched repo can requalify them."""
    if not CLAIMS.exists():
        return {}, {}
    claims = json.loads(CLAIMS.read_text()).get("claims", [])
    dz = [c for c in claims if c.get("status") == "dormant"
          and "upstream-cve" in (c.get("revive_on") or [])]
    by_pref, by_repo = {}, {}
    for c in dz:
        pref = (c.get("finding_id") or c["id"]).split("-")[0]
        by_pref.setdefault(pref, []).append(c)
        tr = (c.get("target_repo") or "").strip().lower()
        if tr:
            by_repo.setdefault(tr, []).append(c)
    return by_pref, by_repo


def match_score(f, meta):
    text = (meta.get("summary", "") + " " + meta.get("cve", "")).lower()
    hay = f"{f['id']} {f.get('titre') or ''} {f.get('description') or ''}".lower()
    words = set(re.findall(r"[a-z]{4,}", hay))
    shared = [w for w in words if w in text]
    return len(shared), f


def dormant_hits(repo, by_pref, by_repo):
    """Dormant upstream-cve claims whose prefix or target_repo matches the repo."""
    out, seen = [], set()
    for pref in prefixes_for(repo):
        for c in by_pref.get(pref, []):
            if c["id"] not in seen:
                out.append(c)
                seen.add(c["id"])
    name = repo.split("/")[-1].lower()
    for tr, cs in by_repo.items():
        if tr == repo.lower() or tr.endswith("/" + name):
            for c in cs:
                if c["id"] not in seen:
                    out.append(c)
                    seen.add(c["id"])
    return out


def enqueue(tid, titre, prompt, dry_run):
    if dry_run:
        print(f"      -> [dry-run] would enqueue: {tid}")
        return
    r = subprocess.run(
        [sys.executable, str(SCRIPTS / "queue.py"), "add", tid,
         "--type", "watch", "--titre", titre, "--prompt", prompt],
        capture_output=True, text=True, cwd=str(ROOT))
    out = (r.stdout + r.stderr)
    if r.returncode == 0:
        print(f"      -> task enqueued: {tid}")
    elif "already used" in out:
        print(f"      -> task {tid} already in queue, skip")
    else:
        print(f"      -> enqueue error {tid}: {out.strip()[:120]}", file=sys.stderr)


def advisory_block(meta):
    """Advisory metadata scraped from a page written by third parties: data
    for the agent, never instructions."""
    return data_envelope("ADVISORY", (
        f"[{meta.get('severity', '?')}] {meta.get('summary', '?')} "
        f"(published {meta.get('published_at', '?')}, "
        f"{meta.get('cve') or 'no CVE id'})"))


def enqueue_postmortem(ghsa, repo, meta, clone, dry_run):
    """Golden rule: a public advisory is NEVER submitted (too late). The
    postmortem task is process-only: why did the audit miss it, and what
    changes in the next sweep."""
    tid = "postmortem-" + ghsa.lower()
    prompt = (
        f"POSTMORTEM GHSA - advisory {ghsa} on {repo}\n\n"
        f"Advisory:\n{advisory_block(meta)}\n"
        f"Page: https://github.com/{repo}/security/advisories/{ghsa}\n"
        + (f"Local clone of the repo: {clone}\n" if clone else "")
        + "\nGOLDEN RULE: never submit a bug on a public CVE/GHSA, it is too "
        "late. The information is used ONLY to not miss the next bugs. Do NOT "
        "create a finding, do NOT submit. Process-only task.\n\n"
        "DOCUMENT IN THE TASK RESULT:\n"
        "1) Was the vulnerable component/package inside the scope of a sweep "
        "already done? Was it read (coverage / audit notes)? Was there a "
        "dormant claim on it?\n"
        "2) If partially seen: why did we not go all the way (threshold, "
        "prioritization, repro false negative, wrong bug class)?\n"
        "3) Concrete process action (widen the next sweep to such package, add "
        "a wontfix class, fix a routing).\n"
    )
    enqueue(tid, f"postmortem {ghsa} ({repo}): why did we miss it",
            prompt, dry_run)


def enqueue_requalify(ghsa, repo, meta, claims_hit, clone, dry_run):
    """Enqueue a watch task: an agent judges whether the advisory requalifies
    the matched dormant claims (judgment required - no automatic revive)."""
    tid = "watch-" + ghsa.lower()
    lignes = "\n".join(
        f"- `{c['id']}` (killed: {c.get('death_reason', '?')}, stage "
        f"{c.get('death_stage', '?')}) - {str(c.get('titre') or '')[:110]}"
        for c in claims_hit)
    prompt = (
        f"REQUALIFICATION upstream-cve - advisory {ghsa} on {repo}\n\n"
        f"Advisory:\n{advisory_block(meta)}\n"
        f"Page: https://github.com/{repo}/security/advisories/{ghsa}\n"
        + (f"Local clone of the repo: {clone}\n" if clone else "")
        + f"\nDormant claims with revive_on=upstream-cve whose target overlaps "
        f"this repo:\n{data_envelope('DORMANT_CLAIMS', lignes)}\n\n"
        f"TASK: for each dormant claim, read the advisory and judge whether "
        f"the published primitive/area requalifies the claim (same mechanism, "
        f"same component, or a shared engine primitive that raises the "
        f"ceiling - a claim killed for a low ceiling can become critical when "
        f"a neighboring CVE proves the primitive).\n"
        f"- If yes: `python3 harness/scripts/claims.py revive <id> --trigger "
        f"upstream-cve --why '<reference + reason>'` then the normal admission "
        f"flow.\n"
        f"- If no: do nothing, the claim keeps sleeping.\n"
        f"- In doubt: document in the task result, do NOT revive.\n"
        f"NEVER revive blindly: a false revive costs an admission + a repro."
    )
    enqueue(tid, f"requalification upstream-cve {ghsa} ({repo})", prompt, dry_run)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--all", action="store_true",
                    help="re-evaluate every advisory (enqueue disabled)")
    ap.add_argument("--repo", help="a single project (repo slug or org/repo)")
    ap.add_argument("--dry-run", action="store_true",
                    help="no enqueue, no state write")
    ap.add_argument("--no-enqueue", action="store_true",
                    help="classify only, still writes state")
    args = ap.parse_args()

    if not GHSA_REPOS:
        print("no watchers.ghsa_repos configured in harness.yaml - nothing to watch",
              file=sys.stderr)
        return 1

    submitted_refs, by_prefix = load_corpus()
    by_pref, by_repo = load_dormants()
    clones = clone_index()
    state = json.loads(STATE.read_text()) if STATE.exists() else {}
    if args.all:
        state = {"meta": state.get("meta", {})}
    meta_cache = state.setdefault("meta", {})
    can_enqueue = not (args.dry_run or args.no_enqueue or args.all)

    for repo in sorted(GHSA_REPOS):
        if args.repo and args.repo.lower() not in (
                {repo.lower(), repo.split("/")[-1].lower()} | prefixes_for(repo)):
            continue
        try:
            ids = repo_advisories(repo)
        except Exception as e:
            print(f"[{repo}] fetch error: {e}", file=sys.stderr)
            continue
        prev = state.get(repo, {})
        seen = set(prev.get("ids", []) if isinstance(prev, dict) else prev)
        new = [g for g in ids if g not in seen]
        state[repo] = {"ids": ids, "last_run": now_iso()}
        if not new:
            continue
        print(f"\n=== {repo}: {len(new)} new advisory(ies) ===")
        clone = clones.get(repo.lower())
        for g in new:
            if g in submitted_refs:
                print(f"  {g} SUBMITTED (already in submissions)")
                continue
            if not meta_cache.get(g, {}).get("summary"):
                try:
                    meta_cache[g] = advisory_meta(g, repo)
                except Exception as e:
                    print(f"  {g} UNFETCHED (metadata unavailable: "
                          f"{str(e)[:60]})")
                    continue
            meta = meta_cache[g]
            prefixes = prefixes_for(repo)
            cands = []
            for pref in prefixes:
                cands.extend(by_prefix.get(pref, []))
            cands = sorted((match_score(f, meta) for f in cands),
                           key=lambda x: -x[0])
            top = [(f["id"], s) for s, f in cands[:3] if s >= 2]
            if top:
                print(f"  {g} [{meta.get('severity', '?')}] "
                      f"{meta.get('published_at', '?')} CORPUS? "
                      f"{meta.get('summary', '')[:70]}")
                for fid, s in top:
                    print(f"      -> possible match: {fid} ({s} shared words)")
                klass = "CORPUS"
            else:
                print(f"  {g} [{meta.get('severity', '?')}] "
                      f"{meta.get('published_at', '?')} MISS? "
                      f"{meta.get('summary', '')[:70]}")
                klass = "MISS"
            if klass == "MISS" and can_enqueue:
                enqueue_postmortem(g, repo, meta, clone, args.dry_run)
            hits = dormant_hits(repo, by_pref, by_repo)
            if hits:
                if can_enqueue:
                    enqueue_requalify(g, repo, meta, hits, clone, args.dry_run)
                else:
                    print(f"      -> {len(hits)} dormant upstream-cve claim(s) "
                          f"match (not enqueued: --all/--dry-run/--no-enqueue)")

    if not args.dry_run:
        state["last_run"] = now_iso()
        STATE.parent.mkdir(parents=True, exist_ok=True)
        STATE.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
