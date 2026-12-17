#!/usr/bin/env python3
"""reaudit.py - delta re-audit of an already-covered target (method:
harness/methods/reaudit.md).

Answers: "this program was already audited at an older commit, the code has
moved - what changed, and what does it impact in what we know (claims,
findings, coverage)?"

Commands:
  reaudit.py targets                     inventory of covered targets
  reaudit.py locate --target org/repo    resolve the local clone
  reaudit.py status --target org/repo    baseline + claims + clone vs HEAD
  reaudit.py diff --target org/repo [--from SHA] [--to SHA] [--clone PATH]
                  [--fetch] [--max-files N] [--out PATH]
      Computes the baseline->HEAD (or --to) diff, joins every changed file
      with claims.json (component) and findings.json (component), and writes
      a markdown report to data/audits/<target>/.

Baseline: the freshest coverage row of the target resolved to a commit
(see methods/reaudit.md), or an explicit `audit_baselines` entry in
harness.yaml (top level, or under `sources:` / `watchers:`).
Arrival: origin/HEAD of the local clone (freshest upstream ref after a
fetch), or --to.

Clone resolution (config-driven, harness.yaml):
  sources:
    root: "/dir holding the audit clones"   # scan base for auto-discovery
    repos: {"org/repo": "/abs/clone/path"}   # explicit map, wins over scan
Without `sources.repos`, clones are auto-discovered by scanning `.git`
directories under `sources.root` (default: the parent of this repo) and
matching the normalized origin URL to `org/repo`. The legacy top-level
`audit_repos:` map is still honored as a fallback.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import repo_root, load_config  # noqa: E402

ROOT = repo_root()
CLAIMS_PATH = ROOT / "data" / "claims.json"
FINDINGS_PATH = ROOT / "data" / "export" / "findings.json"
AUDITS_DIR = ROOT / "data" / "audits"
CONFIG = load_config()

GIT_TIMEOUT = 90
FETCH_TIMEOUT = 300
SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
# a repo-like path token: at least one '/', sober charset, not a URL
TOKEN_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*/[A-Za-z0-9_./-]+")
LINE_REF_RE = re.compile(r":\d+(-\d+)?$")
# heuristic "potentially security-relevant file"
SEC_RE = re.compile(
    r"(auth|rbac|permission|policy|webhook|url_?block|proxy|ssrf|redirect|"
    r"oauth|saml|jwt|token|secret|cert|admission|mutat|unmarshal|filter|"
    r"boundary|impersonat|sudo|scope|credential|session|csrf|xss|"
    r"injection|traversal|sanitiz|validat|escap|cors|tls|ssl|sign|"
    r"verif|allow|deny|grant|role|namespace|tenant|quota|rate_?limit|"
    r"license|billing|entitle|feature_?flag|experiment)",
    re.IGNORECASE)
CODE_RE = re.compile(
    r"\.(go|rb|py|ts|tsx|js|jsx|java|kt|rs|c|cc|cpp|h|hpp|cs|php|pl|"
    r"sh|bash|zsh|sql|proto|thrift|scala|swift|m|mm|ex|exs|erl|hrl|"
    r"lua|r|dart|vue|svelte)$", re.IGNORECASE)
# revive-evaluation hints for dormant claims whose component changed
ENTRY_RE = re.compile(
    r"(^|/)(cmd|main|server|router|route|handler|dispatch|controller|"
    r"entrypoint|app|index|serve|proxy|gateway|api)/|"
    r"(^|/)(main|server|router|handler|app|index)\.[a-z]+$", re.IGNORECASE)
CONFIG_RE = re.compile(
    r"(config|settings|const|default|env|flag|option)s?(/|\.|_)|"
    r"\.(ya?ml|toml|json|env|ini|cfg)$", re.IGNORECASE)
CVE_RE = re.compile(r"cve|security[-_ ]?fix|\bfix\b|patch|advisory|vuln",
                    re.IGNORECASE)
OPEN_FINDING = {"candidat", "contre_expertise", "pret", "envoye",
                "triage", "hold", "fixe"}
LIVE_CLAIM = {"spotted", "admitted", "repro", "promoted"}


# ---------- git helpers ----------

def git(repo, *args, check=True, timeout=GIT_TIMEOUT):
    p = subprocess.run(["git", "-C", str(repo), *args],
                       capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise SystemExit(
            f"git {' '.join(args)} failed in {repo}: "
            f"{p.stderr.strip()[:300]}")
    return p


def git_ok(repo, *args, timeout=GIT_TIMEOUT):
    return git(repo, *args, check=False, timeout=timeout)


def rev_parse(repo, ref):
    p = git_ok(repo, "rev-parse", "--verify", ref)
    return p.stdout.strip() if p.returncode == 0 else None


def subject_of(repo, sha):
    p = git_ok(repo, "log", "-1", "--format=%s", sha)
    return p.stdout.strip() if p.returncode == 0 else "?"


def is_ancestor(repo, old, new):
    return git_ok(repo, "merge-base", "--is-ancestor", old, new,
                  ).returncode == 0


def resolve_via_date(repo, datestr):
    """Commit present in HEAD's history at the given date (approximation
    for coverage rows pinned to a floating ref like 'master')."""
    ref = rev_parse(repo, "HEAD")
    if not ref:
        return None
    p = git_ok(repo, "rev-list", "-1", f"--before={datestr}T23:59:59",
               ref)
    if p.returncode == 0 and p.stdout.strip():
        return p.stdout.strip()
    return None


_AUDIT_DATE_CACHE = {}


def audit_date_of_source(src):
    """Date of the first commit of the source_file in THIS repo = estimated
    audit date (the audit plan precedes the sweep -> conservative bound).
    None when not found."""
    if not src:
        return None
    if src in _AUDIT_DATE_CACHE:
        return _AUDIT_DATE_CACHE[src]
    p = git_ok(ROOT, "log", "--diff-filter=A", "--reverse",
               "--format=%ad", "--date=short", "--", src, timeout=30)
    lines = [l for l in p.stdout.splitlines() if l.strip()]
    _AUDIT_DATE_CACHE[src] = lines[0] if lines else None
    return _AUDIT_DATE_CACHE[src]


def resolve_row_commit(clone, row):
    """(sha|None, via) - coverage row's commit resolved inside the clone.
    via: 'sha' | 'src-date' | 'row-date' | None."""
    c = str(row.get("target_commit") or "")
    if SHA_RE.match(c):
        sha = rev_parse(clone, c)
        return (sha, "sha") if sha else (None, None)
    # symbolic ref ('master', tag): the real date is the one of the
    # source_file (audit plan/report), not the row's import date.
    sd = audit_date_of_source(row.get("source_file") or "")
    if sd:
        sha = resolve_via_date(clone, sd)
        if sha:
            return sha, "src-date"
    rd = row.get("date")
    if rd:
        sha = resolve_via_date(clone, rd)
        if sha:
            return sha, "row-date"
    return None, None


def same_repo(a, b):
    """Strict equality or same basename (upstream org renames:
    bitnami->bitnami-labs, kubernetes-sigs->...)."""
    if not a or not b:
        return False
    return a == b or a.split("/")[-1] == b.split("/")[-1]


def _section(name):
    v = CONFIG.get(name)
    return v if isinstance(v, dict) else {}


def audit_baselines_map():
    """target -> {commit|date, note}. Read from the top-level
    `audit_baselines:`, or nested under `sources:` / `watchers:` (first
    match wins, all optional)."""
    for src in (CONFIG, _section("sources"), _section("watchers")):
        m = src.get("audit_baselines")
        if isinstance(m, dict) and m:
            return {str(k): v for k, v in m.items()
                    if isinstance(v, dict)}
    return {}


# ---------- clone discovery ----------

def sources_root():
    root = _section("sources").get("root")
    if root:
        return Path(str(root))
    return ROOT.parent


def sources_repos_map():
    """org/repo -> absolute clone path. `sources.repos` first, then the
    legacy top-level `audit_repos:` map."""
    m = _section("sources").get("repos")
    out = {str(k): str(v) for k, v in m.items()} if isinstance(m, dict) else {}
    legacy = CONFIG.get("audit_repos")
    if isinstance(legacy, dict):
        for k, v in legacy.items():
            out.setdefault(str(k), str(v))
    return out


def norm_repo_path(url):
    """git@host:org/repo.git | https://host/a/b/c.git -> a/b/c"""
    u = (url or "").strip()
    if not u:
        return None
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", u)
    u = u.split("@")[-1]
    # drop an ssh port (:22) so it is not mistaken for the scp-like colon
    u = re.sub(r"^([^/:]+):(\d+)(/|$)", r"\1\3", u)
    # scp-like: host:path -> host/path
    first, sep, rest = u.partition("/")
    if ":" in first and sep:
        u = first.replace(":", "/", 1) + "/" + rest
    elif ":" in first and not sep:
        u = first.replace(":", "/", 1)
    parts = [s for s in u.split("/") if s]
    if len(parts) < 2:
        return None
    path = "/".join(parts[1:])
    if path.endswith(".git"):
        path = path[:-4]
    return path or None


def discover_clones():
    """Scan .git directories under sources.root (depth 2), index by
    normalized org/repo from origin (or upstream as fallback)."""
    found = {}
    base = sources_root()
    if not base.is_dir():
        return found
    seen = set()
    for dirpath, dirnames, _ in os.walk(base):
        p = Path(dirpath)
        depth = len(p.relative_to(base).parts)
        if depth > 2:
            dirnames[:] = []
            continue
        dirnames[:] = [d for d in dirnames
                       if not d.startswith(".")
                       and d not in ("node_modules", "__pycache__")]
        if p.resolve() == ROOT.resolve() or str(p) in seen:
            continue
        if (p / ".git").exists():
            seen.add(str(p))
            url = None
            for remote in ("origin", "upstream"):
                r = git_ok(p, "remote", "get-url", remote)
                if r.returncode == 0 and r.stdout.strip():
                    url = r.stdout.strip()
                    break
            repo = norm_repo_path(url)
            if repo and repo not in found:
                found[repo] = p
    return found


def find_clone(target, explicit=None):
    if explicit:
        p = Path(explicit)
        if not (p / ".git").exists():
            raise SystemExit(f"--clone {p} is not a git repo")
        return p
    m = sources_repos_map()
    if target in m:
        p = Path(m[target])
        if (p / ".git").exists():
            return p
        print(f"WARNING: repos['{target}']={p} not found, "
              f"falling back to auto-discovery", file=sys.stderr)
    found = discover_clones()
    if target in found:
        return found[target]
    hint = "\n".join(f"  {k} -> {v}" for k, v in sorted(found.items()))
    raise SystemExit(
        f"no clone found for {target}.\n"
        f"Discovered hints:\n{hint}\n"
        f"Add sources.repos['{target}'] = <clone path> in harness.yaml "
        f"or pass --clone <path>.")


# ---------- data ----------

def load_claims():
    if not CLAIMS_PATH.exists():
        return []
    return json.loads(CLAIMS_PATH.read_text(encoding="utf-8")).get(
        "claims", [])


def load_findings():
    if not FINDINGS_PATH.exists():
        return []
    return json.loads(FINDINGS_PATH.read_text(encoding="utf-8")).get(
        "findings", [])


def load_coverage():
    if not CLAIMS_PATH.exists():
        return []
    return json.loads(CLAIMS_PATH.read_text(encoding="utf-8")).get(
        "coverage", [])


def path_tokens(text):
    """Extract repo-path-like tokens from prose text (backticks, commas,
    parentheses tolerated)."""
    if not text:
        return set()
    toks = set()
    for m in TOKEN_RE.finditer(text):
        t = m.group(0).strip("`'\"()[]{}<>,;:")
        t = LINE_REF_RE.sub("", t)
        t = t.lstrip("./")
        while "//" in t:
            t = t.replace("//", "/")
        t = t.rstrip("/")
        if "/" in t and not t.startswith(("http", "www.")) \
                and ".." not in t.split("/"):
            toks.add(t)
    return toks


def seg_spans(path):
    """All '/'-aligned sub-strings of the path. Token T matches file F iff
    T is one of these spans."""
    segs = [s for s in path.split("/") if s]
    out = set()
    for i in range(len(segs)):
        for j in range(i + 1, len(segs) + 1):
            out.add("/".join(segs[i:j]))
    return out


def build_path_index(claims, findings, target=None):
    """path token -> [{'kind','id','status',...}]

    Claims whose target_repo is set and different from the target are
    excluded (a generic path like server/server.go would wrongly match
    the wrong repo). Claims without target_repo are included but flagged
    for display."""
    idx = defaultdict(list)
    for c in claims:
        tr = c.get("target_repo")
        if target and tr and not same_repo(tr, target):
            continue
        for t in path_tokens(c.get("component") or ""):
            idx[t].append({
                "kind": "claim", "id": c.get("id"),
                "status": c.get("status"),
                "unattr": not bool(tr),
                "target_repo": tr,
                "commit": c.get("target_commit"),
                "titre": (c.get("titre") or "")[:90]})
    for f in findings:
        for t in path_tokens(f.get("component") or ""):
            idx[t].append({
                "kind": "finding", "id": f.get("id"),
                "status": f.get("status"),
                "final_status": f.get("final_status"),
                "cvss": f.get("cvss"),
                "program": f.get("program"),
                "titre": (f.get("titre") or "")[:90]})
    return idx


def match_file(path, idx):
    hits = []
    for span in seg_spans(path):
        for h in idx.get(span, ()):
            hits.append((span, h))
    seen, out = set(), []
    for span, h in hits:
        k = (h["kind"], h["id"])
        if k not in seen:
            seen.add(k)
            out.append((span, h))
    return out


def revive_hints(files, clone, frm_sha, to_sha):
    """Report-only revive evaluation for a dormant claim whose component
    was touched: classify the changed files into candidate triggers
    (new-reach / default-change / upstream-cve). Never mutates claims."""
    hints = set()
    for f in files:
        if ENTRY_RE.search(f):
            hints.add("new-reach (entrypoint/route/dispatch file changed)")
        if CONFIG_RE.search(f):
            hints.add("default-change (config/constants file changed)")
    # upstream-cve: an adjacent fix in the delta's commit subjects
    if frm_sha and to_sha:
        p = git_ok(clone, "log", "--format=%s", f"{frm_sha}..{to_sha}")
        subjects = p.stdout if p.returncode == 0 else ""
        if CVE_RE.search(subjects):
            hints.add("upstream-cve (fix-like commit in the delta)")
    return sorted(hints)


# ---------- commands ----------

def cmd_targets(_args):
    cov = load_coverage()
    claims = load_claims()
    by_target = defaultdict(list)
    for r in cov:
        if r.get("target_repo"):
            by_target[r["target_repo"]].append(r)
    claim_status = defaultdict(Counter)
    for c in claims:
        tr = c.get("target_repo")
        if tr:
            claim_status[tr][c.get("status") or "?"] += 1
    clones = discover_clones()
    m = sources_repos_map()
    print(f"{'target':38} {'cov':>4} {'sha':>4} {'last':>10} "
          f"{'claims':>6} {'clone':>6}")
    for t in sorted(by_target, key=lambda t: max(
            (r.get("date") or "" for r in by_target[t]), default=""),
            reverse=True):
        rows = by_target[t]
        sha = sum(1 for r in rows
                  if SHA_RE.match(str(r.get("target_commit") or "")))
        last = max((r.get("date") or "" for r in rows), default="")
        nclaims = sum(claim_status[t].values())
        clone = "ok" if (t in m or t in clones) else "-"
        print(f"{t:38} {len(rows):>4} {sha:>4} {last:>10} "
              f"{nclaims:>6} {clone:>6}")
    orphan = [t for t in clones if t not in by_target]
    if orphan:
        print("\nClones without coverage:", ", ".join(sorted(orphan)))


def cmd_locate(args):
    p = find_clone(args.target, args.clone)
    print(p)


def resolved_coverage_groups(clone, rows):
    """Coverage rows -> {sha: {rows, audit_date, vias}}.

    Each row is resolved in the clone (direct SHA, else source_file date
    then row date). audit_date = max of the group's estimated audit dates
    (source_file first)."""
    groups = {}
    for r in rows:
        sha, via = resolve_row_commit(clone, r)
        if not sha:
            continue
        g = groups.setdefault(sha, {"rows": [], "dates": [],
                                    "vias": set()})
        g["rows"].append(r)
        d = (audit_date_of_source(r.get("source_file") or "")
             or r.get("date") or "")
        g["dates"].append(d)
        g["vias"].add(via or "?")
    for g in groups.values():
        g["audit_date"] = max(g["dates"])
    return groups


def pick_baseline_group(groups):
    """Freshest group by audit_date (tie-break: number of rows)."""
    if not groups:
        return None
    return max(groups.items(),
               key=lambda kv: (kv[1]["audit_date"], len(kv[1]["rows"])))


def cmd_status(args):
    cov = load_coverage()
    claims = [c for c in load_claims()
              if same_repo(c.get("target_repo"), args.target)]
    clone = find_clone(args.target, args.clone)
    # compare against origin/HEAD (like diff): local HEAD may be stale
    head_ref = "origin/HEAD" if rev_parse(clone, "origin/HEAD") else "HEAD"
    head = rev_parse(clone, head_ref)
    ab = audit_baselines_map().get(args.target)
    groups = resolved_coverage_groups(
        clone, [r for r in cov
                if same_repo(r.get("target_repo"), args.target)])
    if ab and ab.get("commit"):
        commit, note = ab["commit"], "audit_baselines(commit)"
    elif groups:
        commit, g = pick_baseline_group(groups)
        note = (f"resolved coverage: {len(groups)} commit(s), "
                f"max audit_date {g['audit_date']}, "
                f"{len(g['rows'])} rows")
    elif ab and ab.get("date"):
        commit = resolve_via_date(clone, ab["date"])
        note = f"audit_baselines(date {ab['date']})"
    else:
        commit, note = None, "no baseline"
    print(f"target     : {args.target}")
    print(f"clone      : {clone} ({head_ref} {head[:12] if head else '?'})")
    print(f"baseline   : {commit or '-'}  ({note})")
    if commit and head:
        if commit == head:
            print(f"state      : {head_ref} == baseline (nothing to diff)")
        elif is_ancestor(clone, commit, head):
            n = git_ok(clone, "rev-list", "--count",
                       f"{commit}..{head}").stdout.strip()
            print(f"state      : {head_ref} is {n} commit(s) ahead "
                  f"of the baseline")
        else:
            print(f"state      : baseline outside {head_ref}'s history "
                  f"(divergent or shallow clone)")
    elif commit:
        print("state      : baseline not resolvable")
    st = Counter(c.get("status") or "?" for c in claims)
    print("claims     : " + (", ".join(f"{k}={v}" for k, v in
                                      sorted(st.items())) or "none"))
    rows = [r for r in cov
            if same_repo(r.get("target_repo"), args.target)]
    print(f"coverage   : {len(rows)} rows, "
          f"{len({r.get('scope') for r in rows})} scopes")


def cmd_diff(args):
    cov = load_coverage()
    rows_t = [r for r in cov
              if same_repo(r.get("target_repo"), args.target)]
    clone = find_clone(args.target, args.clone)
    if args.fetch:
        p = git_ok(clone, "fetch", "--all", "--prune", timeout=FETCH_TIMEOUT)
        if p.returncode != 0:
            print(f"WARNING: fetch failed ({p.stderr.strip()[:200]}), "
                  f"diffing on local HEAD", file=sys.stderr)

    # --- baseline ---
    # priority: --from > audit_baselines.commit > resolved coverage
    # (freshest audit_date) > audit_baselines.date > error
    groups = resolved_coverage_groups(clone, rows_t)
    ab = audit_baselines_map().get(args.target) or {}
    n_unres = (len(rows_t)
               - sum(len(g["rows"]) for g in groups.values()))
    if args.frm:
        frm, src, note = args.frm, "explicit --from", ""
    elif ab.get("commit"):
        frm = ab["commit"]
        src = "audit_baselines(commit)"
        note = ab.get("note") or ""
    elif groups:
        bsha, g = pick_baseline_group(groups)
        frm, src = bsha, "resolved coverage"
        note = (f"{len(groups)} covered commit(s), max audit_date "
                f"{g['audit_date']}, via {','.join(sorted(g['vias']))}"
                + (f", {n_unres} unresolvable row(s)" if n_unres else ""))
    elif ab.get("date"):
        r = resolve_via_date(clone, ab["date"])
        if not r:
            raise SystemExit(
                f"audit_baselines date {ab['date']} not resolvable in "
                f"{clone}; pass --from <sha>")
        frm = r
        src = f"audit_baselines(date {ab['date']})"
        note = ab.get("note") or ""
    else:
        hint = ("no resolvable coverage" if rows_t else
                "no coverage for this target")
        raise SystemExit(
            f"{hint}: no baseline. Run an initial intake, set "
            f"audit_baselines['{args.target}'] in harness.yaml, "
            f"or pass --from <sha>.")
    frm_sha = rev_parse(clone, frm)
    if not frm_sha:
        raise SystemExit(f"baseline {frm} not found in {clone}")

    # arrival by default: origin/HEAD (freshest upstream ref after fetch),
    # else local HEAD
    to = args.to
    if not to:
        to = "origin/HEAD" if rev_parse(clone, "origin/HEAD") else "HEAD"
    to_sha = rev_parse(clone, to)
    if not to_sha:
        raise SystemExit(f"--to {to} not found in {clone}")
    if frm_sha == to_sha:
        print(f"nothing to diff: baseline == {to}. "
              "(git fetch then rerun, or pass --to)")
        return
    if not is_ancestor(clone, frm_sha, to_sha):
        print("WARNING: baseline is not an ancestor of the arrival point "
              "- three-dot diff (merge-base) applied", file=sys.stderr)

    # --- diff ---
    p = git(clone, "diff", "--name-status", "-M", "--find-renames",
            frm_sha, to_sha)
    changes = []  # {"status","old","path"}
    for line in p.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2:
            st = parts[0]
            if st.startswith("R") and len(parts) >= 3:
                changes.append({"status": "R", "old": parts[1],
                                "path": parts[2]})
            else:
                letter = st[:1] if st[:1] in "AMDT" else "M"
                changes.append({"status": letter, "old": parts[1],
                                "path": parts[1]})
        elif len(parts) == 1 and parts[0]:
            changes.append({"status": "M", "old": parts[0],
                            "path": parts[0]})
    n_files = len(changes)

    # --- index path -> claims/findings ---
    claims = load_claims()
    findings = load_findings()
    idx = build_path_index(claims, findings, target=args.target)
    cov_path_idx = defaultdict(list)
    for r in rows_t:
        for t in path_tokens(r.get("scope") or ""):
            cov_path_idx[t].append({
                "kind": "cov", "id": r.get("scope"),
                "status": "", "titre": ""})

    per_file = []
    touched_claims = defaultdict(list)    # claim id -> [files]
    touched_findings = defaultdict(list)  # finding id -> [files]
    unmatched = Counter()
    sec_files = []
    for c in changes:
        st, new = c["status"], c["path"]
        hits = match_file(new, idx)
        cov_hits = match_file(new, cov_path_idx)
        matched = bool(hits or cov_hits)
        per_file.append({"status": st, "path": new,
                         "old": c["old"] if st == "R" else None,
                         "sec": bool(SEC_RE.search(new)),
                         "claims": hits, "cov": cov_hits,
                         "matched": matched})
        if not matched:
            d = "/".join([s for s in new.split("/") if s][:-1]) or new
            unmatched[d] += 1
        if SEC_RE.search(new):
            sec_files.append(new)
        for _, h in hits:
            if h["kind"] == "claim":
                touched_claims[h["id"]].append(new)
            else:
                touched_findings[h["id"]].append(new)

    # --- output ---
    out_path = Path(args.out) if args.out else None
    if out_path is None:
        slug = args.target.replace("/", "-")
        d = AUDITS_DIR / slug
        d.mkdir(parents=True, exist_ok=True)
        out_path = d / f"delta-{date.today().isoformat()}.md"
    else:
        out_path.parent.mkdir(parents=True, exist_ok=True)

    counts = Counter(c["status"] for c in changes)
    top_dirs = Counter("/".join([s for s in c["path"].split("/")
                                 if s][:-1]) or "."
                       for c in changes).most_common(15)

    lines = []
    w = lines.append
    w(f"<!-- generated by reaudit.py on {date.today().isoformat()} -->")
    w(f"# Delta re-audit - {args.target}")
    w("")
    w(f"- clone: `{clone}`")
    w(f"- baseline: `{frm_sha[:12]}` ({src}"
      f"{'; ' + note if note else ''}) "
      f"= {subject_of(clone, frm_sha)[:80]}")
    w(f"- arrival: `{to_sha[:12]}` = {subject_of(clone, to_sha)[:80]}")
    w(f"- changed files: {n_files} "
      f"(A={counts.get('A', 0)} M={counts.get('M', 0)} "
      f"D={counts.get('D', 0)} R={counts.get('R', 0)} "
      f"T/other={counts.get('T', 0) + counts.get('?', 0)})")
    w("")

    # baseline / coverage
    w("## Baseline and coverage")
    w("")
    w("| audit_date | resolved commit | rows | via |")
    w("|---|---|---|---|")
    for sha, g in sorted(groups.items(),
                         key=lambda kv: kv[1]["audit_date"],
                         reverse=True)[:15]:
        mark = " **<- baseline**" if sha == frm_sha else ""
        w(f"| {g['audit_date']} | `{sha[:12]}`{mark} "
          f"| {len(g['rows'])} | {','.join(sorted(g['vias']))} |")
    if n_unres:
        w("")
        w(f"({n_unres} coverage row(s) not resolvable in the clone)")
    # coverage groups strictly older than the baseline = zones with their
    # own delta (their commit is an ancestor of the baseline)
    older = [(sha, g) for sha, g in groups.items()
             if sha != frm_sha and is_ancestor(clone, sha, frm_sha)]
    if older:
        w("")
        w("Zones covered at a commit older than the baseline: their own "
          "delta = `diff <zone-commit>..<arrival>` to consider as well.")
        for sha, g in sorted(older, key=lambda kv: kv[1]["audit_date"])[:10]:
            w(f"- `{sha[:12]}` (audit {g['audit_date']}, "
              f"{len(g['rows'])} rows)")
    w("")

    # raw delta
    w("## Raw delta")
    w("")
    w("Most touched directories:")
    w("")
    w("| directory | files |")
    w("|---|---|")
    for dname, n in top_dirs:
        w(f"| `{dname}` | {n} |")
    w("")
    added = [c for c in changes if c["status"] == "A"]
    added_code = [c for c in added if CODE_RE.search(c["path"])]
    if added:
        w(f"**Added** files ({len(added)}, of which {len(added_code)} code) "
          f"= never-audited code. Extract ({min(len(added_code), args.max_files)}):")
        w("")
        for c in added_code[:args.max_files]:
            w(f"- `{c['path']}`")
        if len(added_code) > args.max_files:
            w(f"- ... ({len(added_code) - args.max_files} more code files, "
              f"see `{out_path}.files.txt`)")
        w("")
    if sec_files:
        w(f"Security-flavored files ({len(sec_files)}):")
        w("")
        for f in sec_files[:args.max_files]:
            w(f"- `{f}`")
        if len(sec_files) > args.max_files:
            w(f"- ... ({len(sec_files) - args.max_files} more)")
        w("")
    w("")

    # findings
    w("## Affected findings (their code moved)")
    w("")
    if not touched_findings:
        w("No finding whose `component` matches the changed files.")
    else:
        w("| finding | status | cvss | program | touched files |")
        w("|---|---|---|---|---|")

        def fsort(item):
            fid, _files = item
            f = next((x for x in findings if x.get("id") == fid), {})
            return (0 if f.get("status") in OPEN_FINDING else 1,
                    -(f.get("cvss") or 0))

        for fid, files in sorted(touched_findings.items(), key=fsort):
            f = next((x for x in findings if x.get("id") == fid), {})
            fl = ", ".join(f"`{x}`" for x in files[:3])
            if len(files) > 3:
                fl += f" (+{len(files) - 3})"
            w(f"| `{fid}` | {f.get('status')}"
              f"{('/' + str(f.get('final_status')))
                 if f.get('final_status') else ''} "
              f"| {f.get('cvss') or '-'} | {f.get('program') or '-'} "
              f"| {fl} |")
    w("")

    # claims
    w("## Affected claims")
    w("")
    by_st = defaultdict(list)
    if not touched_claims:
        w("No claim whose `component` matches the changed files.")
    else:
        for cid, files in touched_claims.items():
            c = next((x for x in claims if x.get("id") == cid), {})
            by_st[c.get("status") or "?"].append((cid, files, c))
        for st in ("admitted", "repro", "spotted", "promoted",
                   "dormant", "dead"):
            rows = by_st.get(st)
            if not rows:
                continue
            w(f"### {st} ({len(rows)})")
            w("")
            for cid, files, c in sorted(rows)[:40]:
                fl = ", ".join(f"`{x}`" for x in files[:2])
                extra = f" (+{len(files) - 2})" if len(files) > 2 else ""
                unattr = "?" if not c.get("target_repo") else ""
                w(f"- `{cid}`{unattr} - {c.get('titre', '')[:80]} "
                  f"[{str(c.get('target_commit') or '?')[:8]}] "
                  f"files: {fl}{extra}")
            if len(rows) > 40:
                w(f"- ... ({len(rows) - 40} more)")
            w("")
    w("")

    # dormant claims: revive evaluation hints (report only, never auto-revive)
    dormant_rows = by_st.get("dormant", []) if touched_claims else []
    if dormant_rows:
        w("### Dormant claims touched - revive evaluation hints")
        w("")
        w("The diff is a hint, not a trigger: evaluate each candidate by "
          "opening the file, then decide `claims.py revive <id> --trigger "
          "<t> --why <commit/diff ref>` yourself. This report never "
          "revives anything.")
        w("")
        for cid, files, c in sorted(dormant_rows):
            hints = revive_hints(files, clone, frm_sha, to_sha)
            hint_txt = ("; ".join(hints) if hints else
                        "no obvious trigger - the file changed but adds "
                        "nothing that was missing")
            w(f"- `{cid}` - {c.get('titre', '')[:70]} "
              f"({len(files)} file(s)): {hint_txt}")
        w("")

    # unknown zones
    w("## Zones with no prior knowledge")
    w("")
    if not unmatched:
        w("Every changed file touches at least one known "
          "claim/finding/scope.")
    else:
        w("Changed files with no claim/finding/coverage match (new code or "
          "never linked) - clustered by directory:")
        w("")
        w("| directory | files |")
        w("|---|---|")
        for dname, n in unmatched.most_common(20):
            w(f"| `{dname}` | {n} |")
        w("")

    # suggested plan
    w("## Suggested plan (for the planner lane)")
    w("")
    n_add = len(added_code)
    n_open_f = sum(1 for fid in touched_findings
                   if next((x for x in findings
                            if x.get("id") == fid), {}).get("status")
                   in OPEN_FINDING)
    n_live_c = sum(len(v) for k, v in by_st.items()
                   if k in LIVE_CLAIM) if touched_claims else 0
    n_dorm = len(dormant_rows)
    w(f"- **{n_add} added code files** = new surface: split into `audit` "
      "tasks per directory cluster (never re-sweep unchanged covered "
      "zones).")
    w(f"- **{n_open_f} open findings touched**: mandatory revalidation on "
      "the arrival commit before submission/reply (`repro`/`recheck` "
      "tasks).")
    w(f"- **{n_live_c} live claims touched**: verify the described "
      "mechanism still exists at the arrival commit (the code moved).")
    w(f"- **{n_dorm} dormant claims touched**: revive evaluation only if "
      "the diff adds what was missing (new-reach/new-primitive/"
      "default-change/upstream-cve) - report-only above, no auto-revive.")
    if older:
        w(f"- **{len(older)} older coverage commit(s)**: their zones have "
          "their own delta to compute.")
    w("- After the pass: `coverage-add` at the NEW commit for every zone "
      "actually re-swept (append-only, never retroactive).")
    w("")

    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # sidecars
    files_path = out_path.with_suffix(".files.txt")
    files_path.write_text(
        "\n".join(f"{c['status']}\t{c['path']}" for c in changes) + "\n",
        encoding="utf-8")
    json_path = out_path.with_suffix(".json")
    json_path.write_text(json.dumps({
        "target": args.target, "clone": str(clone),
        "from": frm_sha, "to": to_sha,
        "from_subject": subject_of(clone, frm_sha),
        "to_subject": subject_of(clone, to_sha),
        "n_files": n_files,
        "files": per_file,
    }, ensure_ascii=False, indent=1), encoding="utf-8")

    print(f"report  : {out_path}")
    print(f"sidecars: {files_path.name}, {json_path.name}")
    print(f"{n_files} changed files ; {len(touched_findings)} findings "
          f"touched ; {len(touched_claims)} claims touched ; "
          f"{len(unmatched)} directories without coverage")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=
                                 argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("targets", help="inventory of covered targets") \
        .set_defaults(fn=cmd_targets)

    s = sub.add_parser("locate", help="resolve the local clone")
    s.add_argument("--target", required=True)
    s.add_argument("--clone")
    s.set_defaults(fn=cmd_locate)

    s = sub.add_parser("status", help="baseline + state of the target")
    s.add_argument("--target", required=True)
    s.add_argument("--clone")
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("diff", help="compute the delta and join it")
    s.add_argument("--target", required=True)
    s.add_argument("--from", dest="frm")
    s.add_argument("--to")
    s.add_argument("--clone")
    s.add_argument("--fetch", action="store_true",
                   help="git fetch --all before the diff")
    s.add_argument("--max-files", type=int, default=300)
    s.add_argument("--out")
    s.set_defaults(fn=cmd_diff)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
