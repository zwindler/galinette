#!/usr/bin/env python3
"""watch-chains.py - chainability analysis over ALL claims in data/claims.json.

Signal: chainability is a property of the primitive, not a manual label. A
single "insufficient-impact" claim is worth little on its own; two primitives
of the same component (path-traversal + symlink-follow + root-write) form an
escalation chain.

The script:
  1) walks every claim (dormant, dead, promoted...) and classifies it by
     primitive via keywords on the titre/component/claim/impact text
     (path-traversal, symlink-follow, root-write, fd-leak, handle-ownership,
     toctou, seccomp-notif, memory-writable, ssrf, argv-injection,
     cache-poison, cred-leak, authz-bypass);
  2) applies ordered chain RULES: a chain = one distinct claim per step, all
     from the SAME component (target_repo, else component field, else id
     prefix); repos are never mixed;
  3) scores each chain 0-10 (steps covered + link quality by status + CVSS
     ceiling), excluding death reasons false-positive/duplicate/
     upstream-fixed/mitigated;
  4) writes data/export/chain-candidates.json and compares with the previous
     run (data/watch-chains-state.json) to enqueue ONE watch task with the
     NEW chains above the threshold;
  5) mechanically verifies each candidate against the local git clone of its
     repo (resolved via the `sources:` config section): cited file:line refs
     are checked and `git log` runs on them -> STILL-PLAUSIBLE / LIKELY-FIXED
     / STALE / INSUFFISANT / NO-CLONE. A STILL-PLAUSIBLE chain above the
     verify threshold enqueues one chain-verify-<component>-<rule> audit task.

ABSOLUTE RULE: this script NEVER mutates claims.json and never revives a
claim. Chains are candidates only; a human/agent task judges them (see
harness/methods/watch-chains.md).

Usage:
  python3 harness/scripts/watch-chains.py [--dry-run] [--no-enqueue] [--all]
      [--top N] [--threshold X] [--no-verify] [--verify-threshold X]
      [--verify-limit N] [--explain CHAIN_ID]

Config (harness.yaml, read via config.load_config):
  sources:
    root: <dir holding the audit clones>
    repos: {"org/repo": "/abs/clone/path"}   # optional explicit map
  watchers:
    chain_threshold: 7.0        # score for a NEW chain to enqueue the watch task
    chain_rules: [...]          # optional override of the default rule set
    chain_verify_threshold: 7.0 # score for a STILL-PLAUSIBLE chain to enqueue verify
    chain_verify_limit: 5       # max chain-verify tasks per run
    chain_top: 200              # chains kept in the export
    chain_stale_days: 60        # ref age before a chain can be STALE
"""

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import data_envelope, repo_root, load_config, safe_line  # noqa: E402

ROOT = repo_root()
CLAIMS = ROOT / "data" / "claims.json"
OUT = ROOT / "data" / "export" / "chain-candidates.json"
STATE = ROOT / "data" / "watch-chains-state.json"
QUEUE = ROOT / "data" / "queue.json"
QUEUE_PY = ROOT / "harness" / "scripts" / "queue.py"

DEFAULT_THRESHOLD = 7.0
DEFAULT_VERIFY_THRESHOLD = 7.0
DEFAULT_VERIFY_LIMIT = 5
DEFAULT_TOP = 200
DEFAULT_STALE_DAYS = 60
MIN_STEPS = 2            # a chain = at least two steps covered
CHAINABLE_STATUS = {"dormant", "dead", "promoted"}
EXCLUDED_DEATH_REASONS = {"false-positive", "duplicate", "upstream-fixed", "mitigated"}

# ---------- 1) primitives ----------
# (id, keyword regex). Tested text = titre + component + claim + impact +
# configuration_necessaire + reach + scenario + classe + ceiling_rationale.
PRIMITIVES = [
    ("path-traversal",
     r"traversal|\.\./|filepath\.join|path\.join|joinpath|path\.clean|"
     r"non-?normali[sz]ed path|absolute path|arbitrary (file )?path|"
     r"directory escape|escape (the |from )?(root|sandbox|workdir|build dir|"
     r"target dir)|path injection|targetpath|staging target"),
    ("symlink-follow",
     r"symlink|followlink|follow(ed|s)? link|linkat|\blstat\b|hardlink|"
     r"link follow"),
    ("root-write",
     r"rootfs|write[s]? (to |the |as )?root|as root|root-owned|privileged write|"
     r"hostpath|host filesystem|host path|arbitrary file write|"
     r"write[s]? (arbitrary|any) file|world-writable|group-writable|"
     r"chmod 0?777|setuid"),
    ("fd-leak",
     r"/proc/(self|\d+)/fd|\bfdid\b|(?<!volume)\bfds?\b|"
     r"file descriptor|descriptor|fd (leak|leaked|inherit|passed)|inherit(ed)? fd|"
     r"SCM_RIGHTS|ancestor-fd"),
    ("handle-ownership",
     r"openHandle|\bfdid\b|handle (reuse|ownership|owner|ref|transfer|leak|stale)|"
     r"reuse[sd]? (the )?handle|handoff|control-?fd|handle escape"),
    ("toctou",
     r"\brace\b|\braces\b|toctou|time-of-check|check[- ]then[- ]use|"
     r"double[- ]fetch|revalidat"),
    ("seccomp-notif",
     r"seccomp|user notif|systrap|ptrace|bpf (filter|program)"),
    ("memory-writable",
     r"mprotect|\bmmap\b|mremap|madvise|writable (memory|page|mapping)|memfd|"
     r"shared memory|\bshm\b|page table|\bPTE\b|/dev/mem|"
     r"write (to )?(process|another) memory|use-after-free|\buaf\b"),
    ("ssrf",
     r"ssrf|server[- ]side request|egress|metadata (server|endpoint)|169\.254|"
     r"link-local|loopback|arbitrary url|webhook url|url fetch"),
    ("argv-injection",
     r"argv|exec\.command|execve|command injection|flag injection|"
     r"argument injection|exec\.(run|start)|os/exec|shell injection|"
     r"script injection"),
    ("cache-poison",
     r"cache[- ]poison|cache key|cache:key|poison(ed|ing)? (the )?cache|"
     r"cache collision|cache entry|shared cache|build cache|oci (cache|blob)"),
    ("cred-leak",
     r"credential|secret[s]? (leak|exfil)|token (leak|exfil|steal)|exfil|"
     r"env var|environment variable|ambient|service account token|\bjwt\b|"
     r"password|private key"),
    ("authz-bypass",
     r"idor|authz|authorization bypass|missing (check|scope)|"
     r"cross[- ](tenant|project|group|namespace|org)|privesc|"
     r"privilege escalation|tenant (isolation|boundary)|"
     r"namespace isolation|forge"),
]
PRIM_RE = {pid: re.compile(rx, re.I) for pid, rx in PRIMITIVES}

# ---------- 2) chain rules ----------
# A rule = ordered steps (expected primitives), and the boundary crossed (what
# the chain achieves beyond a single link). A step = list of alternative
# primitives; one claim serves only one step (two steps = two distinct claims
# of the same component).
DEFAULT_RULES = [
    {"name": "traversal-symlink-rootwrite",
     "label": "traversal -> symlink -> root write",
     "boundary": "arbitrary root-owned file write (persistence / system config tampering)",
     "steps": [["path-traversal"], ["symlink-follow"], ["root-write"]]},
    {"name": "traversal-rootwrite",
     "label": "traversal -> root write",
     "boundary": "arbitrary file write outside the authorized directory (as root)",
     "steps": [["path-traversal"], ["root-write"]]},
    {"name": "symlink-rootwrite",
     "label": "symlink -> root write",
     "boundary": "write through a symlink to a root-owned file",
     "steps": [["symlink-follow"], ["root-write"]]},
    {"name": "toctou-symlink-rootwrite",
     "label": "TOCTOU -> symlink -> root write",
     "boundary": "root write via a check-then-use race on a link",
     "steps": [["toctou"], ["symlink-follow"], ["root-write"]]},
    {"name": "toctou-rootwrite",
     "label": "TOCTOU -> root write",
     "boundary": "root write via a check-then-use race",
     "steps": [["toctou"], ["root-write"]]},
    {"name": "fdleak-handle-seccomp",
     "label": "fd leak -> handle -> seccomp notif",
     "boundary": "takeover of a process syscall policy (injection via inherited fd)",
     "steps": [["fd-leak"], ["handle-ownership"], ["seccomp-notif"]]},
    {"name": "fdleak-handle",
     "label": "fd leak -> handle",
     "boundary": "access to a handle outside its ownership (orchestrator/executor)",
     "steps": [["fd-leak"], ["handle-ownership"]]},
    {"name": "ssrf-ssrf-cred",
     "label": "SSRF -> redirect -> cred leak",
     "boundary": "credential theft via an internal metadata/endpoint (non-global egress)",
     "steps": [["ssrf"], ["ssrf"], ["cred-leak"]]},
    {"name": "ssrf-cred",
     "label": "SSRF -> cred leak",
     "boundary": "credential theft via a reachable internal endpoint (cloud metadata, internal service)",
     "steps": [["ssrf"], ["cred-leak"]]},
    {"name": "argv-rootwrite",
     "label": "argv injection -> root write",
     "boundary": "privileged command execution via injected arguments",
     "steps": [["argv-injection"], ["root-write"]]},
    {"name": "argv-cred",
     "label": "argv injection -> cred leak",
     "boundary": "credential exfiltration via an injected command",
     "steps": [["argv-injection"], ["cred-leak"]]},
    {"name": "memwritable-fdleak-handle",
     "label": "writable memory -> fd leak -> handle",
     "boundary": "orchestrator handle reuse via writable shared memory",
     "steps": [["memory-writable"], ["fd-leak"], ["handle-ownership"]]},
    {"name": "memwritable-handle",
     "label": "writable memory -> handle",
     "boundary": "handle corruption/reuse via shared memory",
     "steps": [["memory-writable"], ["handle-ownership"]]},
    {"name": "cache-poison-cred",
     "label": "cache poison -> cred leak",
     "boundary": "poisoned artifact consumed with another project's credentials",
     "steps": [["cache-poison"], ["cred-leak"]]},
    {"name": "cache-poison-argv",
     "label": "cache poison -> argv injection",
     "boundary": "arbitrary execution in a consumer build",
     "steps": [["cache-poison"], ["argv-injection"]]},
    {"name": "authz-cred",
     "label": "authz bypass -> cred leak",
     "boundary": "cross-tenant read of a secret/credential",
     "steps": [["authz-bypass"], ["cred-leak"]]},
    {"name": "authz-rootwrite",
     "label": "authz bypass -> root write",
     "boundary": "cross-tenant / privileged write",
     "steps": [["authz-bypass"], ["root-write"]]},
]

# Score (0-10): base points per covered step (a 3-step chain is not intrinsically
# more severe than a 2-step chain to the same boundary, but it adds an
# exploitability link) + link quality (status + single-claim CVSS ceiling +
# chain-partner bonus, see _score).
SCORE_STAGE = [0.0, 3.5, 4.5]   # index = number of covered steps
STATUS_PTS = {"dormant": 1.0, "promoted": 0.6, "dead": 0.2}
CVSS_PTS = {"dormant": 1.0, "promoted": 0.7, "dead": 0.4}
BONUS_CHAIN_PARTNER = 0.25

TEXT_FIELDS = ("titre", "component", "claim", "impact", "configuration_necessaire",
               "reach", "scenario", "classe", "ceiling_rationale")


def component(c):
    """Chain component: target_repo (org/repo), else owner/repo named in the
    component field, else the id prefix. Two claims chain only when they share
    the same component; repos are never mixed."""
    repo = (c.get("target_repo") or "").strip().lower().rstrip("/")
    if repo:
        return repo
    comp = str(c.get("component") or "")
    m = re.search(r"`?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`?", comp)
    if m:
        return m.group(1).lower().rstrip("/.,;")
    cid = (c.get("id") or "").strip().lower()
    return cid.split("-")[0] or "?"


def _text(c):
    return " ".join(str(c.get(k) or "") for k in TEXT_FIELDS)


def classify_primitives(c):
    t = _text(c)
    return [pid for pid in PRIM_RE if PRIM_RE[pid].search(t)]


def score_claim(c):
    """Useful CVSS ceiling: final > model > historical."""
    for k in ("ceiling_final", "ceiling_model", "ceiling_cvss"):
        v = c.get(k)
        if isinstance(v, (int, float)):
            return float(v)
    h = c.get("ceiling_history") or []
    if h:
        try:
            return float(h[-1][1])
        except Exception:
            pass
    return 0.0


def status_of(c):
    s = c.get("status") or "?"
    return s if s in STATUS_PTS else "dormant"


def eligible(c):
    """Chainable claims: real primitives, not false-positive / duplicate /
    upstream-fixed / mitigated (the mechanism does not exist or is definitively dead)."""
    return (c.get("status") in CHAINABLE_STATUS
            and c.get("death_reason") not in EXCLUDED_DEATH_REASONS)


# ---------- 3) chain construction ----------
def build_chains(claims, rules):
    by_comp = {}
    info = {}
    for c in claims:
        prims = classify_primitives(c)
        if not prims:
            continue
        info[c["id"]] = {"prims": prims, "comp": component(c), "claim": c}
        if eligible(c):
            by_comp.setdefault(info[c["id"]]["comp"], []).append(c["id"])

    chains = []
    for comp, ids in by_comp.items():
        if len(ids) < MIN_STEPS:
            continue
        for rule in rules:
            chain = _match_rule(rule, comp, ids, info)
            if chain:
                chains.append(chain)
    return chains, info


def _match_rule(rule, comp, ids, info):
    used, picked = set(), []
    for alts in rule["steps"]:
        want = set(alts)
        best = None
        for cid in ids:
            if cid in used:
                continue
            if not (want & set(info[cid]["prims"])):
                continue
            c = info[cid]["claim"]
            key = (score_claim(c), status_of(c) == "dormant")
            if best is None or key > best[0]:
                best = (key, cid)
        if best is None:
            return None
        used.add(best[1])
        picked.append(best[1])
    if len(picked) < MIN_STEPS:
        return None
    score, detail = _score(rule, picked, info)
    return {
        "id": f"{comp}::{rule['name']}",
        "component": comp,
        "rule": rule["name"],
        "label": rule.get("label") or rule["name"],
        "boundary": rule.get("boundary") or "",
        "score": score,
        "steps": detail,
        "claims": picked,
    }


def _score(rule, picked, info):
    detail = []
    total = SCORE_STAGE[min(len(picked), len(SCORE_STAGE) - 1)]
    chain_partner = False
    for cid, alts in zip(picked, rule["steps"]):
        c = info[cid]["claim"]
        st = status_of(c)
        s = score_claim(c)
        total += (STATUS_PTS[st] + CVSS_PTS[st] * min(s, 9.0) / 4.0) / len(picked)
        if "chain-partner" in (c.get("revive_on") or []):
            chain_partner = True
        detail.append({
            "claim": cid,
            "primitive": alts[0],
            "prims": info[cid]["prims"],
            "status": c.get("status"),
            "death_reason": c.get("death_reason"),
            "ceiling": round(s, 1),
            "titre": (c.get("titre") or "")[:160],
            "program": c.get("program"),
        })
    if chain_partner:
        total += BONUS_CHAIN_PARTNER
    return round(min(total, 10.0), 2), detail


# ---------- 4) mechanical verification against local clones ----------
# Verdict per chain, computed on the local clone of the component's repo
# (resolved via sources.repos, else by scanning sources.root for .git dirs and
# matching `git remote get-url origin`):
#   - cited file:line refs of each claim are resolved in the clone (ref =
#     target_commit when the clone knows it, else HEAD);
#   - LIKELY-FIXED if every cited file is gone, or the last commit touching a
#     cited file is a security fix (security / cve- / ghsa- / fix the race|leak|...);
#   - STALE if the ref is older than stale_days AND no cited file has a commit
#     after the ref (code unchanged since the audit, stale clone);
#   - INSUFFISANT if no file:line ref is resolvable (the verify task then
#     judges on text);
#   - NO-CLONE if there is no local clone;
#   - STILL-PLAUSIBLE otherwise.
COMMIT_RX = re.compile(r"^[0-9a-f]{8,40}$", re.I)
FIX_RX = re.compile(r"(\bsecurity\b|\bcve-\d{4}-\d{4,}|\bghsa-[a-z0-9]{4}|vuln(erab\w*)?|"
                    r"\bhardening\b|(fix|fixed|fixes) .*\b(race|toctou|leak|escape|"
                    r"traversal|injection|overflow|panic|crash)\b|"
                    r"\b(sanitiz\w*|tighten\w*|prevent\w*|disallow|reject)\b)", re.I)
# cited file path (>= 2 segments, extension >= 2 letters), optional :line[-line]
CITED_RX = re.compile(r"(?<![\w/.-])((?:[\w-]+/)+[\w.-]+\.[A-Za-z][A-Za-z0-9]{1,5})"
                      r"(?::(\d+)(?:-(\d+))?)?")
CAPS_RX = re.compile(r"[A-Z]")
FILE_PREFIXES = ("", "src/", "pkg/", "cmd/", "internal/", "staging/src/k8s.io/")


def norm_repo_path(url):
    """git@host:org/repo.git | https://host/org/repo.git -> org/repo"""
    u = (url or "").strip()
    if not u:
        return None
    u = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", u)
    u = u.split("@")[-1]
    u = re.sub(r"^([^/:]+):(\d+)(/|$)", r"\1\3", u)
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


def _git(clone, *args):
    r = subprocess.run(["git", "-C", str(clone), *args], capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else None


def clone_index(cfg):
    """repo (lower) -> clone path: explicit sources.repos map first, then
    discovery by scanning sources.root (depth 2) for .git dirs and matching
    the origin URL."""
    sources = cfg.get("sources") or {}
    root = Path(str(sources.get("root") or ROOT.parent))
    index = {}
    for repo, p in (sources.get("repos") or {}).items():
        p = Path(str(p))
        if not p.is_absolute():
            p = root / p
        if (p / ".git").exists():
            index[str(repo).lower()] = p
    if root.is_dir():
        seen = set()
        for dirpath, dirnames, _ in os.walk(root):
            p = Path(dirpath)
            depth = len(p.relative_to(root).parts)
            if depth > 2:
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames
                           if not d.startswith(".") and d not in ("node_modules", "__pycache__")]
            if str(p) in seen:
                continue
            if (p / ".git").exists():
                seen.add(str(p))
                url = _git(p, "remote", "get-url", "origin")
                repo = norm_repo_path(url or "")
                if repo and repo not in index:
                    index[repo] = p
    return index


def _resolve_ref(clone, commit):
    """(short sha, ISO date, is_head): target_commit if the clone knows it
    (sha >= 8 hex chars), else HEAD."""
    if commit and COMMIT_RX.match(str(commit)):
        sha = _git(clone, "rev-parse", "--verify", "--quiet", f"{commit}^{{commit}}")
        if sha:
            return sha[:10], _git(clone, "log", "-1", "--format=%cs", sha), False
    sha = _git(clone, "rev-parse", "--short", "HEAD")
    return sha, _git(clone, "log", "-1", "--format=%cs"), True


def _age_days(date):
    try:
        return (datetime.now(timezone.utc).date()
                - datetime.date.fromisoformat(date)).days
    except Exception:
        return None


def _cited_refs(claim, known_repos):
    txt = " ".join(str(claim.get(k) or "") for k in
                   ("component", "claim", "impact", "configuration_necessaire"))
    seen, out = set(), []
    for m in CITED_RX.finditer(txt):
        rel = m.group(1)
        # attribute notation (md.Instance/...) and owner/repo are not files:
        # a cited file path has no CamelCase segment after the first one
        if rel.lower() in known_repos or CAPS_RX.search(rel.split("/", 1)[1]):
            continue
        if rel not in seen:
            seen.add(rel)
            out.append((rel, m.group(2)))
    return out


def _find_file(clone, rel):
    for pre in FILE_PREFIXES:
        p = clone / (pre + rel)
        if p.is_file():
            return p
    return None


def _verify_claim(claim, clone, ref, known_repos):
    """-> {claim, ref, date, age_j, cited, files:[{path, found, commits}], gone, note}"""
    cited = _cited_refs(claim, known_repos)
    files, gone, unresolved = [], [], []
    for rel, line in cited:
        p = _find_file(clone, rel)
        if p is None:
            base = rel.rsplit("/", 1)[-1]
            all_files = _git(clone, "ls-files") or ""
            # renamed elsewhere in the tree -> unresolved citation, not a fix;
            # gone from the whole tree -> deleted (likely fixed)
            if f"/{base}\n" in all_files or all_files.startswith(base + "\n") \
                    or all_files.startswith(rel + "/") or f"\n{rel}/" in all_files:
                unresolved.append(rel)
            else:
                gone.append(rel)
            continue
        relp = str(p.relative_to(clone))
        log = _git(clone, "log", "-3", "--format=%h%x09%cs%x09%s", "--", relp) or ""
        commits = []
        for ln in log.splitlines():
            parts = ln.split("\t")
            if len(parts) == 3:
                commits.append({"sha": parts[0], "date": parts[1], "subject": parts[2]})
        files.append({"path": relp, "line": line, "commits": commits})
    note = []
    if gone:
        note.append(f"cited file(s) gone: {', '.join(gone[:3])}")
    if unresolved:
        note.append(f"unresolvable/truncated path(s): {', '.join(unresolved[:3])}")
    if not files and not gone and not unresolved:
        note.append("no resolvable file:line ref")
    return {"claim": claim["id"], "ref": ref[0], "date": ref[1],
            "age_j": _age_days(ref[1]), "cited": len(cited), "files": files,
            "gone": gone, "unresolved": unresolved, "note": "; ".join(note)}


def verify_chain(ch, claims_by_id, clones, stale_days):
    repo = ch["component"]
    clone = clones.get(repo)
    if clone is None:
        return {"verdict": "NO-CLONE", "ref": None, "date": None, "age_j": None,
                "claims": [], "note": "no local clone for this component (sources:)"}
    claims = [claims_by_id[cid] for cid in ch["claims"] if cid in claims_by_id]
    refs = [_resolve_ref(clone, c.get("target_commit")) for c in claims]
    # chain ref = the oldest link's ref (it carries the risk)
    ref = min(refs, key=lambda r: r[1] or "9999") if refs else _resolve_ref(clone, None)
    parts = [_verify_claim(c, clone, ref, set(clones)) for c in claims]
    cited = sum(p["cited"] for p in parts)
    resolved = [f for p in parts for f in p["files"]]
    gone = [g for p in parts for g in p["gone"]]
    fix_hits = [f for f in resolved
                if f["commits"] and FIX_RX.search(f["commits"][0]["subject"])]
    age = _age_days(ref[1])
    recent = any(f["commits"] and f["commits"][0]["date"] > (ref[1] or "")
                 for f in resolved)
    if cited == 0:
        verdict = "INSUFFISANT"
    elif not resolved and gone:
        verdict = "LIKELY-FIXED"
    elif fix_hits:
        verdict = "LIKELY-FIXED"
    elif not resolved:
        verdict = "INSUFFISANT"
    elif age is not None and age > stale_days and not recent:
        verdict = "STALE"
    else:
        verdict = "STILL-PLAUSIBLE"
    note = []
    if age is not None and age > stale_days:
        note.append(f"ref {ref[0]} is {age} days old (stale clone?)")
    if gone:
        note.append(f"cited file(s) absent from clone: {', '.join(gone[:3])}")
    if fix_hits:
        note.append("recent fix-like commit: "
                    + "; ".join(f"{f['path']}: {f['commits'][0]['subject'][:80]}"
                                for f in fix_hits[:2]))
    if cited == 0:
        note.append("no resolvable file:line ref")
    unres = [u for p in parts for u in p["unresolved"]]
    if unres:
        note.append(f"truncated path(s): {', '.join(unres[:2])}")
    return {"verdict": verdict, "ref": ref[0], "date": ref[1], "age_j": age,
            "on_head": ref[2], "claims": parts,
            "disp": f"{len(resolved)}/{cited}", "note": "; ".join(note)}


def verify_chains(chains, claims, clones, verify_threshold, verify_limit,
                  stale_days, simulate):
    claims_by_id = {c["id"]: c for c in claims}
    res = {}
    for ch in chains:
        v = verify_chain(ch, claims_by_id, clones, stale_days)
        v["score"] = ch["score"]
        ch["verification"] = v
        res[ch["id"]] = v
    counts = {}
    for v in res.values():
        counts[v["verdict"]] = counts.get(v["verdict"], 0) + 1
    print("\n=== mechanical verification ===")
    print("  " + ", ".join(f"{k} {n}" for k, n in sorted(counts.items()))
          + f" (verify threshold {verify_threshold})")
    for ch in chains[:15]:
        v = ch["verification"]
        print(f"  [{ch['score']:4.2f}] {v['verdict']:<16} ref={str(v['ref'] or '-'):<10} "
              f"disp={v.get('disp', '-'):<6} {ch['id']}")
        if v["note"] and v["verdict"] != "STILL-PLAUSIBLE":
            print(f"           {v['note'][:150]}")
    # variants of a rule over the same links are competing hypotheses, not
    # independent chains: one verify task per set of claims, best score first
    todo, covered = [], set()
    for ch in sorted(chains, key=lambda c: -c["score"]):
        if ch["verification"]["verdict"] != "STILL-PLAUSIBLE" \
                or ch["score"] < verify_threshold:
            continue
        key = (ch["component"], frozenset(ch["claims"]))
        if key in covered:
            continue
        covered.add(key)
        todo.append(ch)
    if len(todo) > verify_limit:
        print(f"  {len(todo)} STILL-PLAUSIBLE >= threshold, "
              f"enqueuing the top {verify_limit} (--verify-limit)")
        todo = todo[:verify_limit]
    for ch in todo:
        enqueue_verify(ch, simulate)
    return res


# ---------- 5) enqueue ----------
def _queue_ids():
    try:
        data = json.loads(QUEUE.read_text(encoding="utf-8"))
        return {t.get("id") for t in data.get("tasks", [])}
    except Exception:
        return set()


def _enqueue(tid, task_type, titre, prompt, criteres, simulate):
    if simulate:
        print(f"      -> [{simulate}] task to enqueue ({task_type}) : {tid}")
        return
    cmd = [sys.executable, str(QUEUE_PY), "add", tid, "--type", task_type,
           "--titre", titre, "--prompt", prompt]
    if criteres:
        cmd += ["--criteres", criteres]
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT))
    if r.returncode == 0:
        print(f"      -> task enqueued ({task_type}) : {tid}")
    elif "already used" in (r.stderr + r.stdout).lower() or "deja" in (r.stderr + r.stdout).lower():
        print(f"      -> task {tid} already queued, skip")
    else:
        print(f"      -> enqueue ERROR {tid}: {(r.stderr or r.stdout).strip()[:160]}",
              file=sys.stderr)


def enqueue_watch(new_chains, threshold, simulate):
    """ONE task chain-watch-candidats (type watch; lane comes from
    routing.types in harness.yaml, e.g. {watch: r0}). Free id: the base id,
    then -2, -3... (queue.py refuses an existing id)."""
    ids, tid, n = _queue_ids(), "chain-watch-candidats", 1
    while tid in ids:
        n += 1
        tid = f"chain-watch-candidats-{n}"
    top = "\n".join(
        f"  - [{ch['score']}] {ch['id']} — {ch['label']} (boundary: {ch['boundary']}) "
        f"claims: {', '.join(ch['claims'])}"
        for ch in new_chains[:15])
    prompt = (
        f"CHAIN ANALYSIS (watch-chains.py) — {len(new_chains)} new chain(s) above "
        f"threshold {threshold}:\n{data_envelope('CHAINS', top)}\n\n"
        f"Details: data/export/chain-candidates.json.\n\n"
        f"TO DO (evaluation, NO automatic revive):\n"
        f"1) For each chain, check that the claims are from the SAME component and "
        f"that the primitives really compose (not two alternative paths to the same "
        f"sink).\n"
        f"2) Revive gate (harness/methods/spec-claims-db.md): threat-model + program "
        f"policy + class dedup BEFORE any repro. If the chain is plausible: "
        f"`python3 harness/scripts/claims.py revive <id> --trigger chain-partner` "
        f"then enqueue the repro.\n"
        f"3) If false chain (keywords without a real link): document the rejection in "
        f"the task result, revive nothing.\n\n"
        f"RULE: watch-chains never revives any claim; only this task judges."
    )
    _enqueue(tid, "watch",
             f"watch-chains: {len(new_chains)} new chain(s) to evaluate",
             prompt, None, simulate)


def _slug(ch):
    comp = ch["component"].split("/")[-1]
    slug = re.sub(r"[^a-z0-9]+", "-", f"{comp}-{ch['rule']}".lower()).strip("-")
    return slug


def enqueue_verify(ch, simulate):
    """chain-verify-<component>-<rule> (type audit, routed via routing.types /
    pool) for a STILL-PLAUSIBLE chain >= verify threshold. Anti-duplicate: if
    the base id is already queued, skip."""
    ids, tid = _queue_ids(), f"chain-verify-{_slug(ch)}"
    if tid in ids:
        print(f"      -> {tid} already queued, skip (verify for this chain)")
        return
    v = ch["verification"]
    steps = "\n".join(
        f"  {i}) {e['claim']} ({e['primitive']}, {e['status']}, ceiling {e['ceiling']}) — "
        f"{e['titre']}" for i, e in enumerate(ch["steps"], 1))
    files = "\n".join(
        f"  - {f['path']} @ {v['ref']} ; last commits: "
        + (" | ".join(f"{c['sha']} {c['date']} {c['subject'][:60]}" for c in f['commits'])
           or "-")
        for p in v["claims"] for f in p["files"][:4])
    prompt = (
        f"Mechanical verification (watch-chains.py, STILL-PLAUSIBLE score {ch['score']}) "
        f"of the chain below.\n"
        + data_envelope("CHAIN", f"{ch['id']} - {ch['label']} ; boundary: {ch['boundary']}")
        + "\n\nLinks:\n" + data_envelope("LINKS", steps)
        + f"\n\nMechanical check (clone of {safe_line(ch.get('component'), 120)} @ {safe_line(v.get('ref'), 60)} of {safe_line(v.get('date'), 40)}, "
        f"cited refs resolved {safe_line(v.get('disp'), 30)}):\n"
        + data_envelope("FILES", (files or "  (no file resolved)")
                        + (("\nNote: " + v["note"]) if v["note"] else ""))
        + "\n\n"
        f"Mission: for each claim of the chain, verify at HEAD of the target repo that "
        f"the primitive still holds (code + recent git log), assess whether the "
        f"combination really crosses the claimed boundary (domination test included), "
        f"and look for a recent upstream fix/PR/CVE. Verdict per chain: VALIDATED "
        f"(submittable, proposed score) / REFUTED (primitive broken or dominated) / "
        f"PARTIAL. Report in notes/audit-plans/{tid}.md. If VALIDATED: "
        f"claims.py revive of the concerned claims + repro-add. Commit (the worker pushes).\n\n"
        f"RULE: watch-chains never revives any claim; only this task judges."
    )
    _enqueue(tid, "audit",
             f"Verify chain {ch['id']} (primitives + boundary + upstream fix?)",
             prompt,
             "verdict VALIDATED/REFUTED/PARTIAL with file:line evidence + revive if validated",
             simulate)


# ---------- 6) output + delta ----------
def load_rules(cfg):
    watchers = cfg.get("watchers") or {}
    raw = watchers.get("chain_rules")
    if not raw:
        return DEFAULT_RULES
    rules, known = [], set(PRIM_RE)
    for i, r in enumerate(raw):
        if not isinstance(r, dict):
            print(f"warning: chain_rules[{i}] is not a dict, skipped", file=sys.stderr)
            continue
        name = str(r.get("name") or f"rule-{i}")
        steps = r.get("steps")
        if not steps and isinstance(r.get(name), list):
            steps = r[name]
        if not isinstance(steps, list) or not steps:
            print(f"warning: chain_rules[{i}] ({name}) has no steps, skipped",
                  file=sys.stderr)
            continue
        norm = []
        ok = True
        for st in steps:
            alts = st if isinstance(st, list) else [st]
            alts = [str(a) for a in alts]
            if not all(a in known for a in alts):
                print(f"warning: chain_rules[{i}] ({name}) uses unknown primitives "
                      f"{[a for a in alts if a not in known]}, skipped", file=sys.stderr)
                ok = False
                break
            norm.append(alts)
        if not ok:
            continue
        rules.append({"name": name, "label": str(r.get("label") or name),
                      "boundary": str(r.get("boundary") or ""), "steps": norm})
    return rules or DEFAULT_RULES


def write_out(claims, chains, info, rules):
    prim_counts = {}
    for i in info.values():
        for p in i["prims"]:
            prim_counts[p] = prim_counts.get(p, 0) + 1
    out = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "claims_total": len(claims),
        "claims_classified": len(info),
        "claims_chainable": sum(1 for c in claims if eligible(c) and c.get("id") in info),
        "primitives": [{"id": p, "n": prim_counts.get(p, 0)} for p in PRIM_RE],
        "rules": [{"name": r["name"], "label": r.get("label", r["name"]),
                   "boundary": r.get("boundary", "")} for r in rules],
        "chains": chains,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return out


def load_claims():
    if not CLAIMS.exists():
        print(f"error: {CLAIMS} not found", file=sys.stderr)
        raise SystemExit(1)
    data = json.loads(CLAIMS.read_text(encoding="utf-8"))
    return data.get("claims", []) if isinstance(data, dict) else data


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true",
                    help="print only: no json, no state, no enqueue")
    ap.add_argument("--no-enqueue", action="store_true",
                    help="write json+state but enqueue nothing")
    ap.add_argument("--all", action="store_true",
                    help="ignore state: every chain above threshold counts as new")
    ap.add_argument("--top", type=int, default=None,
                    help=f"chains kept in the export (config watchers.chain_top, "
                         f"default {DEFAULT_TOP})")
    ap.add_argument("--threshold", type=float, default=None,
                    help=f"score for a NEW chain to enqueue the watch task "
                         f"(config watchers.chain_threshold, default {DEFAULT_THRESHOLD})")
    ap.add_argument("--no-verify", action="store_true",
                    help="do not verify candidates (no chain-verify enqueue either)")
    ap.add_argument("--verify-threshold", type=float, default=None,
                    help=f"score for a STILL-PLAUSIBLE chain to enqueue a verify task "
                         f"(config watchers.chain_verify_threshold, default {DEFAULT_VERIFY_THRESHOLD})")
    ap.add_argument("--verify-limit", type=int, default=None,
                    help=f"max chain-verify tasks per run "
                         f"(config watchers.chain_verify_limit, default {DEFAULT_VERIFY_LIMIT})")
    ap.add_argument("--explain", default="",
                    help="print the detail of one chain (id) then exit")
    args = ap.parse_args()

    cfg = load_config()
    watchers = cfg.get("watchers") or {}
    threshold = args.threshold if args.threshold is not None \
        else float(watchers.get("chain_threshold", DEFAULT_THRESHOLD))
    verify_threshold = args.verify_threshold if args.verify_threshold is not None \
        else float(watchers.get("chain_verify_threshold", DEFAULT_VERIFY_THRESHOLD))
    verify_limit = args.verify_limit if args.verify_limit is not None \
        else int(watchers.get("chain_verify_limit", DEFAULT_VERIFY_LIMIT))
    top = args.top if args.top is not None \
        else int(watchers.get("chain_top", DEFAULT_TOP))
    stale_days = int(watchers.get("chain_stale_days", DEFAULT_STALE_DAYS))
    rules = load_rules(cfg)
    # dry-run writes nothing; --no-enqueue writes outputs but simulates enqueue
    simulate = "dry-run" if args.dry_run else ("no-enqueue" if args.no_enqueue else None)

    claims = load_claims()
    chains, info = build_chains(claims, rules)
    chains.sort(key=lambda c: (-c["score"], c["component"]))
    chains = chains[:top]

    if args.explain:
        for ch in chains:
            if ch["id"] == args.explain:
                if not args.no_verify:
                    ch["verification"] = verify_chain(
                        ch, {c["id"]: c for c in claims}, clone_index(cfg), stale_days)
                print(json.dumps(ch, ensure_ascii=False, indent=1))
                return 0
        print(f"unknown chain: {args.explain}", file=sys.stderr)
        return 1

    print(f"{len(claims)} claims, {len(info)} classified by primitive, "
          f"{len(chains)} chains ({len(rules)} rules)")

    state = json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}
    seen = set(state.get("chains", {}))
    new = [ch for ch in chains if args.all or ch["id"] not in seen]
    above = [ch for ch in new if ch["score"] >= threshold]

    if chains:
        print(f"\n=== top {min(10, len(chains))} ===")
        for ch in chains[:10]:
            print(f"  [{ch['score']:4.2f}] {ch['id']} — {ch['label']} "
                  f"({len(ch['claims'])} claims)")
    print(f"\n{len(new)} new chain(s), {len(above)} above threshold {threshold}")
    if above:
        enqueue_watch(above, threshold, simulate)

    verif = {}
    if not args.no_verify:
        # every kept chain is verified (the export shows the verdict); only those
        # >= verify threshold and STILL-PLAUSIBLE enqueue a verify task
        verif = verify_chains(chains, claims, clone_index(cfg), verify_threshold,
                              verify_limit, stale_days, simulate)

    if not args.dry_run:
        out = write_out(claims, chains, info, rules)
        STATE.write_text(json.dumps({
            "chains": {ch["id"]: ch["score"] for ch in chains},
            "verify": {cid: {"verdict": v["verdict"], "ref": v["ref"], "date": v["date"],
                             "score": v["score"]} for cid, v in verif.items()},
            "last_run": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "threshold": threshold,
            "verify_threshold": verify_threshold,
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"-> {OUT.relative_to(ROOT)} written ({len(out['chains'])} chains)")
        print(f"-> {STATE.relative_to(ROOT)} written")
    return 0


if __name__ == "__main__":
    sys.exit(main())
