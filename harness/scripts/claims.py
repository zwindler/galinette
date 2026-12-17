#!/usr/bin/env python3
"""claims.py - claims store: JSON + CLI (spec: harness/methods/spec-claims-db.md).

Source of truth: data/claims.json (committed, diffable).
All writes go through this script (schema validation + atomic write).
Never edit by hand.

Usage:
  claims.py list [--status S[,S]] [--target R] [--classe C] [--revive T] [--program P]
  claims.py show <id>
  claims.py add <id> --target org/repo [k=v ...]
  claims.py set <id> k=v [k=v ...]
  claims.py admit <id> --ceiling N [--rationale txt]
  claims.py kill <id> --reason R [--stage S] [--detail txt] [--revive T[,T]]
  claims.py revive <id> --trigger T --why txt
  claims.py promote <id> --finding <fid>
  claims.py attempt <id> --actor A --action txt --outcome txt
  claims.py coverage-add <id> [k=v ...]  /  claims.py coverage [--target R]
  claims.py dupes [--target R]
  claims.py cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:L'   # e.g. 6.5
  claims.py stats
  claims.py validate
"""

import argparse
import fcntl
import hashlib
import json
import math
import os
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import author_labels, check_id, repo_root, load_config  # noqa: E402

ROOT = repo_root()
DB_PATH = ROOT / "data" / "claims.json"
FINDINGS_PATH = ROOT / "data" / "export" / "findings.json"

_CFG = load_config()
PROGRAMS = _CFG.get("programs") or {}

STATUS = ["spotted", "admitted", "repro", "promoted", "dead", "dormant"]
REACH = ["remote-unauth", "remote-auth", "local", "internal", "unknown"]
EXPLOIT_STATE = ["spotted", "controlled-input", "primitive-reached",
                 "mitigations-mapped", "blocked", "exploited"]
DEATH_STAGE = ["admission", "validation", "repro", "ce", "maintainer",
               "import"]
REVIVE_ON = ["new-reach", "new-primitive", "default-change",
             "infra-available", "chain-partner", "threat-model-change",
             "new-technique", "upstream-cve"]
SOURCE = ["agent", "import", "manual"]
DEAD_REASONS = ["false-positive", "wrong-boundary", "dominated",
                "duplicate", "mitigated", "upstream-fixed", "abandoned"]
DORMANT_REASONS = ["unreachable", "needs-primitive", "needs-infra",
                   "config-dependent", "insufficient-impact"]
DEATH_REASON = DEAD_REASONS + DORMANT_REASONS
COV_TECHNIQUE = ["sweep", "hypothesis", "transversal", "targeted", "pass"]
COV_RESULT = ["clean", "leads", "partial"]

CLAIM_FIELDS = {
    "id": str, "titre": str, "target_repo": str, "target_commit": str,
    "program": str, "component": str, "classe": str, "mode": str,
    "claim": str, "scenario": str, "status": str,
    "reach": str, "privilege_requis": str,
    "configuration_necessaire": str, "impact": str,
    "ceiling_cvss": float, "ceiling_model": float, "ceiling_final": float,
    "ceiling_rationale": str, "cvss_vector": str, "ceiling_history": list,
    "exploit_state": str, "blocked_on": str,
    "death_reason": str, "death_stage": str, "death_detail": str,
    "matched_class": str, "legacy_verdict": str,
    "revive_on": list, "duplicates_of": str, "finding_id": str,
    "source": str, "source_file": str, "audit_run": str,
    "author": str, "prompt_id": str, "run_id": str,
    "attempts": list, "fingerprint": str,
    "created_at": str, "updated_at": str,
}

# Canonical author labels come from harness.yaml (authors: + lanes models +
# runtimes names, see config.author_labels); historical aliases via
# author_aliases:. Nothing model-specific is hardcoded here.
def _cfg():
    try:
        from config import load_config
        return load_config()
    except Exception:
        return {}

AUTHOR_ALIASES = dict((_cfg().get("author_aliases") or {}))
AUTHORS = author_labels(_cfg())

# CVSS 3.x: base metric weights (score computed from the vector).
_CVSS31 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS31_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
COVERAGE_FIELDS = {
    "id": str, "target_repo": str, "target_commit": str, "scope": str,
    "technique": str, "result": str, "source_file": str, "date": str,
    "author": str,
    # Sweep manifest (2026-12-05, discovery gate concept, adapted
    # to code audits): a zone is declared covered-without-issue
    # (result=clean) only with a discovery artifact. The
    # wordlist metric (>= 50 entries) is web-centric; the code-sweep
    # equivalent = file scope + traced hypotheses + exclusions.
    "files_swept": int,       # nb of non-test/non-doc files swept
    "sweep_manifest": str,    # scope: globs/paths/inline list
    "hypotheses_tested": int, # nb of traced hypotheses (0 if blind sweep)
    "non_tested": str,        # zones not swept + reason, or 'none'
}

# ---------- storage ----------


LOCK_PATH = DB_PATH.with_suffix(".lock")
_lock_fd = None


def load(lock=False):
    """lock=True : EXCLUSIVE flock taken at load time,
    released by save() - the whole read-modify-write cycle is then atomic
    across processes (the 2026-12-07 corruption came from a concurrent
    un-locked RMW: one worker overwrote the claims added by the other)."""
    global _lock_fd
    if lock:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _lock_fd = open(LOCK_PATH, "w")
        fcntl.flock(_lock_fd, fcntl.LOCK_EX)
    if not DB_PATH.exists():
        return {"version": 1, "claims": [], "coverage": []}
    with open(DB_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def save(db):
    global _lock_fd
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = DB_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(db, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    tmp.replace(DB_PATH)  # atomic write
    if _lock_fd is not None:
        fcntl.flock(_lock_fd, fcntl.LOCK_UN)
        _lock_fd.close()
        _lock_fd = None


def maybe_enqueue_admission(c):
    """Best-effort automatic admission handoff after a spotted claim write.

    queue.py's --respect-audits waits for an active audit task to finish so
    a sweep's claims are batched; with no audit (interactive/direct claims),
    the admission task is enqueued immediately. Never fail the claim write
    because of a queue problem."""
    if c.get("status") != "spotted":
        return
    queue_py = ROOT / "harness" / "scripts" / "queue.py"
    try:
        r = subprocess.run(
            [sys.executable, str(queue_py), "admit-sync", "--respect-audits"],
            capture_output=True, text=True, timeout=30)
    except Exception as e:  # pragma: no cover - defensive boundary
        print(f"warn: admit-sync failed: {e}", file=sys.stderr)
        return
    out = (r.stdout or "").strip()
    if out:
        print(out)
    if r.returncode != 0:
        err = (r.stderr or "").strip()
        print(f"warn: {err or out or 'admit-sync failed'}", file=sys.stderr)


def load_findings():
    if not FINDINGS_PATH.exists():
        return {"findings": []}
    with open(FINDINGS_PATH, encoding="utf-8") as fh:
        return json.load(fh)


# ---------- validation ----------

def validate(db, quiet=False):
    errs, warns = [], []
    ids = set()
    for c in db.get("claims", []):
        cid = c.get("id", "?")
        if cid in ids:
            errs.append(f"{cid}: duplicate id")
        ids.add(cid)
        for k, v in c.items():
            if k not in CLAIM_FIELDS:
                errs.append(f"{cid}: unknown field '{k}'")
                continue
            if v is None:
                continue
            t = CLAIM_FIELDS[k]
            if t is int and not isinstance(v, int):
                errs.append(f"{cid}: {k} must be int")
            elif t is float and not isinstance(v, (int, float)):
                errs.append(f"{cid}: {k} must be numeric")
            elif t is bool and not isinstance(v, bool):
                errs.append(f"{cid}: {k} must be boolean")
            elif t is str and not isinstance(v, str):
                errs.append(f"{cid}: {k} must be text")
            elif t is list and not isinstance(v, list):
                errs.append(f"{cid}: {k} must be a list")
        if c.get("status") and c["status"] not in STATUS:
            errs.append(f"{cid}: invalid status '{c['status']}'")
        if c.get("reach") and c["reach"] not in REACH:
            errs.append(f"{cid}: invalid reach '{c['reach']}'")
        if c.get("source") and c["source"] not in SOURCE:
            errs.append(f"{cid}: invalid source '{c['source']}'")
        if c.get("exploit_state") \
                and c["exploit_state"] not in EXPLOIT_STATE:
            errs.append(f"{cid}: invalid exploit_state "
                        f"'{c['exploit_state']}'")
        if c.get("death_reason"):
            if c["death_reason"] not in DEATH_REASON:
                errs.append(f"{cid}: invalid death_reason "
                            f"'{c['death_reason']}'")
            elif c.get("status") == "dead" \
                    and c["death_reason"] not in DEAD_REASONS:
                errs.append(f"{cid}: status=dead but reason "
                            f"'{c['death_reason']}' is dormant")
            elif c.get("status") == "dormant" \
                    and c["death_reason"] not in DORMANT_REASONS:
                errs.append(f"{cid}: status=dormant but reason "
                            f"'{c['death_reason']}' is terminal")
        if c.get("death_stage") and c["death_stage"] not in DEATH_STAGE:
            errs.append(f"{cid}: invalid death_stage "
                        f"'{c['death_stage']}'")
        if c.get("program") and PROGRAMS and c["program"] not in PROGRAMS:
            errs.append(f"{cid}: invalid program '{c['program']}'")
        for t in c.get("revive_on") or []:
            if t not in REVIVE_ON:
                errs.append(f"{cid}: revive_on '{t}' invalid")
        if c.get("ceiling_cvss") is not None \
                and not 0 <= c["ceiling_cvss"] <= 10:
            errs.append(f"{cid}: ceiling_cvss out of [0,10]")
        for k in ("ceiling_model", "ceiling_final"):
            if c.get(k) is not None and not 0 <= c[k] <= 10:
                errs.append(f"{cid}: {k} out of [0,10]")
        if c.get("ceiling_final") is not None \
                and c.get("ceiling_cvss") is not None \
                and abs(c["ceiling_final"] - c["ceiling_cvss"]) > 1e-9:
            warns.append(f"{cid}: ceiling_final != ceiling_cvss")
        if c.get("cvss_vector") and not re.match(
                r"^CVSS:[34]\.\d/", c["cvss_vector"]):
            warns.append(f"{cid}: cvss_vector not CVSS:3.x/4.x")
        if c.get("status") in ("dead", "dormant") \
                and not c.get("death_reason"):
            warns.append(f"{cid}: {c['status']} without death_reason")
        if c.get("status") == "dormant" and not c.get("revive_on"):
            warns.append(f"{cid}: dormant without revive_on "
                         f"(= misnamed dead)")
        if c.get("status") == "admitted" and c.get("ceiling_cvss") is None:
            warns.append(f"{cid}: admitted without ceiling_cvss")
        if c.get("status") == "promoted" and not c.get("finding_id"):
            errs.append(f"{cid}: promoted without finding_id")
        for a in c.get("attempts") or []:
            if not isinstance(a, dict):
                errs.append(f"{cid}: attempt not a dict")
    fdb = load_findings()
    fids = {f["id"] for f in fdb.get("findings", [])}
    for c in db.get("claims", []):
        if c.get("finding_id") and c["finding_id"] not in fids:
            errs.append(f"{c['id']}: unknown finding_id "
                        f"'{c['finding_id']}'")
        if c.get("duplicates_of") and c["duplicates_of"] not in ids:
            errs.append(f"{c['id']}: unknown duplicates_of "
                        f"'{c['duplicates_of']}'")
    cov_ids = set()
    for r in db.get("coverage", []):
        rid = r.get("id", "?")
        if rid in cov_ids:
            errs.append(f"coverage {rid}: duplicate id")
        cov_ids.add(rid)
        for k, v in r.items():
            if k not in COVERAGE_FIELDS:
                errs.append(f"coverage {rid}: unknown field '{k}'")
            elif v is not None and not isinstance(v, COVERAGE_FIELDS[k]):
                errs.append(f"coverage {rid}: {k} must be "
                            f"{COVERAGE_FIELDS[k].__name__}")
        if r.get("technique") and r["technique"] not in COV_TECHNIQUE:
            errs.append(f"coverage {rid}: invalid technique")
        if r.get("result") and r["result"] not in COV_RESULT:
            errs.append(f"coverage {rid}: invalid result")
    if warns and not quiet:
        print("WARNINGS:", file=sys.stderr)
        print("\n".join("  " + w for w in warns), file=sys.stderr)
    if errs and not quiet:
        print("ERRORS:", file=sys.stderr)
        print("\n".join("  " + e for e in errs), file=sys.stderr)
        sys.exit(1)
    return errs + warns


# ---------- mutations ----------

def coerce(field, value, fields):
    typ = fields[field]
    if typ is bool:
        if isinstance(value, bool):
            return value
        s = str(value).strip().lower()
        if s in ("1", "true", "yes", "y"):
            return True
        if s in ("0", "false", "", "none", "null"):
            return False
        raise SystemExit(f"{field}: boolean expected, got {value!r}")
    if typ is int:
        return int(value)
    if typ is float:
        return float(value)
    if typ is list:
        s = str(value).strip()
        if s.startswith("["):
            return json.loads(s)
        return [x.strip() for x in s.split(",") if x.strip()]
    return str(value)


def apply_kv(f, pairs, fields):
    for kv in pairs:
        k, sep, v = kv.partition("=")
        if not sep:
            raise SystemExit(f"k=v pair expected, got: {kv!r}")
        if k not in fields:
            raise SystemExit(f"unknown field: {k} "
                             f"(valid: {', '.join(fields)})")
        if v in ("", "null", "None"):
            f.pop(k, None)
        else:
            f[k] = coerce(k, v, fields)


def log_attempt(c, actor, action, outcome):
    c.setdefault("attempts", []).append({
        "date": date.today().isoformat(),
        "actor": actor, "action": action, "outcome": outcome})


def normalize_author(value):
    """Alias -> canonical label (config-driven, cf. config.author_canonical)."""
    v = str(value).strip()
    from config import author_canonical
    return author_canonical(v, _cfg())


def author_from_env():
    """Current model deduced from the worker environment (BK_MODEL /
    ACP_MODEL / BK_LANE -> harness.yaml lanes.<lane>.model)."""
    model = os.environ.get("BK_MODEL") or os.environ.get("ACP_MODEL")
    if not model:
        lane = os.environ.get("BK_LANE")
        if lane:
            model = ((_CFG.get("lanes") or {}).get(lane) or {}).get("model")
    return normalize_author(model) if model else None


def set_claim_author(c):
    """Normalizes a claim's author; env fallback; warn if non-canonical."""
    a = c.get("author") or author_from_env()
    if not a:
        return
    a = normalize_author(a)
    if a not in AUTHORS:
        print(f"warn: {c.get('id')}: non-canonical author '{a}' "
              f"(known: {', '.join(sorted(AUTHORS))})", file=sys.stderr)
    c["author"] = a


def _cvss_roundup(x):
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss31_base_score(vector):
    """CVSS 3.0/3.1 base score computed from the vector; None if the
    vector is not computable (4.0, missing metrics, format)."""
    if not isinstance(vector, str) or not vector.startswith(
            ("CVSS:3.0/", "CVSS:3.1/")):
        return None
    parts = {}
    for seg in vector.split("/")[1:]:
        if ":" in seg:
            k, v = seg.split(":", 1)
            parts[k.upper()] = v.upper()
    try:
        scope = parts["S"]
        av = _CVSS31["AV"][parts["AV"]]
        ac = _CVSS31["AC"][parts["AC"]]
        pr = _CVSS31_PR[scope][parts["PR"]]
        ui = _CVSS31["UI"][parts["UI"]]
        c = _CVSS31["C"][parts["C"]]
        i = _CVSS31["I"][parts["I"]]
        a = _CVSS31["A"][parts["A"]]
    except KeyError:
        return None
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _cvss_roundup(min(impact + expl, 10))
    return _cvss_roundup(min(1.08 * (impact + expl), 10))


def check_cvss(c, strict=False):
    """Vector <-> score consistency. strict: error (SystemExit) if the gap
    is > 0.1 (admit refuses an arithmetically wrong rating)."""
    vec = c.get("cvss_vector")
    score = c.get("ceiling_cvss")
    if not vec or score is None:
        return None
    base = cvss31_base_score(vec)
    if base is None:
        print(f"warn: {c.get('id')}: vector not computable: {vec}",
              file=sys.stderr)
        return None
    if abs(base - float(score)) > 0.1:
        msg = (f"{c.get('id')}: vector {vec} -> score {base:.1f}, "
               f"but ceiling {float(score):.1f}")
        if strict:
            raise SystemExit("CVSS inconsistency: " + msg
                             + " (fix the vector/score or use --force)")
        print("warn: " + msg, file=sys.stderr)
    return base


def sync_ceilings(c, new_value):
    """Updates ceiling_cvss/ceiling_final while preserving ceiling_model
    (the model's original estimate, immutable)."""
    old = c.get("ceiling_cvss")
    if c.get("ceiling_model") is None and old is not None:
        c["ceiling_model"] = old
    c["ceiling_cvss"] = new_value
    c["ceiling_final"] = new_value
    return old


# ---------- commands ----------

def cmd_list(args):
    db = load()
    rows = db["claims"]
    if not rows:
        print("(no claim)")
        return
    if args.status:
        wanted = set(args.status.split(","))
        rows = [c for c in rows if c.get("status") in wanted]
    if args.target:
        rows = [c for c in rows if c.get("target_repo") == args.target]
    if args.classe:
        rows = [c for c in rows if c.get("classe") == args.classe]
    if args.revive:
        rows = [c for c in rows if args.revive in (c.get("revive_on") or [])]
    if args.program:
        rows = [c for c in rows if c.get("program") == args.program]
    for c in rows:
        print(f"{c['id']:50} {c.get('status', '?'):9} "
              f"ceil={str(c.get('ceiling_cvss') or '-'):>4} "
              f"{c.get('target_repo', '-'):30} "
              f"{(c.get('classe') or '-')[:22]:22} "
              f"{c.get('death_reason') or ''}")


def cmd_show(args):
    for c in load()["claims"]:
        if c["id"] == args.id:
            print(json.dumps(c, indent=2, ensure_ascii=False))
            return
    raise SystemExit(f"not found: {args.id}")


# ---------- fingerprint dedup (concept, original implementation) ----------
# Deterministic fingerprint of a claim: target + class + component (line
# refs stripped, case normalized). Complements `dupes`: a fingerprint
# match is an advisory SIGNAL left to the agent's judgment, never a
# forced collision; the fingerprint is recomputed on the fly for
# historical claims that lack the field.

def compute_fingerprint(c):
    def norm(s):
        s = (s or "").split("(")[0]
        s = re.sub(r":[0-9,\- ]+", "", s).lower()
        return re.sub(r"[^a-z0-9]+", "_", s).strip("_")
    key = "\x00".join([norm(c.get("target_repo")),
                       norm(c.get("classe"))[:40], norm(c.get("component"))])
    return "fp:" + hashlib.sha256(key.encode()).hexdigest()[:32]


def cmd_add(args):
    check_id(args.id)
    db = load(lock=True)
    if any(c["id"] == args.id for c in db["claims"]):
        raise SystemExit(f"id already present: {args.id}")
    c = {"id": args.id, "target_repo": args.target,
         "status": "spotted", "source": args.source or "agent",
         "created_at": date.today().isoformat()}
    apply_kv(c, args.kv, CLAIM_FIELDS)
    set_claim_author(c)
    c["fingerprint"] = compute_fingerprint(c)
    if c.get("ceiling_cvss") is not None:
        c.setdefault("ceiling_model", c["ceiling_cvss"])
        c["ceiling_final"] = c["ceiling_cvss"]
    check_cvss(c)
    db["claims"].append(c)
    validate(db)
    save(db)
    print(f"added: {args.id}")
    maybe_enqueue_admission(c)


def cmd_set(args):
    db = load(lock=True)
    c = next((x for x in db["claims"] if x["id"] == args.id), None)
    if not c:
        raise SystemExit(f"unknown id: {args.id}")
    old_ceiling = c.get("ceiling_cvss")
    apply_kv(c, args.kv, CLAIM_FIELDS)
    c["fingerprint"] = compute_fingerprint(c)
    if "author" in c:
        set_claim_author(c)
    if c.get("ceiling_cvss") != old_ceiling \
            and c.get("ceiling_cvss") is not None:
        if c.get("ceiling_model") is None and old_ceiling is not None:
            c["ceiling_model"] = old_ceiling
        c["ceiling_final"] = c["ceiling_cvss"]
        log_attempt(c, "claims.py", "set-ceiling",
                    f"{old_ceiling} -> {c['ceiling_cvss']}")
    check_cvss(c)
    validate(db)
    c["updated_at"] = date.today().isoformat()
    save(db)
    print(f"updated: {args.id}")
    maybe_enqueue_admission(c)


def cmd_admit(args):
    db = load(lock=True)
    c = next((x for x in db["claims"] if x["id"] == args.id), None)
    if not c:
        raise SystemExit(f"unknown id: {args.id}")
    if c.get("status") not in ("spotted", "repro"):
        raise SystemExit(f"{args.id}: status={c.get('status')} "
                         f"(admit expects spotted)")
    c["status"] = "admitted"
    old = sync_ceilings(c, args.ceiling)
    if args.rationale:
        c["ceiling_rationale"] = args.rationale
    log_attempt(c, args.actor or "agent", "admit",
                f"ceiling={args.ceiling}"
                + (f" (was {old})" if old is not None else ""))
    check_cvss(c, strict=not args.force)
    validate(db)
    c["updated_at"] = date.today().isoformat()
    save(db)
    print(f"admitted: {args.id} (ceiling={args.ceiling})")


def cmd_kill(args):
    db = load(lock=True)
    c = next((x for x in db["claims"] if x["id"] == args.id), None)
    if not c:
        raise SystemExit(f"unknown id: {args.id}")
    if args.reason not in DEATH_REASON:
        raise SystemExit(f"invalid reason: {args.reason} "
                         f"(valid: {', '.join(DEATH_REASON)})")
    c["death_reason"] = args.reason
    c["status"] = "dead" if args.reason in DEAD_REASONS else "dormant"
    if args.stage:
        if args.stage not in DEATH_STAGE:
            raise SystemExit(f"invalid stage: {args.stage}")
        c["death_stage"] = args.stage
    if args.detail:
        c["death_detail"] = args.detail
    if args.revive:
        c["revive_on"] = [t.strip() for t in args.revive.split(",")
                          if t.strip()]
    log_attempt(c, args.actor or "agent", "kill",
                f"{args.reason} -> {c['status']}"
                + (f" ({args.detail})" if args.detail else ""))
    validate(db)
    c["updated_at"] = date.today().isoformat()
    save(db)
    print(f"killed: {args.id} [{args.reason} -> {c['status']}]")


def cmd_revive(args):
    db = load(lock=True)
    c = next((x for x in db["claims"] if x["id"] == args.id), None)
    if not c:
        raise SystemExit(f"unknown id: {args.id}")
    if c.get("status") not in ("dormant", "dead"):
        raise SystemExit(f"{args.id}: status={c.get('status')} "
                         f"(revive expects dormant|dead)")
    if args.trigger not in REVIVE_ON:
        raise SystemExit(f"invalid trigger: {args.trigger} "
                         f"(valid: {', '.join(REVIVE_ON)})")
    old = c["status"]
    c["status"] = "spotted"
    c.pop("death_reason", None)   # history lives in attempts, not here
    c.pop("death_stage", None)
    log_attempt(c, args.actor or "agent", "revive",
                f"{old} -> spotted (trigger={args.trigger}): {args.why}")
    validate(db)
    c["updated_at"] = date.today().isoformat()
    save(db)
    print(f"revived: {args.id} ({args.trigger})")
    maybe_enqueue_admission(c)


def cmd_promote(args):
    db = load(lock=True)
    c = next((x for x in db["claims"] if x["id"] == args.id), None)
    if not c:
        raise SystemExit(f"unknown id: {args.id}")
    fdb = load_findings()
    if not any(f["id"] == args.finding for f in fdb.get("findings", [])):
        raise SystemExit(f"unknown finding: {args.finding}")
    c["status"] = "promoted"
    c["finding_id"] = args.finding
    log_attempt(c, args.actor or "agent", "promote",
                f"finding_id={args.finding}")
    validate(db)
    c["updated_at"] = date.today().isoformat()
    save(db)
    print(f"promoted: {args.id} -> finding {args.finding}")


def cmd_attempt(args):
    db = load(lock=True)
    c = next((x for x in db["claims"] if x["id"] == args.id), None)
    if not c:
        raise SystemExit(f"unknown id: {args.id}")
    log_attempt(c, args.actor or "agent", args.action, args.outcome)
    validate(db)
    c["updated_at"] = date.today().isoformat()
    save(db)
    print(f"attempt logged: {args.id}")


# ---------- coverage ----------

def sweep_artifact_missing(r):
    """Sweep manifest fields absent for a clean coverage (
    discovery gate concept, adapted to code sweeps: no finding
    != clean zone until the scope is documented)."""
    missing = []
    if not r.get("files_swept"):
        missing.append("files_swept=<nb of non-test/doc files swept>")
    if not r.get("sweep_manifest"):
        missing.append("sweep_manifest=<scope: globs/paths>")
    if r.get("hypotheses_tested") is None:
        missing.append("hypotheses_tested=<nb of traced hypotheses, 0 if blind>")
    if not r.get("non_tested"):
        missing.append("non_tested=<zones not swept + reason, or 'none'>")
    return missing


def cmd_coverage_add(args):
    db = load(lock=True)
    if any(r["id"] == args.id for r in db["coverage"]):
        raise SystemExit(f"coverage already present: {args.id}")
    r = {"id": args.id, "date": date.today().isoformat()}
    apply_kv(r, args.kv, COVERAGE_FIELDS)
    if r.get("result") == "clean":
        missing = sweep_artifact_missing(r)
        if missing:
            raise SystemExit(
                "coverage result=clean requires a sweep manifest "
                "(concept: no 'exhausted zone' without a discovery "
                "artifact); missing: " + "; ".join(missing))
    db["coverage"].append(r)
    validate(db)
    save(db)
    print(f"coverage added: {args.id}")


def cmd_coverage(args):
    db = load()
    rows = db["coverage"]
    if args.target:
        rows = [r for r in rows if r.get("target_repo") == args.target]
    for r in rows:
        print(f"{r['id']:30} {r.get('target_repo', '-'):30} "
              f"{str(r.get('target_commit') or '-')[:12]:12} "
              f"{r.get('technique', '-'):11} {r.get('result', '-'):8} "
              f"{r.get('scope', '-')}")


# ---------- views ----------

def _dedup_key(c):
    comp = (c.get("component") or "").split("(")[0]
    comp = re.sub(r":[0-9,-]+", "", comp).strip()
    return (c.get("target_repo") or "", comp.lower(),
            (c.get("classe") or "").lower()[:20])


def cmd_dupes(args):
    db = load()
    groups = {}
    for c in db["claims"]:
        if c.get("status") in ("dead",):
            continue
        groups.setdefault(_dedup_key(c), []).append(c)
    fdb = load_findings()
    for f in fdb.get("findings", []):
        comp = (f.get("component") or "").split("(")[0]
        comp = re.sub(r":[0-9,-]+", "", comp).strip()
        key = ("", comp.lower(), "")
        for k in list(groups):
            if k[1] and k[1] in comp.lower():
                groups[k].append({"id": f"[finding] {f['id']}",
                                  "status": f.get("status")})
    n = 0
    for k, cs in groups.items():
        live = {c["id"] for c in cs}
        if len(live) > 1:
            n += 1
            print(f"{k[0] or '?'} :: {k[1] or '?'} :: {k[2] or '-'}")
            for c in cs:
                print(f"   {c['id']:55} {c.get('status', '?')}")
    print(f"{n} suspect groups")
    # Fingerprint pass (2026-12-05, concept): exact twins
    # target+class+component, computed on the fly to also cover
    # historical claims without the field. Advisory signal: the match
    # goes to the agent's judgment, never a forced collision.
    fp_groups = {}
    for c in db["claims"]:
        if c.get("status") in ("dead",):
            continue
        fp_groups.setdefault(compute_fingerprint(c), []).append(c)
    m = 0
    for k, cs in fp_groups.items():
        if len({c["id"] for c in cs}) > 1:
            m += 1
            print(f"[fingerprint] {k}")
            for c in cs:
                print(f"   {c['id']:55} {c.get('status', '?')}")
    print(f"{m} fingerprint groups (exact target+class+component twins)")


def cmd_stats(args):
    db = load()
    from collections import Counter
    st = Counter(c.get("status") for c in db["claims"])
    dr = Counter(c.get("death_reason") for c in db["claims"]
                 if c.get("death_reason"))
    cl = Counter(c.get("classe") for c in db["claims"] if c.get("classe"))
    print(f"claims: {len(db['claims'])}  coverage: {len(db['coverage'])}")
    print("status:", dict(st))
    print("death_reason:", dict(dr))
    bands = Counter()
    for c in db["claims"]:
        s = c.get("ceiling_cvss")
        if s is None:
            continue
        bands["low<4" if s < 4 else "med4-6.9" if s < 7
              else "high7-8.9" if s < 9 else "crit9+"] += 1
    print("ceiling bands:", dict(bands))
    print("top classes:", cl.most_common(10))


def cmd_validate(args):
    db = load()
    issues = validate(db)
    if not issues:
        print("OK")


# ---------- main ----------

def cmd_cvss(args):
    score = cvss31_base_score(args.vector)
    if score is None:
        raise SystemExit(f"vector not computable (3.0/3.1 expected, "
                         f"complete base metrics): {args.vector}")
    print(score)


class HelpOnErrorParser(argparse.ArgumentParser):
    """Argparse only prints the usage line on error; agents read stderr -
    might as well put the full help there (examples included)."""
    def error(self, message):
        import sys as _sys
        self.print_help(_sys.stderr)
        self.exit(2, f"\nerror: {message}\n")


def main():
    p = HelpOnErrorParser(prog="claims.py", description=__doc__,
                          formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True,
                           parser_class=HelpOnErrorParser)

    s = sub.add_parser("list")
    s.add_argument("--status"); s.add_argument("--target")
    s.add_argument("--classe"); s.add_argument("--revive")
    s.add_argument("--program")
    s.set_defaults(fn=cmd_list)

    s = sub.add_parser("show"); s.add_argument("id")
    s.set_defaults(fn=cmd_show)

    s = sub.add_parser("add"); s.add_argument("id")
    s.add_argument("--target", required=True)
    s.add_argument("--source", choices=SOURCE, default="agent")
    s.add_argument("kv", nargs="*")
    s.set_defaults(fn=cmd_add)

    s = sub.add_parser("set"); s.add_argument("id")
    s.add_argument("kv", nargs="+")
    s.set_defaults(fn=cmd_set)

    s = sub.add_parser("admit"); s.add_argument("id")
    s.add_argument("--ceiling", type=float, required=True)
    s.add_argument("--rationale")
    s.add_argument("--actor")
    s.add_argument("--force", action="store_true",
                   help="accept a CVSS vector inconsistent with the score")
    s.set_defaults(fn=cmd_admit)

    s = sub.add_parser("kill"); s.add_argument("id")
    s.add_argument("--reason", required=True)
    s.add_argument("--stage", choices=DEATH_STAGE)
    s.add_argument("--detail")
    s.add_argument("--revive")
    s.add_argument("--actor")
    s.set_defaults(fn=cmd_kill)

    s = sub.add_parser("revive"); s.add_argument("id")
    s.add_argument("--trigger", required=True, choices=REVIVE_ON)
    s.add_argument("--why", required=True)
    s.add_argument("--actor")
    s.set_defaults(fn=cmd_revive)

    s = sub.add_parser("promote"); s.add_argument("id")
    s.add_argument("--finding", required=True)
    s.add_argument("--actor")
    s.set_defaults(fn=cmd_promote)

    s = sub.add_parser("attempt"); s.add_argument("id")
    s.add_argument("--actor")
    s.add_argument("--action", required=True)
    s.add_argument("--outcome", required=True)
    s.set_defaults(fn=cmd_attempt)

    s = sub.add_parser("coverage-add"); s.add_argument("id")
    s.add_argument("kv", nargs="*")
    s.set_defaults(fn=cmd_coverage_add)

    s = sub.add_parser("coverage")
    s.add_argument("--target")
    s.set_defaults(fn=cmd_coverage)

    s = sub.add_parser("dupes")
    s.add_argument("--target")
    s.set_defaults(fn=cmd_dupes)

    s = sub.add_parser("stats")
    s.set_defaults(fn=cmd_stats)

    s = sub.add_parser("cvss", aliases=["cvss31_base", "cvss31_base_score"],
                       help="CVSS 3.0/3.1 base score from a vector")
    s.add_argument("vector")
    s.set_defaults(fn=cmd_cvss)

    s = sub.add_parser("validate")
    s.set_defaults(fn=cmd_validate)

    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
