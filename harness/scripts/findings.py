#!/usr/bin/env python3
"""findings.py - findings source of truth: JSON + CLI (replaces YAML editing).

Source of truth: data/export/findings.json (committed, diffable).
All writes go through this script (schema validation + atomic write).
Only generated view: data/export/kanban.html (pre-commit hook).

Usage:
  findings.py list [--program P] [--status S] [--submitted 0|1]
  findings.py show <id>
  findings.py add <id> --program P [--status S] [k=v ...]
  findings.py set <id> k=v [k=v ...]     # k= (empty) or k=null deletes the field
  findings.py submit <id> --program P [--via operator] [k=v ...]
                                         # e.g. submit <id> --program ghsa \
                                         #     reference=<report-id> status=triage submitted_at=<date>
  findings.py rmsub <id> --program P [--via V]   # removes a submission
  findings.py ref <id> --url U [--kind K] [--relation R] [k=v ...]
  findings.py rm <id> [--yes]
  findings.py cvss 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'
                                         # computed base score (e.g. 9.8)
  findings.py score <id>                 # composite score calculation details
  findings.py rank [--program P] [--status S[,S]] [--limit N]  # sorted by composite score
                                         # e.g. rank --status contre_expertise --limit 3
  findings.py queue                      # required actions, grouped by state
  findings.py watch                      # unresolved upstream watch
  findings.py validate
  findings.py export                     # rewrites the normalized JSON
  findings.py stats [--program P]
"""

import argparse
import atexit
import fcntl
import json
import math
import os
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import check_id, repo_root, load_config  # noqa: E402

ROOT = repo_root()
DB_PATH = ROOT / "data" / "export" / "findings.json"
_CFG = load_config()
PROGRAMS = _CFG.get("programs") or {}
_PROGRAM_PREFIXES = list((_CFG.get("program_prefixes") or {}).items())
_PROGRAM_DEFAULT = _CFG.get("program_default") or (sorted(PROGRAMS)[0] if PROGRAMS else None)
LOCK_PATH = DB_PATH.with_suffix(".lock")
_lock_fd = None


def load():
    """EXCLUSIVE flock taken at load time and released by save() (or at
    process exit): the whole read-modify-write cycle of a CLI invocation is
    atomic across processes, so two lanes can never lose each other's
    updates (same pattern as claims.py)."""
    global _lock_fd
    if _lock_fd is None:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        _lock_fd = open(LOCK_PATH, "w")
        fcntl.flock(_lock_fd, fcntl.LOCK_EX)
    if not DB_PATH.exists():
        return {"version": 1, "programs": sorted(PROGRAMS), "findings": [],
                "techniques": [], "submissions": [], "upstream_refs": [],
                "audits": []}
    with open(DB_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def _release_lock():
    global _lock_fd
    if _lock_fd is not None:
        try:
            fcntl.flock(_lock_fd, fcntl.LOCK_UN)
            _lock_fd.close()
        except OSError:
            pass
        _lock_fd = None


atexit.register(_release_lock)


def save(db):
    # B4 (review 2026-12-12): the composite score is computed HERE only and
    # stamped into each finding, so every view (kanban, rank, export) reads
    # the same value instead of recomputing it with divergent coefficients.
    for f in db.get("findings", []):
        try:
            f["score"] = score_composite(f)
        except Exception:
            pass
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = DB_PATH.with_suffix(".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(db, fh, indent=1, ensure_ascii=False)
        fh.write("\n")
    tmp.replace(DB_PATH)
    _release_lock()

STATUS = ["candidat", "contre_expertise", "pret",
          "envoye", "triage", "fixe", "ferme", "hold"]
FINAL_STATUS = ["accepted", "duplicate", "wontfix", "informative",
                "spam", "withdrawn", "fixed", "bounty"]
REPRO_KIND = ["code", "e2e"]
UPSTREAM_RELATION = ["doublon", "fix_pending", "fix_merged", "precedent", "surveille"]
FAMILY_ROLES = ["primary", "instance"]

FINDING_FIELDS = {
    "id": str, "titre": str, "program": str, "audit": str, "component": str,
    "status": str, "final_status": str, "is_novel": bool, "repro_kind": str,
    "poc_path": str, "cvss": float, "cvss_vector": str,
    "cvss4": float, "cvss4_vector": str,
    "risque_doublon": int, "risque_wontfix": int,
    "disc_profondeur": int, "disc_substrat": int, "disc_setup": int,
    "disc_classe": int, "score_override": float, "score": float, "wave": str,
    "submitted": bool, "submitted_at": str, "final_detail": str, "bounty": float,
    "description": str, "configuration_necessaire": str, "privilege_requis": str,
    "impact": str, "etat_atteint": str, "verdict": str, "chainage": str,
    "gives": str, "needs": str,
    "reserve": str, "report_path": str, "version_env": str,
    "tier": str, "product": str,
    "author": str, "ce_author": str, "blocked_on": str,
    "family": str, "family_role": str,
    "created_at": str, "updated_at": str,
}


_CVSS_MET = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"N": 0.0, "L": 0.22, "H": 0.56},
    "I": {"N": 0.0, "L": 0.22, "H": 0.56},
    "A": {"N": 0.0, "L": 0.22, "H": 0.56},
}


def _cvss_roundup(x):
    return math.ceil(int(round(x * 100000)) / 10000) / 10.0


def cvss31_base(vector):
    """CVSS 3.1 base score from the vector (e.g. 'CVSS:3.1/AV:N/...').

    Raises ValueError on an invalid vector."""
    parts = vector.strip().split("/")
    if parts[0] != "CVSS:3.1":
        raise ValueError(f"unexpected prefix '{parts[0]}'")
    m = dict(kv.split(":") for kv in parts[1:])
    need = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    if sorted(m) != sorted(need):
        raise ValueError(f"expected metrics {need}, got {sorted(m)}")
    for k, allowed in (("AV", "NALP"), ("AC", "LH"), ("PR", "NLH"),
                       ("UI", "NR"), ("S", "UC"), ("C", "NLH"),
                       ("I", "NLH"), ("A", "NLH")):
        if m[k] not in allowed:
            raise ValueError(f"{k}:{m[k]} invalid")
    s = m["S"]
    pr = {"N": 0.85, "L": 0.62 if s == "U" else 0.68,
          "H": 0.27 if s == "U" else 0.50}[m["PR"]]
    isc = 1 - ((1 - _CVSS_MET["C"][m["C"]]) * (1 - _CVSS_MET["I"][m["I"]])
               * (1 - _CVSS_MET["A"][m["A"]]))
    if s == "U":
        impact = 6.42 * isc
    else:
        impact = 7.52 * (isc - 0.029) - 3.25 * (isc - 0.02) ** 15
    expl = (8.22 * _CVSS_MET["AV"][m["AV"]] * _CVSS_MET["AC"][m["AC"]]
            * pr * _CVSS_MET["UI"][m["UI"]])
    if impact <= 0:
        return 0.0
    if s == "U":
        return _cvss_roundup(min(impact + expl, 10))
    return _cvss_roundup(min(1.08 * (impact + expl), 10))



def cvss40_base(vector):
    """CVSS v4.0 base score. Delegates to the vendored spec implementation in
    cvss4.py (FIRST macrovector tables in cvss4_data.json); the previous
    3.1-formula version silently returned 0.0 for downstream-only impacts."""
    import cvss4
    return cvss4.cvss40_base(vector)


def validate(db, quiet=False):
    errs = []
    warns = []
    ids = set()
    for f in db.get("findings", []):
        fid = f.get("id", "?")
        if fid in ids:
            errs.append(f"{fid}: duplicate id")
        ids.add(fid)
        for k, v in f.items():
            if k not in FINDING_FIELDS:
                errs.append(f"{fid}: unknown field '{k}'")
                continue
            if v is None:
                continue
            t = FINDING_FIELDS[k]
            if t is int and not isinstance(v, int):
                errs.append(f"{fid}: {k} must be int")
            elif t is float and not isinstance(v, (int, float)):
                errs.append(f"{fid}: {k} must be numeric")
            elif t is bool and not isinstance(v, bool):
                errs.append(f"{fid}: {k} must be boolean")
            elif t is str and not isinstance(v, str):
                errs.append(f"{fid}: {k} must be text")
        if f.get("program") not in PROGRAMS:
            errs.append(f"{fid}: invalid program '{f.get('program')}' (programs are declared in harness.yaml 'programs:' - copy harness/config.example.yaml if missing)")
        if f.get("status") and f["status"] not in STATUS:
            errs.append(f"{fid}: invalid status '{f['status']}'")
        if f.get("final_status") and f["final_status"] not in FINAL_STATUS:
            errs.append(f"{fid}: invalid final_status '{f['final_status']}'")
        if f.get("repro_kind") and f["repro_kind"] not in REPRO_KIND:
            errs.append(f"{fid}: invalid repro_kind '{f['repro_kind']}'")
        vec4 = f.get("cvss4_vector")
        if vec4:
            try:
                calc4 = cvss40_base(vec4)
                if f.get("cvss4") is not None and abs(calc4 - f["cvss4"]) > 0.05:
                    errs.append(f"{fid}: cvss4={f['cvss4']} inconsistent with cvss4_vector (computed {calc4})")
            except ValueError as e:
                errs.append(f"{fid}: invalid cvss4_vector: {e}")
        for k in ("disc_profondeur", "disc_substrat", "disc_setup", "disc_classe"):
            v = f.get(k)
            if v is not None and (not isinstance(v, int) or not 0 <= v <= 2):
                errs.append(f"{fid}: {k}={v} out of bounds (0-2)")
        for k in ("risque_doublon", "risque_wontfix"):
            v = f.get(k)
            if v is not None and (not isinstance(v, int) or not 0 <= v <= 3):
                errs.append(f"{fid}: {k}={v} out of bounds (0-3, 3=buried)")
        if f.get("risque_doublon") == 3:
            # 3 = certainty (class already came back as a duplicate with a found
            # public issue/CVE/URL ref), not a probability: otherwise it's <= 2
            blob = " ".join(str(f.get(k) or "") for k in ("notes", "description", "references"))
            if "http" not in blob and not re.search(r"CVE-\d{4}|GHSA-[a-z0-9-]+|#\d{3,}", blob):
                warns.append(f"{fid}: risque_doublon=3 without a concrete public ref -> should be <= 2")
        if f.get("cvss") is not None and not 0 <= f["cvss"] <= 10:
            errs.append(f"{fid}: cvss out of [0,10]")
        vec = f.get("cvss_vector")
        if vec:
            try:
                calc = cvss31_base(vec)
            except ValueError as e:
                errs.append(f"{fid}: invalid cvss_vector ({e})")
            else:
                if (f.get("cvss") is not None
                        and abs(calc - f["cvss"]) > 0.05):
                    errs.append(f"{fid}: cvss={f['cvss']} inconsistent with "
                                f"cvss_vector (computed {calc})")
        elif f.get("status") in ("pret", "envoye", "triage", "fixe") \
                and f.get("cvss") is not None:
            warns.append(f"{fid}: status={f['status']} without cvss_vector "
                         f"(score not verifiable)")
        if f.get("author") and f.get("ce_author") \
                and f["author"] == f["ce_author"]:
            warns.append(f"{fid}: author == ce_author ({f['author']}) - "
                         f"invariant 'CE != finding author' violated")
        if f.get("family_role"):
            if f["family_role"] not in FAMILY_ROLES:
                errs.append(f"{fid}: invalid family_role '{f['family_role']}' "
                            f"(valid: {', '.join(FAMILY_ROLES)})")
            if not f.get("family"):
                errs.append(f"{fid}: family_role without family")
        elif f.get("family"):
            warns.append(f"{fid}: family '{f['family']}' without family_role")
    fams = {}
    for f in db["findings"]:
        if f.get("family"):
            fams.setdefault((f.get("program"), f["family"]), []).append(f)
    for (prog, fam), members in sorted(fams.items()):
        primaries = [m for m in members if m.get("family_role") == "primary"]
        if len(primaries) > 1:
            errs.append(f"family {fam} ({prog}): {len(primaries)} primary "
                        f"({', '.join(m['id'] for m in primaries)}) - only one allowed")
        active = [m for m in members if m.get("status") in
                  ("candidat", "contre_expertise", "pret", "envoye", "triage")]
        if active and not primaries:
            warns.append(f"family {fam} ({prog}): active members without primary "
                         f"({', '.join(m['id'] for m in active)})")
    known = {f["id"] for f in db["findings"]}
    for s in db.get("submissions", []):
        if s.get("finding_id") and s["finding_id"] not in known:
            errs.append(f"submission {s.get('reference', '?')}: unknown finding "
                        f"'{s['finding_id']}'")
    # uniqueness of submission references (excluding bundles)
    seen_refs = {}
    for s in db.get("submissions", []):
        ref = (s.get("reference") or "").strip()
        if not ref:
            continue
        bundle = bool(s.get("bundle_of")) or "bundle" in str(s.get("notes", "")).lower()
        if ref in seen_refs and not bundle:
            warns.append(f"shared submission reference: {ref} "
                         f"({seen_refs[ref]} and {s.get('finding_id')}) - possible "
                         "collision (cf.); if a legitimate "
                         "bundle, set bundle_of=<primary finding>")
        else:
            seen_refs.setdefault(ref, s.get("finding_id"))
    for u in db.get("upstream_refs", []):
        if u.get("finding_id") and u["finding_id"] not in known:
            errs.append(f"upstream_ref {u.get('url', '?')}: unknown finding "
                        f"'{u['finding_id']}'")
    pr = ROOT / "private-reports"
    if pr.is_dir():
        status_by_id = {f["id"]: f.get("status") for f in db["findings"]}
        for d in sorted(os.listdir(pr)):
            if not (pr / d / "README.md").exists():
                continue
            fid = d if d in status_by_id else next(
                (i for i in status_by_id
                 if d.startswith(i[:30]) or i.startswith(d[:30])), None)
            if fid and status_by_id[fid] == "ferme":
                warns.append(f"{fid}: folder private-reports/{d} not filed away "
                             f"(finding ferme -> archive/ or public-reports/)")
    if warns and not quiet:
        print("WARNINGS:", file=sys.stderr)
        print("\n".join("  " + w for w in warns), file=sys.stderr)
    if errs and not quiet:
        print("ERRORS:", file=sys.stderr)
        print("\n".join("  " + e for e in errs), file=sys.stderr)
        sys.exit(1)   # write gate: mutating callers must not save an invalid DB
    return errs, warns


# ---------- composite score (harness/methods/backlog-triage.md, formula v2) ----------

def decouvrabilite(f):
    vals = [f.get(k) for k in ("disc_profondeur", "disc_substrat",
                               "disc_setup", "disc_classe")]
    if any(v is None for v in vals):
        return None
    return sum(vals) / 4.0


def score_composite(f):
    if f.get("score_override") is not None:
        return f["score_override"]
    cvss = f.get("cvss")
    if cvss is None:
        return None
    dbl = f.get("risque_doublon") or 0
    wnt = f.get("risque_wontfix") or 0
    dec = decouvrabilite(f) or 0
    score = 3 * cvss - 1.5 * dbl - 3.5 * wnt - 2 * dec
    # trial report slots: Triaged/Duplicate recycles the slot (duplicate ~free),
    # Informative/N.A. loses it ~90d -> wontfix weighs heavier than duplicate.
    if wnt >= 3:  # 3 = near-certain refusal (maintainer precedent): buried
        score -= 100
    if dbl >= 3:  # 3 = near-certain duplicate (class already seen as a duplicate on the same repo): buried
        score -= 100
    return round(score, 2)


# ---------- mutations ----------

def coerce(field, value, fields=FINDING_FIELDS):
    typ = type(fields[field]())
    if typ is bool:
        if isinstance(value, bool):
            return value
        s = str(value).strip().lower()
        if s in ("1", "true", "yes", "oui", "y"):
            return True
        if s in ("0", "false", "", "none", "null"):
            return False
        raise SystemExit(f"{field}: boolean expected, got {value!r}")
    if typ is int:
        try:
            return int(value)
        except (TypeError, ValueError):
            raise SystemExit(f"{field}: integer expected, got {value!r}")
    if typ is float:
        try:
            return float(value)
        except (TypeError, ValueError):
            raise SystemExit(f"{field}: number expected, got {value!r}")
    return str(value)


def apply_kv(f, pairs, fields=FINDING_FIELDS):
    for kv in pairs:
        k, sep, v = kv.partition("=")
        if not sep:
            raise SystemExit(f"k=v pair expected, got: {kv!r}")
        if k not in fields:
            raise SystemExit(f"unknown field: {k} (valid: {', '.join(fields)})")
        if v in ("", "null", "None"):
            f.pop(k, None)
        else:
            f[k] = coerce(k, v, fields)


SUBMISSION_FIELDS = {"finding_id": str, "program": str, "via": str,
                     "reference": str, "submitted_at": str, "status": str,
                     "duplicate_of": str, "duplicate_of_status": str,
                     "notes": str, "cvss": str, "url": str}

# "closed submission" markers for the "pending" counter in stats
CLOSED_SUB_HINTS = ("ferme", "clos", "duplicate", "wontfix", "informative",
                    "infeasible", "spam", "withdrawn", "resolu", "resolved",
                    "fixed", "fixe", "cve", "co-credite", "accepte", "bounty")


def derive_from_submissions(f, subs):
    """Realigns a finding's program/submitted/submitted_at/status/final_status
    from its submissions (the most open channel determines the status)."""
    if not subs:
        return
    f["program"] = subs[0]["program"]
    f["submitted"] = True
    dates = sorted(x["submitted_at"] for x in subs if x.get("submitted_at"))
    if dates:
        f["submitted_at"] = dates[0]
    statuses = [(x.get("status") or "").lower() for x in subs]
    sts = " ".join(statuses)

    def has_word(text, words):
        # left boundary only: "disclosure" does not match "clos",
        # but "duplicates"/"triaged" match their roots.
        return any(re.search(r"\b" + re.escape(w), text)
                   for w in words)

    # "accepte" requires a true word end: "non acceptees" must not
    # pass as an acceptance.
    if re.search(r"\b(?:cve|co-credite|accepte[ds]?)\b", sts):
        f["final_status"] = "accepted"
    elif all(has_word(st, CLOSED_SUB_HINTS) for st in statuses):
        # all submissions are closed: the first known issue becomes
        # final_status; a still-open channel wins and final_status
        # resets to nothing. Positive resolutions first: fixed/bounty.
        for key, words in (("fixed", ("resolu", "resolved", "fixed", "fixe")),
                           ("bounty", ("bounty",)),
                           ("duplicate", ("duplicate",)),
                           ("wontfix", ("wontfix",)),
                           ("informative", ("informative", "infeasible")),
                           ("spam", ("spam",)),
                           ("withdrawn", ("withdrawn",))):
            if has_word(sts, words):
                f["final_status"] = key
                break
    else:
        f.pop("final_status", None)
    fs = f.get("final_status")
    if fs in ("accepted", "fixed", "bounty"):
        f["status"] = "triage" if has_word(sts, ("embargo",)) else "fixe"
    elif fs:
        f["status"] = "ferme"
    elif all(has_word(st, CLOSED_SUB_HINTS) for st in statuses):
        f["status"] = "ferme"
    elif has_word(sts, ("triage", "triaged", "pending program review")):
        f["status"] = "triage"
    else:
        f["status"] = "envoye"


def _family_primary(db, f):
    return next((x for x in db["findings"]
                 if x.get("family") == f.get("family")
                 and x.get("family_role") == "primary"), None)


def cmd_submit(args):
    """Adds or updates a submission (key: finding+program+via), then
    re-derives the finding status."""
    db = load()
    f = next((x for x in db["findings"] if x["id"] == args.id), None)
    if not f:
        raise SystemExit(f"unknown id: {args.id}")
    if f.get("family_role") == "instance":
        p = _family_primary(db, f)
        print(f"WARNING: {args.id} is a family instance of "
              f"'{f.get('family')}'" +
              (f" - the bundle is submitted via {p['id']}, not alone"
               if p else " - no primary designated") + ".",
              file=sys.stderr)
    sub = next((s for s in db["submissions"]
                if s.get("finding_id") == args.id
                and s.get("program") == args.program
                and s.get("via", "operator") == args.via), None)
    if not sub:
        sub = {"finding_id": args.id, "program": args.program,
               "via": args.via}
        db["submissions"].append(sub)
    apply_kv(sub, args.kv, SUBMISSION_FIELDS)
    if not sub.get("submitted_at"):
        sub["submitted_at"] = date.today().isoformat()  # stamp by default
    derive_from_submissions(
        f, [s for s in db["submissions"] if s.get("finding_id") == args.id])
    validate(db)
    f["updated_at"] = date.today().isoformat()
    save(db)
    print(f"submission updated: {args.id} [{args.program}/{args.via}] "
          f"-> {sub.get('status', '')}  (finding.status={f.get('status')})")


REF_FIELDS = {"finding_id": str, "kind": str, "url": str,
              "relation": str, "status": str, "notes": str}


def cmd_ref(args):
    """Adds or updates an upstream reference (key: finding+url)."""
    db = load()
    f = next((x for x in db["findings"] if x["id"] == args.id), None)
    if not f:
        raise SystemExit(f"unknown id: {args.id}")
    ref = next((u for u in db["upstream_refs"]
                if u.get("finding_id") == args.id and u.get("url") == args.url),
               None)
    if not ref:
        ref = {"finding_id": args.id, "url": args.url}
        db["upstream_refs"].append(ref)
    kv = [f"{k}={v}" for k, v in
          (("kind", args.kind), ("relation", args.relation),
           ("status", args.status), ("notes", args.notes)) if v is not None]
    kv += args.kv
    apply_kv(ref, kv, REF_FIELDS)
    validate(db)
    f["updated_at"] = date.today().isoformat()
    save(db)
    print(f"upstream_ref updated: {args.id} -> {ref.get('url')} "
          f"[{ref.get('relation')}]")


def cmd_rmsub(args):
    """Removes a specific submission (key: finding+program+via), then
    re-derives the finding status."""
    db = load()
    before = len(db["submissions"])
    db["submissions"] = [s for s in db["submissions"]
                         if not (s.get("finding_id") == args.id
                                 and s.get("program") == args.program
                                 and s.get("via", "operator") == args.via)]
    if len(db["submissions"]) == before:
        raise SystemExit(f"submission not found: {args.id} "
                         f"[{args.program}/{args.via}]")
    f = next((x for x in db["findings"] if x["id"] == args.id), None)
    if f:
        remaining = [s for s in db["submissions"] if s.get("finding_id") == args.id]
        f.pop("submitted", None)
        f.pop("submitted_at", None)
        if remaining:
            derive_from_submissions(f, remaining)
        elif f.get("status") in ("envoye", "triage", "fixe", "ferme"):
            # no submission left: revert any post-submission status
            print(f"note: no submission left for {args.id}; "
                  f"status {f.get('status')} -> pret, final_status dropped")
            f["status"] = "pret"  # back to ready-to-send
            f.pop("final_status", None)
        f["updated_at"] = date.today().isoformat()
    validate(db)
    save(db)
    print(f"submission removed: {args.id} [{args.program}/{args.via}]")


# ---------- commands ----------

def cmd_list(args):
    db = load()
    rows = db["findings"]
    if not rows:
        print("(no finding)")
        return
    if args.program:
        rows = [f for f in rows if f.get("program") == args.program]
    if args.status:
        rows = [f for f in rows if f.get("status") == args.status]
    if args.submitted is not None:
        rows = [f for f in rows if bool(f.get("submitted")) == bool(args.submitted)]
    if args.author:
        rows = [f for f in rows if f.get("author") == args.author]
    if args.ce_author:
        rows = [f for f in rows if f.get("ce_author") == args.ce_author]
    if args.author_conflict:
        rows = [f for f in rows
                if f.get("author") and f.get("ce_author")
                and f["author"] == f["ce_author"]]
    rows.sort(key=lambda f: -(score_composite(f) or 0))
    for f in rows:
        fam = (f" fam={f['family']}:{f.get('family_role') or '?'}"
               if f.get("family") else "")
        print(f"{f['id']:52} {f.get('program', '?'):14} "
              f"cvss={str(f.get('cvss') or '-'):>4} "
              f"score={str(score_composite(f) or '-'):>5} "
              f"{f.get('status', '?'):17} {f.get('final_status') or ''}{fam}")


def cmd_show(args):
    db = load()
    for f in db["findings"]:
        if f["id"] == args.id:
            print(json.dumps(f, indent=2, ensure_ascii=False))
            return
    raise SystemExit(f"not found: {args.id}")


def _maybe_ce_add(fid, f, old_status):
    """Enqueues the CE and submission-report tasks when a finding ENTERS
    `contre_expertise` (whether via `set` transition, via `add`, or via
    `set status=contre_expertise`). A finding added as `candidat` is still
    being packaged (README/repro/draft may not exist): it enqueues nothing.
    The auto-add calls are idempotent when a CE task is already active, and
    reconcile pending auto-generated tasks with the current state."""
    if f.get("status") == "contre_expertise" and old_status != "contre_expertise":
        r = subprocess.run(
            [sys.executable, str(ROOT / "harness" / "scripts" / "queue.py"),
             "ce-add", fid, "--if-active-ok"],
            capture_output=True, text=True)
        print((r.stdout or r.stderr).strip())
        # The submission report (hackerone.md/ghsa.md/...) is produced
        # by r1 in parallel with the CE, which can fix it at the margin.
        r = subprocess.run(
            [sys.executable, str(ROOT / "harness" / "scripts" / "queue.py"),
             "report-add", fid],
            capture_output=True, text=True)
        print((r.stdout or r.stderr).strip())
    r = subprocess.run(
        [sys.executable, str(ROOT / "harness" / "scripts" / "queue.py"),
         "sync-finding", fid],
        capture_output=True, text=True)
    out = (r.stdout or r.stderr).strip()
    if out:
        print(out)


def cmd_add(args):
    check_id(args.id)
    db = load()
    if any(f["id"] == args.id for f in db["findings"]):
        raise SystemExit(f"id already present: {args.id}")
    f = {"id": args.id, "program": args.program, "status": args.status,
         "created_at": date.today().isoformat()}
    apply_kv(f, args.kv)
    if (f.get("status") == "pret"
            and (not f.get("ce_author")
                 or (f.get("author") and f["author"] == f["ce_author"]))):
        raise SystemExit(
            f"{args.id}: status=pret requires external counter-expertise "
            f"(ce_author set, != author) - go through the ce lane")
    db["findings"].append(f)
    validate(db)
    save(db)
    print(f"added: {args.id}")
    _maybe_ce_add(args.id, f, None)


def cmd_set(args):
    db = load()
    f = next((x for x in db["findings"] if x["id"] == args.id), None)
    if not f:
        raise SystemExit(f"unknown id: {args.id} (see 'findings.py list')")
    old_status = f.get("status")
    apply_kv(f, args.kv)
    if (f.get("status") == "pret" and old_status != "pret"
            and (not f.get("ce_author")
                 or (f.get("author") and f["author"] == f["ce_author"]))):
        raise SystemExit(
            f"{args.id}: status=pret requires external counter-expertise "
            f"(ce_author set, != author) - ce lane: "
            f"queue.py ce-add {args.id}, or set ce_author=... first")
    validate(db)
    f["updated_at"] = date.today().isoformat()
    save(db)
    print(f"updated: {args.id}")
    _maybe_ce_add(args.id, f, old_status)


def cmd_rm(args):
    db = load()
    before = len(db["findings"])
    db["findings"] = [f for f in db["findings"] if f["id"] != args.id]
    if len(db["findings"]) == before:
        raise SystemExit(f"id not found: {args.id}")
    db["submissions"] = [s for s in db["submissions"]
                         if s.get("finding_id") != args.id]
    db["upstream_refs"] = [u for u in db["upstream_refs"]
                           if u.get("finding_id") != args.id]
    save(db)
    # drop the auto-enqueued tasks of this finding (ce-/report-/r1-<id>)
    qpath = ROOT / "data/queue.json"
    try:
        lockf = open(qpath.with_suffix(".json.lock"), "w")
        fcntl.flock(lockf, fcntl.LOCK_EX)   # same lock as queue.py writes
        q = json.loads(qpath.read_text(encoding="utf-8"))
        prefixes = ("ce-", "report-", "r1-")
        drop = {f"{p}{args.id}" for p in prefixes}
        before = len(q.get("tasks", []))
        q["tasks"] = [t for t in q.get("tasks", [])
                      if t.get("id") not in drop
                      and not (t.get("id", "").startswith(tuple(f"{p}{args.id}-" for p in prefixes)))]
        if len(q["tasks"]) != before:
            tmp = qpath.with_suffix(".tmp")
            tmp.write_text(json.dumps(q, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
            tmp.replace(qpath)
        fcntl.flock(lockf, fcntl.LOCK_UN)
        lockf.close()
    except (OSError, ValueError):
        pass
    print(f"removed: {args.id}")


def cmd_file_away(args):
    """File a ferme finding's folder away from private-reports/:
    program=public -> public-reports/<id>, else archive/private/wontfix/<id>."""
    db = load()
    f = next((x for x in db["findings"] if x["id"] == args.id), None)
    if not f:
        raise SystemExit(f"id not found: {args.id}")
    if f.get("status") != "ferme":
        raise SystemExit(f"{args.id}: status is {f.get('status')!r}, not ferme - "
                         "refusing to file away a live finding")
    src = ROOT / "private-reports" / args.id
    if not src.is_dir():
        raise SystemExit(f"no folder private-reports/{args.id}")
    dest_root = ROOT / ("public-reports" if f.get("program") == "public"
                        else "archive/private/wontfix")
    dest = dest_root / args.id
    if dest.exists():
        raise SystemExit(f"destination already exists: {dest}")
    dest_root.mkdir(parents=True, exist_ok=True)
    os.rename(src, dest)
    print(f"filed away: private-reports/{args.id} -> {dest.relative_to(ROOT)}")


def cmd_score(args):
    f = next((x for x in load()["findings"] if x["id"] == args.id), None)
    if not f:
        raise SystemExit(f"id not found: {args.id}")
    dec = [f.get(k) for k in ("disc_profondeur", "disc_substrat",
                              "disc_setup", "disc_classe")]
    dec_val = (sum(dec) / 4 if all(d is not None for d in dec) else "?")
    print(f"cvss            = {f.get('cvss')}")
    print(f"risque_doublon  = {f.get('risque_doublon')}   (x1.5; 3=-100 buried)")
    print(f"risque_wontfix  = {f.get('risque_wontfix')}   (x3.5; 3=-100 buried)")
    print(f"disc (p/s/s/c)  = {dec}  -> {decouvrabilite(f) if dec is not None else '?'}  (x2)")
    print(f"score composite = {score_composite(f)}"
          + ("  [override]" if f.get("score_override") is not None else ""))



def cmd_rank(args):
    db = load()
    rows = db["findings"]
    if args.program:
        rows = [f for f in rows if f.get("program") == args.program]
    if args.status:
        wanted = {s.strip() for s in args.status.split(",") if s.strip()}
        unknown = wanted - set(STATUS)
        if unknown:
            raise SystemExit(f"unknown status: {', '.join(sorted(unknown))} "
                             f"(valid: {', '.join(STATUS)})")
        rows = [f for f in rows if f.get("status") in wanted]
    rows.sort(key=lambda f: -(score_composite(f) if score_composite(f) is not None else -99))
    total = len(rows)
    if args.limit:
        rows = rows[:args.limit]
    for i, f in enumerate(rows, 1):
        sc = score_composite(f)
        fam = (f" fam={f['family']}:{f.get('family_role') or '?'}"
               if f.get("family") else "")
        print(f"{i:>3} {str(sc):>6}  {f['id']:55} "
              f"cvss={str(f.get('cvss') or '-'):>4} "
              f"{f.get('program', '-'):15} status={f.get('status')}{fam}")
    if args.limit and total > len(rows):
        print(f"\n{len(rows)} shown out of {total} (--limit {args.limit})")
    else:
        print(f"\n{total} finding(s)")


def cmd_queue(args):
    db = load()
    fs = db["findings"]
    pret = [x for x in fs if x.get("status") == "pret" and not x.get("submitted")]
    groups = [
        ("To confirm (repro/analysis)",
         [x for x in fs if x.get("status") == "candidat"]),
        ("Awaiting external counter-expertise (CE)",
         [x for x in fs if x.get("status") == "contre_expertise"
          and not x.get("submitted")]),
        ("Ready to submit",
         [x for x in pret if x.get("family_role") != "instance"]),
        ("Family instances (bundle into the primary report)",
         [x for x in pret if x.get("family_role") == "instance"]),
        ("Awaiting triage",
         [x for x in fs if x.get("status") in ("envoye", "triage")]),
        ("Unresolved upstream watch",
         [u for u in db["upstream_refs"]
          if u.get("relation") in ("fix_pending", "surveille", "doublon")]),
    ]
    for title, items in groups:
        if not items:
            continue
        print(f"\n== {title} ({len(items)})")
        for x in items:
            if "id" in x:
                wave = f" wave={x['wave']}" if x.get("wave") else ""
                fam = ""
                if x.get("family"):
                    p = _family_primary(db, x)
                    fam = (f" fam={x['family']}:{x.get('family_role') or '?'}"
                           + (f" primary={p['id']}" if p else " PRIMARY ABSENT"))
                print(f"  {x['id']:55} {x.get('status', '')}{wave}{fam}")
            else:
                print(f"  {x.get('url', '?'):45} [{x.get('relation')}] "
                      f"finding={x.get('finding_id')}")


def cmd_stats(args):
    from collections import Counter
    db = load()
    fs = db["findings"]
    progs = [args.program] if args.program else sorted(PROGRAMS)
    for p in progs:
        rows = [f for f in fs if f.get("program") == p]
        subs = [s for s in db["submissions"] if s.get("program") == p]
        if not rows and not subs:
            continue
        st = Counter(f.get("status", "?") for f in rows)
        fin = Counter(f.get("final_status") for f in rows if f.get("final_status"))
        cvss = [f["cvss"] for f in rows if f.get("cvss") is not None]
        print(f"\n== {p} ({PROGRAMS[p]})")
        head = f"  total={len(rows)}  submitted={sum(1 for f in rows if f.get('submitted'))}"
        if cvss:
            head += f"  cvss: avg={sum(cvss)/len(cvss):.1f} max={max(cvss):.1f} (n={len(cvss)})"
        print(head)
        print(f"  statuses: " + " ".join(f"{k}={v}" for k, v in sorted(st.items())))
        if fin := dict(Counter(f.get("final_status") for f in rows if f.get("final_status"))):
            print(f"  finals  : " + ", ".join(f"{k}={v}" for k, v in sorted(fin.items())))
        if subs:
            pending = sum(1 for s in subs
                          if not any(m in s.get("status", "").lower()
                                     for m in CLOSED_SUB_HINTS))
            from collections import Counter as _C
            via_counts = _C(s.get("via", "operator") for s in subs)
            print(f"  submissions: {len(subs)} "
                  f"(via={dict(via_counts)}) ; "
                  f"pending={pending}")
    # global
    allsubs = db["submissions"]
    print(f"\n== global: {len(fs)} findings, "
          f"{sum(1 for f in fs if f.get('submitted'))} submitted, "
          f"{sum(1 for f in fs if f.get('final_status'))} closed "
          f"({dict(Counter(f.get('final_status') for f in fs if f.get('final_status')))})")
    print(f"   submissions by account: " + ", ".join(
        f"{k}={v}" for k, v in sorted(Counter(
            s.get("via", "?") for s in all_subs(db)).items())))


def all_subs(db):
    return db["submissions"]


def cmd_watch(args):
    db = load()
    for u in db["upstream_refs"]:
        if u.get("relation") in ("fix_pending", "surveille", "doublon"):
            print(f"{u.get('status', '?'):8} {u.get('kind', '?'):7} "
                  f"{u.get('url', ''):40} finding={u.get('finding_id', '?')} "
                  f"{u.get('notes', '')}")


def cmd_validate(args):
    errs, warns = validate(load(), quiet=True)
    for w in warns:
        print("WARN", w, file=sys.stderr)
    if errs:
        print("\n".join(errs))
        sys.exit(1)          # errors only; warnings do not fail the check
    print("OK" + (f" ({len(warns)} warnings)" if warns else ""))




def cmd_export(args):
    db = load()
    validate(db)
    save(db)
    print(f"export ok: {len(db['findings'])} findings, "
          f"{len(db['submissions'])} submissions, "
          f"{len(db['upstream_refs'])} upstream_refs")



def guess_program(fid):
    for prefix, prog in _PROGRAM_PREFIXES:
        if fid.startswith(prefix):
            return prog
    return _PROGRAM_DEFAULT


# write_generated_yaml removed 2026-12-02: the YAML views
# (findings_conditions/findings-golang) had no live consumer.


def cmd_cvss(args):
    try:
        if args.cmd == "cvss40":
            print(cvss40_base(args.vector))
        else:
            print(cvss31_base(args.vector))
    except ValueError as e:
        raise SystemExit(f"invalid vector: {e}")


class HelpOnErrorParser(argparse.ArgumentParser):
    """Argparse only prints the usage line on error; agents read stderr -
    might as well put the full help there (examples included)."""
    def error(self, message):
        self.print_help(sys.stderr)
        self.exit(2, f"\nerror: {message}\n")


def main():
    ap = HelpOnErrorParser(prog="findings.py", description=__doc__,
                           formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True,
                           parser_class=HelpOnErrorParser)
    p = sp.add_parser("list")
    p.add_argument("--program"); p.add_argument("--status")
    p.add_argument("--submitted", type=int)
    p.add_argument("--author"); p.add_argument("--ce-author", dest="ce_author")
    p.add_argument("--author-conflict", action="store_true",
                   dest="author_conflict")
    p.set_defaults(fn=cmd_list)
    p = sub_add(sp, "show"); p.add_argument("id"); p.set_defaults(fn=cmd_show)
    p = sub_add(sp, "add"); p.add_argument("id")
    p.add_argument("--program", required=True)
    p.add_argument("--status", default="candidat"); p.add_argument("kv", nargs="*")
    p.set_defaults(fn=cmd_add)
    p = sub_add(sp, "set"); p.add_argument("id"); p.add_argument("kv", nargs="+")
    p.set_defaults(fn=cmd_set)
    p = sub_add(sp, "submit")
    p.description = ("Registers/updates a submission. Key = finding+program+via;"
                     " re-derives finding.status automatically.")
    p.epilog = ("accepted kv keys: reference (H1/GHSA id), submitted_at "
                "(YYYY-MM-DD), status (envoye|triage|duplicate|informative|"
                "resolu|bounty...), duplicate_of, duplicate_of_status, cvss, "
                "url, notes\n"
                "ex. findings.py submit app-foo-bar --program ghsa "
                "reference=<report-id> status=triage submitted_at=<date>")
    p.formatter_class = argparse.RawDescriptionHelpFormatter
    p.add_argument("id")
    p.add_argument("--program", required=True)
    p.add_argument("--via", default="operator", help="submitter label (free text, neutral default)")
    p.add_argument("kv", nargs="*")
    p.set_defaults(fn=cmd_submit)
    p = sub_add(sp, "ref"); p.add_argument("id")
    p.add_argument("--url", required=True); p.add_argument("--kind")
    p.add_argument("--relation"); p.add_argument("--status")
    p.add_argument("--notes"); p.add_argument("kv", nargs="*")
    p.set_defaults(fn=cmd_ref)
    p = sub_add(sp, "rmsub"); p.add_argument("id")
    p.add_argument("--program", required=True)
    p.add_argument("--via", default="operator", help="submitter label (free text, neutral default)")
    p.set_defaults(fn=cmd_rmsub)
    p = sub_add(sp, "rm"); p.add_argument("id"); p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_rm)
    p = sub_add(sp, "file-away")
    p.description = ("move private-reports/<id> to its archive location "
                     "(archive/private/wontfix/ or public-reports/) once the "
                     "finding is ferme; clears the validate 'not filed away' warning")
    p.add_argument("id")
    p.set_defaults(fn=cmd_file_away)
    p = sub_add(sp, "score"); p.add_argument("id"); p.set_defaults(fn=cmd_score)
    p = sub_add(sp, "rank")
    p.add_argument("--program", help="program filter (default: all)")
    p.add_argument("--status", help="status filter(s), comma-separated "
                                    "(e.g. contre_expertise,candidat)")
    p.add_argument("--limit", type=int, default=0, help="top N (default: all)")
    p.set_defaults(fn=cmd_rank)
    for name, fn in (("queue", cmd_queue), ("watch", cmd_watch),
                     ("validate", cmd_validate),
                     ("export", cmd_export)):
        sub_add(sp, name).set_defaults(fn=fn)
    p = sub_add(sp, "stats"); p.add_argument("--program")
    p.set_defaults(fn=cmd_stats)
    p40 = sp.add_parser("cvss40", help="CVSS 4.0 base score from a CVSS:4.0/... vector")
    p40.add_argument("vector")
    p40.set_defaults(fn=cmd_cvss)
    p = sp.add_parser("cvss", aliases=["cvss31_base", "cvss31_base_score"],
                      help="CVSS 3.1 base score from a vector")
    p.add_argument("vector")
    p.set_defaults(fn=cmd_cvss)
    # parse_known_args + kv recovery: argparse does not bind the
    # positional `kv` (nargs="*") when it follows options
    # (`add <id> --program P --status S k=v` is the documented form).
    args, extra = ap.parse_known_args()
    if extra:
        kv = getattr(args, "kv", None)
        if kv is None:
            ap.error(f"unrecognized arguments: {' '.join(extra)}")
        args.kv = list(kv) + extra
    args.fn(args)


def sub_add(sp, name):
    return sp.add_parser(name)


if __name__ == "__main__":
    main()
