#!/usr/bin/env python3
"""programs.py - validate program profiles and harness.yaml program_meta.

Usage:
  python3 harness/scripts/programs.py validate

Profiles live in data/programs/<program-id>.yaml; machine-read report/lint
metadata lives in harness.yaml program_meta.<program-id>. The schema is
intentionally small: a legacy threat_model string or string wontfix_classes
entry is reported as a warning, malformed mappings/types as errors.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import load_config, repo_root  # noqa: E402

try:
    import yaml
except ImportError:
    yaml = None

CWE_RE = re.compile(r"CWE-\d+$")


def _is_str_list(v):
    return isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)


def _check_profile(path, stem, errs, warns):
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except Exception as e:
        errs.append(f"{path.name}: invalid YAML: {e}")
        return
    if not isinstance(data, dict):
        errs.append(f"{path.name}: top level must be a mapping")
        return
    pid = data.get("id")
    if not isinstance(pid, str) or not pid:
        errs.append(f"{path.name}: id must be a non-empty string")
    elif not stem.endswith(".example") and pid != stem:
        errs.append(f"{path.name}: id={pid!r} must equal file stem {stem!r}")
    if "repos" in data and not _is_str_list(data["repos"]):
        errs.append(f"{path.name}: repos must be a list of strings")
    tm = data.get("threat_model")
    if isinstance(tm, str):
        warns.append(f"{path.name}: legacy threat_model string; use mapping "
                     "{recognized: [...], excluded: [...], notes: ...}")
    elif tm is not None:
        if not isinstance(tm, dict):
            errs.append(f"{path.name}: threat_model must be a mapping")
        else:
            for k in ("recognized", "excluded"):
                if k in tm and not _is_str_list(tm[k]):
                    errs.append(f"{path.name}: threat_model.{k} must be a list of strings")
            if "notes" in tm and not isinstance(tm["notes"], str):
                errs.append(f"{path.name}: threat_model.notes must be text")
    wc = data.get("wontfix_classes")
    if wc is not None:
        if not isinstance(wc, list):
            errs.append(f"{path.name}: wontfix_classes must be a list")
        else:
            for i, item in enumerate(wc):
                if isinstance(item, str):
                    warns.append(f"{path.name}: wontfix_classes[{i}] legacy "
                                 "string; use {id, match, verdict, evidence}")
                    continue
                if not isinstance(item, dict):
                    errs.append(f"{path.name}: wontfix_classes[{i}] must be a mapping")
                    continue
                for k in ("id", "match", "verdict"):
                    if not isinstance(item.get(k), str) or not item.get(k).strip():
                        errs.append(f"{path.name}: wontfix_classes[{i}].{k} required text")
                ev = item.get("evidence")
                if not isinstance(ev, list) or not ev:
                    warns.append(f"{path.name}: wontfix_classes[{i}].evidence "
                                 "missing (add a maintainer/advisory reference)")
    hints = data.get("repro_hints")
    if hints is not None and not _is_str_list(hints):
        errs.append(f"{path.name}: repro_hints must be a list of strings")
    drop = data.get("h1_weakness_dropdown")
    if drop is not None:
        if not isinstance(drop, list) or not drop:
            errs.append(f"{path.name}: h1_weakness_dropdown must be a non-empty list")
        else:
            bad = [x for x in drop if not isinstance(x, str) or not CWE_RE.fullmatch(x)]
            if bad:
                errs.append(f"{path.name}: invalid h1_weakness_dropdown entries: {bad}")


def _check_meta(cfg, errs, warns):
    programs = cfg.get("programs") or {}
    meta = cfg.get("program_meta") or {}
    if not isinstance(meta, dict):
        errs.append("harness.yaml: program_meta must be a mapping")
        return 0
    for prog, m in meta.items():
        if prog not in programs:
            warns.append(f"harness.yaml: program_meta.{prog} not declared in programs:")
        if not isinstance(m, dict):
            errs.append(f"harness.yaml: program_meta.{prog} must be a mapping")
            continue
        if "report_file" in m and (not isinstance(m["report_file"], str)
                                   or not m["report_file"].strip()):
            errs.append(f"harness.yaml: program_meta.{prog}.report_file must be text")
        if "sections" in m and not _is_str_list(m["sections"]):
            errs.append(f"harness.yaml: program_meta.{prog}.sections must be a list of strings")
        if "title_limit" in m and not (m["title_limit"] is None
                                       or isinstance(m["title_limit"], int)):
            errs.append(f"harness.yaml: program_meta.{prog}.title_limit must be int or null")
        for k in ("cwe_check", "zip_required"):
            if k in m and not isinstance(m[k], bool):
                errs.append(f"harness.yaml: program_meta.{prog}.{k} must be boolean")
        if "threat_model" in m and not isinstance(m["threat_model"], (dict, str)):
            errs.append(f"harness.yaml: program_meta.{prog}.threat_model must be a mapping")
        if "wontfix_classes" in m and not isinstance(m["wontfix_classes"], list):
            errs.append(f"harness.yaml: program_meta.{prog}.wontfix_classes must be a list")
        if "h1_weakness_dropdown" in m:
            drop = m["h1_weakness_dropdown"]
            if not isinstance(drop, list) or any(
                    not isinstance(x, str) or not CWE_RE.fullmatch(x) for x in drop):
                errs.append(f"harness.yaml: program_meta.{prog}.h1_weakness_dropdown "
                            "must be a list of CWE-<n> strings")
    return len(meta)


def cmd_validate(_a):
    if yaml is None:
        sys.exit("programs.py requires pyyaml")
    root = repo_root()
    errs, warns = [], []
    profiles = sorted((root / "data" / "programs").glob("*.yaml"))
    for p in profiles:
        _check_profile(p, p.stem, errs, warns)
    cfg = load_config()
    nmeta = _check_meta(cfg if isinstance(cfg, dict) else {}, errs, warns)
    for w in warns:
        print(f"WARN {w}")
    for e in errs:
        print(f"ERROR {e}")
    if errs:
        sys.exit(1)
    print(f"programs validate: OK ({len(profiles)} profile(s), {nmeta} program_meta) "
          + (f"({len(warns)} warning(s))" if warns else ""))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sp = ap.add_subparsers(dest="cmd", required=True)
    p = sp.add_parser("validate", help="validate profiles and program_meta")
    p.set_defaults(fn=cmd_validate)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
