#!/usr/bin/env python3
# Pre-submission linter: checks a hackerone.md draft (signature characters, internal refs,
# per-program format, CWE, CVSS vector) + the associated repro zip.
# Output: list of problems + exit 1 on FAIL. WARN = to verify manually, FAIL = to fix.
import argparse
import json
import pathlib
import os
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

# internal reference patterns (same family as the manual pre-submission scans)
REPO_NAME = os.path.basename(str(ROOT))
HOME_DIR = re.escape(os.path.expanduser("~"))
REF_PATTERN = re.compile(
    HOME_DIR + r'/|private-reports|' + re.escape(REPO_NAME) + r'|harness/|usine-acp|acp-worker'
    r'|claims\.py|findings\.py|queue\.py|feedback\.py'
    r'|TRIAGE-RISK|CONTRE-EXPERTISE|R1-REPONSES|r1-add|ce-add'
)
# agent names tolerated as disposable cluster names (devin-regc-r1, kind-devin-...)
def _cluster_token():
    """Disposable cluster/session names to tolerate in reports, derived from
    the configured runtime names (e.g. devin, vibe) + generic kind-*."""
    try:
        from config import load_config
        names = [re.escape(r) for r in (load_config().get("runtimes") or {})]
    except Exception:
        names = []
    names.append("kind")
    return re.compile(r"\b(?:" + "|".join(names) + r")-[a-z0-9]+(?:-[a-z0-9]+)*\b")


CLUSTER_TOKEN = _cluster_token()

_BUILTIN_AGENT_LABELS = ("devin", "vibe", "glm", "swe", "deepseek", "kimi",
                         "claude", "gpt", "opus", "gemini", "qwen", "mistral")


def _agent_sources():
    """Exact agent-name detector sources: canonical author labels from
    harness.yaml (`authors:`, each `lanes.<lane>.model`, each `runtimes:<name>`
    key) + config defaults + the built-in vendor list. Returns {lower_label:
    source_description}."""
    try:
        from config import load_config
        cfg = load_config()
    except Exception:
        cfg = {}
    src = {}
    for name in cfg.get("authors") or []:
        if name:
            src.setdefault(str(name).lower(), "authors")
    for lane, spec in (cfg.get("lanes") or {}).items():
        if isinstance(spec, dict) and spec.get("model"):
            src.setdefault(str(spec["model"]).lower(), f"lanes.{lane}.model")
    for rt in (cfg.get("runtimes") or {}):
        src.setdefault(str(rt).lower(), f"runtimes.{rt}")
    for name in ("operator", "unknown", "legacy"):
        src.setdefault(name, "config defaults")
    for name in _BUILTIN_AGENT_LABELS:
        src.setdefault(name, "builtin vendor list")
    return src


AGENT_SOURCES = _agent_sources()


def _agent_pattern():
    """Compiled from AGENT_SOURCES (keys are case-insensitive)."""
    words = sorted((re.escape(x) for x in AGENT_SOURCES if x),
                   key=len, reverse=True)
    return re.compile(r"\b(" + "|".join(words) + r")\b", re.IGNORECASE)


AGENT_PATTERN = _agent_pattern()
SIGNATURE = re.compile(r'—|…|‘|’|“|”|→|≤|≥|×')


def _in_path_or_url_segment(line, start, end):
    """True when the match is a path/URL token segment (adjacent '/' or '\\'),
    e.g. /tmp/opencode/sk or https://example/opencode: not an agent-name leak."""
    before = line[start - 1] if start > 0 else ""
    after = line[end] if end < len(line) else ""
    return before in "/\\" or after in "/\\"

DEFAULT_SECTIONS = ['Summary', 'Steps to reproduce', 'Impact']


def sections_for(prog):
    """Required report sections for a program: harness.yaml program_meta
    `sections` if set, else DEFAULT_SECTIONS. No program hardcoded."""
    try:
        from config import load_config, program_meta
        sec = program_meta(load_config(), prog).get("sections")
        if sec:
            return list(sec)
    except Exception:
        pass
    return DEFAULT_SECTIONS


SECTIONS = {}  # legacy lookup kept for compat; use sections_for()


def prog_flags(prog):
    """Per-program lint behavior from harness.yaml program_meta:
    title_limit (int, null = no check), cwe_check (bool), zip_required
    (bool; false also means the draft must be self-contained). Defaults:
    title_limit=150, cwe_check=True, zip_required=True."""
    try:
        from config import load_config, program_meta
        meta = program_meta(load_config(), prog)
    except Exception:
        meta = {}
    return {
        "title_limit": meta.get("title_limit", 150),
        "cwe_check": meta.get("cwe_check", True),
        "zip_required": meta.get("zip_required", True),
    }


def load_findings():
    db = json.loads((ROOT / 'data/export/findings.json').read_text(encoding='utf-8'))
    return {f['id']: f for f in db.get('findings', [])}


def scan_text(text, exclude_headers=True):
    """Returns (refs, agents, signature): list of (line, excerpt)."""
    refs, agents, sig = [], [], []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        if exclude_headers and i <= 2 and ('author:' in line or 'llm-policy' in line):
            continue
        stripped = CLUSTER_TOKEN.sub('', line)
        for pat, sink in ((REF_PATTERN, refs), (SIGNATURE, sig)):
            m = pat.search(stripped)
            if m:
                sink.append((i, m.group(0), line.strip()[:100]))
        for m in AGENT_PATTERN.finditer(stripped):
            if _in_path_or_url_segment(stripped, m.start(), m.end()):
                continue
            label = m.group(0)
            src = AGENT_SOURCES.get(label.lower(), "unknown")
            agents.append((i, label, line.strip()[:100], src))
            break
    return refs, agents, sig


def dossier_dir(fid, finding):
    # a finding can live outside private-reports/ (public-reports/,
    # archive/) -> report_path is authoritative when set
    rp = finding.get('report_path')
    if rp:
        return ROOT / rp
    return ROOT / 'private-reports' / fid


def check_draft(fid, finding, problems):
    d = dossier_dir(fid, finding)
    # program ghsa = self-contained ghsa.md draft (no zip
    # attachable on a GitHub private vulnerability report) ; others = hackerone.md
    prog = finding.get('program', '')
    try:
        from config import load_config, program_meta
        draft_name = program_meta(load_config(), prog).get('report_file') or 'report.md'
    except Exception:
        draft_name = 'report.md'
    draft = d / draft_name
    if not draft.exists():
        problems.append(('FAIL', f'{draft_name} missing from folder {d}'))
        return None
    text = draft.read_text(encoding='utf-8')
    if not prog_flags(prog).get('zip_required', True):
        for i, line in enumerate(text.splitlines(), 1):
            if 'private-reports/' in line or '.zip' in line:
                problems.append(('WARN', f'{draft_name}:{i} report not self-contained (external ref): {line.strip()[:80]}'))
    refs, agents, sig = scan_text(text)
    for i, m, ctx in refs:
        problems.append(('FAIL', f'{draft_name}:{i} internal ref "{m}": {ctx}'))
    for i, m, ctx, src in agents:
        problems.append(('FAIL', f'{draft_name}:{i} agent name "{m}" (source: {src}): {ctx}'))
    for i, m, ctx in sig:
        problems.append(('FAIL', f'{draft_name}:{i} signature character "{m}": {ctx}'))

    # title length check (per-program title_limit; null disables)
    limit = prog_flags(prog).get('title_limit')
    if limit:
        tm = re.search(r'^## Title\s*$(.*?)^## ', text, re.M | re.S)
        if tm:
            title = tm.group(1).strip().splitlines()
            title = title[0].strip() if title else ''
            if len(title) > limit:
                problems.append(('FAIL', f'title {len(title)} characters (limit {limit})'))
            if not title:
                problems.append(('FAIL', 'empty Title section'))
        else:
            problems.append(('WARN', 'section ## Title not found'))

    # required sections depending on the program
    prog = finding.get('program', '')
    required = sections_for(prog)
    if required:
        for sec in required:
            if not re.search(r'^#{2,4}\s*' + re.escape(sec), text, re.M):
                problems.append(('FAIL', f'section "{sec}" missing (format {prog})'))
    else:
        problems.append(('WARN', f'format not documented for {prog}, sections not checked'))

    # CWE (per-program cwe_check flag; advisory forms have no CWE dropdown)
    if prog_flags(prog).get('cwe_check', True):
        wm = re.search(r'## Weakness.*?\n(.*?)(?=\n## )', text, re.S)
        if not wm:
            problems.append(('WARN', 'section Weakness not found'))
        else:
            cwes = re.findall(r'CWE-(\d+)', wm.group(1))
            if not cwes:
                problems.append(('FAIL', 'no CWE in the Weakness section'))
            else:
                # profile: harness.yaml program_meta merged (via
                # config.program_profile) with optional data/programs/<prog>.yaml
                # (consumer layout); the dropdown check scans the merged text
                ptxt = ''
                try:
                    from config import load_config, program_profile
                    import yaml as _y
                    ptxt = _y.safe_dump(program_profile(load_config(), prog))
                except Exception:
                    pass
                prof = ROOT / 'data/programs' / f'{prog}.yaml'
                if prof.exists():
                    ptxt += '\n' + prof.read_text(encoding='utf-8')
                if 'h1_weakness_dropdown' in ptxt:
                        body = wm.group(1)
                        seen = set()
                        for c in cwes:
                            if c in seen:
                                continue
                            seen.add(c)
                            # CWE already documented as unavailable in the draft: tolerated
                            for line in body.splitlines():
                                if f'CWE-{c}' in line and 'unavailable in the form weakness list' in line:
                                    c = None
                                    break
                            if c is None:
                                continue
                            if f'CWE-{c}' not in ptxt:
                                problems.append(
                                    ('FAIL', f'CWE-{c} absent from the documented dropdown of profile {prog}'))

    # CVSS vector vs finding
    vm = re.search(r'CVSS:3\.[01]/[A-Z:/]+', text)
    fvec = finding.get('cvss_vector')
    if vm and fvec:
        draft_vec = vm.group(0).replace('CVSS:3.0/', 'CVSS:3.1/')
        if draft_vec != fvec:
            problems.append(('FAIL', f'draft vector {draft_vec} != finding cvss_vector {fvec}'))
    elif not fvec:
        problems.append(('WARN', 'cvss_vector missing from the finding'))

    # forbidden mitigation
    if re.search(r'^#{2,4}\s*(Suggested )?Mitigation', text, re.M):
        problems.append(('FAIL', 'mitigation section present (forbidden by the format)'))
    return text


def check_zip(fid, problems, finding=None):
    import zipfile
    if not prog_flags((finding or {}).get('program', '')).get('zip_required', True):
        return  # self-contained report form: no repro zip required
    zpath = dossier_dir(fid, finding) / f'{fid}-repro.zip'
    if not zpath.exists():
        problems.append(('WARN', f'{fid}-repro.zip missing (to build before sending)'))
        return
    with zipfile.ZipFile(zpath) as z:
        for name in z.namelist():
            if name.endswith('/'):
                continue
            try:
                content = z.read(name).decode('utf-8', 'replace')
            except Exception:
                continue
            refs, agents, sig = scan_text(content)
            for i, m, ctx in refs:
                problems.append(('FAIL', f'zip:{name}:{i} internal ref "{m}"'))
            for i, m, ctx, src in agents:
                problems.append(('FAIL', f'zip:{name}:{i} agent name "{m}" (source: {src})'))
            # signature characters in the zip: always WARN (cosmetic, tolerated by triage)
            for i, m, ctx in sig:
                problems.append(('WARN', f'zip:{name}:{i} signature character "{m}"'))


def lint_ids(ids, quiet):
    findings = load_findings()
    total_fails = 0
    for fid in ids:
        if fid not in findings:
            matches = [i for i in findings if i.startswith(fid)]
            if len(matches) == 1:
                fid = matches[0]
            else:
                print(f'== report-lint {fid}: unknown finding, skipped')
                continue
        finding = findings[fid]
        problems = []
        check_draft(fid, finding, problems)
        check_zip(fid, problems, finding)
        fails = [p for p in problems if p[0] == 'FAIL']
        warns = [p for p in problems if p[0] == 'WARN']
        if not quiet or problems:
            print(f'== report-lint {fid} (program {finding.get("program")})')
            for level, msg in problems:
                print(f'  [{level}] {msg}')
            print(f'== {len(fails)} FAIL, {len(warns)} WARN')
        total_fails += len(fails)
    return total_fails


def changed_finding_ids():
    """Finding ids touched by current changes (HEAD vs working tree), via any
    report root (private-reports/, public-reports/, archive/) or the finding's
    report_path. Paths are resolved against the repo ROOT, not the cwd, so the
    check works from any subdirectory."""
    import subprocess
    out = subprocess.run(['git', 'diff', 'HEAD', '--name-only'],
                         capture_output=True, text=True, cwd=ROOT).stdout
    findings = load_findings()
    roots = ("private-reports", "public-reports", "archive")
    ids = set()
    for line in out.splitlines():
        parts = line.split('/')
        if len(parts) >= 3 and parts[0] in roots and (ROOT / line).exists():
            ids.add(parts[1])
        for fid, f in findings.items():
            rp = f.get('report_path')
            if rp and line.startswith(rp.rstrip('/') + '/'):
                ids.add(fid)
    return sorted(i for i in ids if findings.get(i, {}).get('status') != 'ferme')


def public_placement_problems(ids=None):
    """public-reports/ is for findings meant to be public (program=public,
    the convention of findings.py file-away). Any other folder there is a
    report filed in the wrong place, i.e. an undisclosed finding one push
    away from publication. ids=None checks every folder."""
    base = ROOT / 'public-reports'
    if not base.is_dir():
        return []
    findings = load_findings()
    names = sorted(ids) if ids is not None else sorted(
        d.name for d in base.iterdir() if d.is_dir())
    problems = []
    for fid in names:
        if not (base / fid).is_dir():
            continue
        f = findings.get(fid)
        if f is None:
            problems.append(f'public-reports/{fid}: no finding with this id, '
                            'cannot tell it is meant to be public')
        elif f.get('program') != 'public':
            problems.append(f'public-reports/{fid}: finding program is '
                            f'{f.get("program")!r}, not "public": move it back to private-reports/')
    return problems


def changed_public_dirs():
    out = subprocess.run(['git', 'diff', 'HEAD', '--name-only'],
                         capture_output=True, text=True, cwd=ROOT).stdout
    untracked = subprocess.run(['git', 'ls-files', '--others', '--exclude-standard',
                                'public-reports'], capture_output=True, text=True, cwd=ROOT).stdout
    return {p.split('/')[1] for p in (out + untracked).splitlines()
            if p.startswith('public-reports/') and p.count('/') >= 2}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('id', nargs='?', help='finding id (private-reports/<id> folder)')
    ap.add_argument('--quiet', action='store_true', help='output only if problems')
    ap.add_argument('--changed', action='store_true',
                    help='lint all modified findings (git diff HEAD private-reports) - pre-commit mode')
    ap.add_argument('--public', action='store_true',
                    help='only check that every public-reports/ folder is a program=public finding')
    args = ap.parse_args()
    if args.public or args.changed:
        misplaced = public_placement_problems(None if args.public else changed_public_dirs())
        for m in misplaced:
            print(f'  [FAIL] {m}')
        if args.public:
            sys.exit(1 if misplaced else 0)
    if args.changed:
        sys.exit(1 if (lint_ids(changed_finding_ids(), args.quiet) or misplaced) else 0)
    if not args.id:
        ap.error('id required (or --changed)')
    findings = load_findings()
    fid = args.id
    if fid not in findings:
        matches = [i for i in findings if i.startswith(fid)]
        if len(matches) == 1:
            fid = matches[0]
        else:
            sys.exit(f'unknown finding: {args.id}')
    finding = findings[fid]
    problems = []
    check_draft(fid, finding, problems)
    check_zip(fid, problems, finding)

    fails = [p for p in problems if p[0] == 'FAIL']
    warns = [p for p in problems if p[0] == 'WARN']
    if not args.quiet or problems:
        print(f'== report-lint {fid} (program {finding.get("program")})')
        for level, msg in problems:
            print(f'  [{level}] {msg}')
        print(f'== {len(fails)} FAIL, {len(warns)} WARN')
    sys.exit(1 if fails else 0)


if __name__ == '__main__':
    main()
