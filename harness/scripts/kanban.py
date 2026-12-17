#!/usr/bin/env python3
"""Generates a standalone HTML kanban from data/export/findings.json.

The produced HTML embeds the data: no fetch, no token, openable as file://.
"""
import argparse
import csv
import datetime
import importlib.util
import json
import os
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
PLACEHOLDER = "__KANBAN_DATA__"


def _canonical_usage_stats():
    """Aggregate the canonical ledger (data/usage/usage.csv) written by
    usage-stats.py. Returns None when the ledger is absent."""
    p = ROOT / "data/usage/usage.csv"
    if not p.is_file():
        return None
    n = measured = estimated = 0
    inp = out = rea = cached = cwrite = 0
    any_cost = False
    cost = 0.0
    by_runtime = {}
    try:
        with open(p, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                n += 1
                is_est = str(row.get("estimated") or "0") in ("1", "true", "True")
                if is_est:
                    estimated += 1
                else:
                    measured += 1
                r_in = int(float(row.get("input_tokens") or 0))
                r_out = int(float(row.get("output_tokens") or 0))
                r_rea = int(float(row.get("reasoning_tokens") or 0))
                r_cac = int(float(row.get("cached_read_tokens") or 0))
                r_cwr = int(float(row.get("cache_write_tokens") or 0))
                inp += r_in; out += r_out; rea += r_rea
                cached += r_cac; cwrite += r_cwr
                r_cost = None
                if str(row.get("cost_usd") or "").strip():
                    try:
                        r_cost = float(row.get("cost_usd"))
                        cost += r_cost
                        any_cost = True
                    except ValueError:
                        r_cost = None
                rt = by_runtime.setdefault(
                    row.get("runtime") or "?",
                    {"sessions": 0, "input_tokens": 0, "output_tokens": 0,
                     "reasoning_tokens": 0, "cached_input_tokens": 0,
                     "cost_usd": None})
                rt["sessions"] += 1
                rt["input_tokens"] += r_in
                rt["output_tokens"] += r_out
                rt["reasoning_tokens"] += r_rea
                rt["cached_input_tokens"] += r_cac
                if r_cost is not None:
                    rt["cost_usd"] = (rt.get("cost_usd") or 0.0) + r_cost
    except Exception:
        return None
    if not n:
        return None
    return {
        "sessions": n, "input_tokens": inp, "output_tokens": out,
        "reasoning_tokens": rea, "cached_input_tokens": cached,
        "cache_write_tokens": cwrite,
        "cost_usd": round(cost, 6) if any_cost else None,
        "measured_sessions": measured, "estimated_sessions": estimated,
        "by_runtime": by_runtime,
    }


def usage_stats():
    """Token totals over all worker channels, from the canonical ledger
    data/usage/usage.csv when present (usage-stats.py), else fallback to
    data/runs/acp/**/export.json. Runtime-agnostic. Returns None when no
    usage is found.

    The fallback handles both usage conventions: devin-style camelCase
    (inputTokens/outputTokens/cachedReadTokens) and OpenAI-style
    (prompt_tokens/completion_tokens/prompt_tokens_cached)."""
    canonical = _canonical_usage_stats()
    if canonical is not None:
        return canonical
    runs = ROOT / "data/runs/acp"
    if not runs.is_dir():
        return None
    n = inp = out = cached = 0
    for exp in runs.glob("**/export.json"):
        try:
            u = json.loads(exp.read_text(encoding="utf-8")).get("usage") or {}
        except Exception:
            continue
        if not u:
            continue
        n += 1
        inp += u.get("inputTokens") or u.get("prompt_tokens") or 0
        out += u.get("outputTokens") or u.get("completion_tokens") or 0
        cached += u.get("cachedReadTokens") or u.get("prompt_tokens_cached") or 0
    return ({"sessions": n, "input_tokens": inp, "output_tokens": out,
             "cached_input_tokens": cached} if n else None)


REPO_RE = re.compile(r"[a-z0-9_.~-]+(?:/[a-z0-9_.~-]+)+")
# generic heads that are in-repo paths, not owner names
GENERIC_HEADS = ("pods", "services", "src", "test", "tests", "docs", "data",
                 "pkg", "cmd", "lib", "app", "ee", "internal", "plugin",
                 "staging", "api", "controllers", "handlers")


def _project_key(component, orgs=None):
    """Extracts an `owner/repo` project from a free-form component field.
    Generic: any `owner/repo` (or `host.tld/a/b`) pattern counts; orgs from
    program_meta refine nothing here, they only feed the ghsa grouping."""
    c = (component or "").lower()
    if not c.strip("` '\""):
        return None
    for m in REPO_RE.finditer(c):
        repo = m.group(0).rstrip("/.,;-")
        head = repo.split("/")[0]
        if head in GENERIC_HEADS:
            continue
        parts = repo.split("/")
        return "/".join(parts[:3] if "." in head else parts[:2])
    return None


def projects_scanned(findings):
    """Number of distinct projects touched by findings (component field)."""
    return len({k for k in (_project_key(f.get("component")) for f in findings) if k})


_PUI_CACHE = None


def programs_ui():
    """Per-program UI metadata from harness.yaml (programs + program_meta +
    program_prefixes), injected into the kanban payload as programs_ui.
    Empty dict when no config: the template falls back to raw ids."""
    global _PUI_CACHE
    if _PUI_CACHE is not None:
        return _PUI_CACHE
    pui = {}
    try:
        from config import load_config, program_meta
        cfg = load_config()
        progs = cfg.get("programs") or {}
        prefixes = cfg.get("program_prefixes") or {}
        for p in progs:
            meta = program_meta(cfg, p)
            pfx = list(meta.get("prefixes") or [])
            pfx += [k for k, v in prefixes.items() if v == p]
            pui[p] = {
                "label": meta.get("label") or progs.get(p) or p,
                "report_file": meta.get("report_file") or "report.md",
                "prefixes": pfx,
                "orgs": meta.get("orgs") or [],
                "infra_hint": meta.get("infra_hint") or "",
            }
    except Exception:
        pui = {}
    _PUI_CACHE = pui
    return pui


def infra_group(c):
    """Short label of the human-provided resource expected to revive this
    claim. Per-program override: program_meta.<prog>.infra_hint in
    harness.yaml. Generic fallback otherwise."""
    prog = c.get("program") or ""
    hint = (programs_ui().get(prog) or {}).get("infra_hint")
    return hint or "specific infra/env (see claim reason)"


def human_gate(root):
    """Items awaiting a human decision/action.

    - `bloque` tasks from the queue (question asked to the user);
    - dormant claims whose reason assumes an environment/infra only
      the human can provide (needs-infra, config-dependent).
    """
    gate = {"queue_bloque": [], "claims_infra": [], "findings_hold": [],
            "findings_creds": [], "groups": {}}
    qpath = root / "data/queue.json"
    if qpath.exists():
        try:
            for t in json.loads(qpath.read_text(encoding="utf-8")).get("tasks", []):
                if t.get("statut") == "bloque":
                    gate["queue_bloque"].append({
                        "id": t.get("id"), "titre": t.get("titre"),
                        "question": t.get("question"),
                        "type": t.get("type") or "r1",
                        "updated_at": t.get("updated_at")})
        except Exception:
            pass
    cpath = root / "data/claims.json"
    if cpath.exists():
        try:
            for c in json.loads(cpath.read_text(encoding="utf-8")).get("claims", []):
                # Infra-gated: dead BECAUSE of infra (death_reason) OR
                # dormant whose wake trigger is infra (revive_on contains
                # infra-available) - dead for impact but only a
                # human-provided resource can revive them.
                revive = c.get("revive_on") or []
                infra_wait = c.get("death_reason") in \
                    ("needs-infra", "config-dependent") or \
                    "infra-available" in revive
                if c.get("status") == "dormant" and infra_wait:
                    g = infra_group(c)
                    gate["claims_infra"].append({
                        "id": c.get("id"), "titre": c.get("titre"),
                        "death_reason": c.get("death_reason"),
                        "program": c.get("program"),
                        "component": c.get("component"),
                        "group": g,
                        "ceiling_cvss": c.get("ceiling_cvss")})
        except Exception:
            pass
    fpath = root / "data/export/findings.json"
    if fpath.exists():
        try:
            for f in json.loads(fpath.read_text(encoding="utf-8")).get("findings", []):
                if f.get("status") == "hold":
                    gate["findings_hold"].append({
                        "id": f.get("id"), "titre": f.get("titre"),
                        "blocked_on": f.get("blocked_on") or "hold (reason not documented)",
                        "program": f.get("program"),
                        "cvss": f.get("cvss")})
                elif f.get("status") not in ("ferme", "fixe") and f.get("blocked_on"):
                    gate["findings_creds"].append({
                        "id": f.get("id"), "titre": f.get("titre"),
                        "status": f.get("status"),
                        "blocked_on": f.get("blocked_on"),
                        "program": f.get("program"),
                        "cvss": f.get("cvss")})
        except Exception:
            pass
    for c in gate["claims_infra"]:
        gate["groups"].setdefault(c["group"], []).append(c["id"])
    # Short labels for the strip: the full reason stays readable in the
    # Human tab. Infra/env -> short label like infra_group; everything
    # else = human decision (strategic holds...).
    for f in gate["findings_creds"]:
        gate["groups"].setdefault(infra_group(f), []).append(f["id"])
    for f in gate["findings_hold"]:
        bo = (f.get("blocked_on") or "").lower()
        if any(k in bo for k in ("creds", "credential", "env ",
                                   "infra", "cluster", "account",
                                   "sandbox", "tenant", "vpc")):
            g = infra_group(f)
        else:
            g = "human decision needed"
        gate["groups"].setdefault(g, []).append(f["id"])
    return gate


ACTIVE_STATUSES = ("candidat", "contre_expertise")


def _queue_helpers(root):
    """task_lane from queue.py (loaded under another name: `import queue`
    would pick the standard module or shadow this one) and the tmux window
    name of each lane (harness.yaml, window key)."""
    lane_of = lambda t: t.get("lane") or "?"
    try:
        spec = importlib.util.spec_from_file_location("bh_queue", root / "harness/scripts/queue.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        lane_of = mod.task_lane
    except Exception:
        pass
    windows = {}
    try:
        import yaml
        lanes = (yaml.safe_load((root / "harness.yaml").read_text(encoding="utf-8")) or {}).get("lanes") or {}
        windows = {k: (v or {}).get("window") or k for k, v in lanes.items()}
    except Exception:
        pass
    return lane_of, windows


def flow_states(root, findings):
    """Flow state of each finding: who holds it, based on the queue.
    A task concerns a finding if its id or title contains the finding id.
    Returns the orphans (active status without any live task: nothing
    will move them forward without the human)."""
    try:
        tasks = json.loads((root / "data/queue.json").read_text(encoding="utf-8")).get("tasks", [])
    except Exception:
        return []
    lane_of, windows = _queue_helpers(root)
    live = [t for t in tasks if t.get("statut") in ("a_faire", "en_cours", "bloque")]
    orphans = []
    for f in findings:
        fid = f.get("id") or ""
        mine = [t for t in live if fid and (fid in (t.get("id") or "") or fid in (t.get("titre") or ""))]
        by = {st: [t for t in mine if t["statut"] == st] for st in ("bloque", "en_cours", "a_faire")}
        if by["bloque"]:
            t = by["bloque"][0]
            f["flow"] = {"state": "toi", "task": t["id"], "why": t.get("question") or "blocked task"}
        elif f.get("status") == "pret":
            f["flow"] = {"state": "toi", "why": "pret: review and submission"}
        elif by["en_cours"]:
            t = by["en_cours"][0]
            owner = t.get("owner") or ""
            lane = owner[len("worker:"):] if owner.startswith("worker:") else lane_of(t)
            f["flow"] = {"state": "en_cours", "task": t["id"], "who": windows.get(lane, lane)}
        elif by["a_faire"]:
            t = by["a_faire"][0]
            lane = lane_of(t)
            f["flow"] = {"state": "en_file", "task": t["id"], "who": windows.get(lane, lane)}
        elif f.get("status") in ACTIVE_STATUSES and not f.get("blocked_on"):
            f["flow"] = {"state": "orpheline", "why": "active status without an a_faire, en_cours or blocked task"}
            orphans.append({"id": fid, "titre": f.get("titre"), "status": f.get("status"),
                            "program": f.get("program"), "cvss": f.get("cvss")})
    return orphans


def _md_escape(t):
    return str(t or "").replace("|", "\\|").replace("\n", " ").strip()


def write_markdown(data, out, root=None):
    """Minimal markdown view for mobile reading (GitHub renders md natively).

    Deliberately bare: ids + titles + statuses, sections collapsed by
    default. Sensitive detail stays in kanban.html / findings.json.
    """
    gate = data.get("human_gate") or {}
    findings = data.get("findings") or []
    subs = data.get("submissions") or []
    L = []
    A = L.append
    A(f"# {os.path.basename(ROOT)} - mobile view ({data.get('generated_at','?')})\n")
    A("_Deliberately minimal view. Details: `data/export/kanban.html` locally._\n")
    def bloc(titre, lignes, open_=False):
        if not lignes:
            return
        tag = "<details open>" if open_ else "<details>"
        A(f"{tag}<summary>{titre} ({len(lignes)})</summary>\n")
        A("\n".join(lignes))
        A("\n</details>\n")

    # Index slug -> relative folder path (private-reports first, archive/
    # as fallback for moved closed findings). Relative links: rendered by
    # GitHub regardless of branch/fork.
    base = pathlib.Path(root or ROOT)
    MARQUEURS = {"README.md", "CONTRE-EXPERTISE.md"}
    MARQUEURS.update((p.get("report_file") for p in programs_ui().values() if p.get("report_file")))
    def est_dossier(d):
        return d.is_dir() and any((d / m).exists() for m in MARQUEURS)
    dossiers = {}
    pr = base / "private-reports"
    if pr.is_dir():
        # top-level + one nesting level (e.g. private-reports/<program>/<id>)
        for d in list(pr.iterdir()) + list(pr.glob("*/*")):
            if est_dossier(d):
                dossiers.setdefault(d.name, f"../../{d.relative_to(base).as_posix()}")
    arch = base / "archive"
    if arch.is_dir():
        for d in arch.rglob("*"):
            if est_dossier(d):
                dossiers.setdefault(d.name, f"../../{d.relative_to(base).as_posix()}")
    # report_path/poc_path declared in findings.json (ids with -vibe- infix etc.)
    by_path = {}
    for f in findings:
        for k in ("report_path", "poc_path"):
            v = f.get(k)
            if v:
                d = (base / v.split("/repro")[0]).resolve()
                if est_dossier(d):
                    by_path[f["id"]] = f"../../{d.relative_to(base).as_posix()}"

    def link(slug, label=None):
        if not slug:
            return f"`{label or ''}`"
        if slug in dossiers:
            return f"[`{label or slug}`]({dossiers[slug]})"
        if slug in by_path:
            return f"[`{label or slug}`]({by_path[slug]})"
        # prefix match (30 chars) like findings.py validate, for ids with
        # a divergent infix (e.g. gv-vibe-<slug> vs <slug>)
        cand = [d for d in dossiers if d.startswith(slug[:30]) or slug.startswith(d[:30])]
        if len(cand) == 1:
            return f"[`{label or slug}`]({dossiers[cand[0]]})"
        return f"`{label or slug}`"

    # --- 3) factory pulse straight from the queue (all tasks, not only finding-linked)
    try:
        tasks = json.loads((pathlib.Path(root or ROOT) / "data/queue.json")
                           .read_text(encoding="utf-8")).get("tasks", [])
    except Exception:
        tasks = []
    act = [t for t in tasks if t.get("statut") in ("a_faire", "en_cours", "bloque")]
    enc = [t for t in act if t["statut"] == "en_cours"]
    afl = [t for t in act if t["statut"] == "a_faire"]
    blq = [t for t in act if t["statut"] == "bloque"]
    A(f"## Factory - {len(enc)} in progress | {len(afl)} to do | {len(blq)} blocked\n")
    def _lane_note(t):
        # an en_cours task taken by a lane other than its
        # target lane (cross-lane fallback when the target lane is dead) must
        # be visible as such, not as theft.
        tl = t.get("lane") or "auto"
        ow = (t.get("owner") or "").replace("worker:", "")
        if ow and tl not in ("auto", ow):
            return f" _(lane={tl}, taken by {ow[:16]} - cross-lane, target lane without worker)_"
        return f" _(lane={tl}, {(t.get('owner') or '?')[:20]})_"
    bloc("tasks in progress", [
        f"- {link(t['id'])}{_lane_note(t)}"
        for t in enc], open_=True)
    bloc("waiting queue", [
        f"- {link(t['id'])} - {_md_escape(t.get('titre'))}"
        for t in afl[:40]], open_=True)

    # --- 1) to decide: collapsed by category, counters visible at rest
    bloque = [t for t in gate.get("queue_bloque") or []]
    prets = [f for f in findings if (f.get("flow") or {}).get("state") == "toi"
             and f.get("status") == "pret"]
    orph = gate.get("findings_orphan") or []
    holds = gate.get("findings_hold") or []
    creds = gate.get("findings_creds") or []
    try:
        fb = json.loads((pathlib.Path(root or ROOT) / "data/harness-feedback.json")
                        .read_text(encoding="utf-8")).get("entries", [])
        fbp = sum(1 for e in fb if e.get("status") == "pending")
    except Exception:
        fbp = 0
    ntot = len(bloque) + len(prets) + len(orph) + len(holds) + fbp
    A(f"## To decide ({ntot}) - blocked {len(bloque)} | ready {len(prets)} | "
      f"orphans {len(orph)} | holds {len(holds)} | feedback {fbp}\n")

    bloc("blocking questions", [
        f"- {link(t.get('id','?'))} - {_md_escape(t.get('question') or t.get('titre'))[:150]}"
        for t in bloque])
    bloc("ready to submit", [
        f"- {link(f['id'])} - {_md_escape(f.get('titre'))[:90]}"
        for f in sorted(prets, key=lambda f: -(f.get("cvss") or 0))])
    # orphans ALWAYS visible (open section), a
    # candidate/CE without a task must no longer be invisible
    bloc("orphans (active without a task)", [
        f"- {link(f['id'])} ({f.get('status')}) - {_md_escape(f.get('titre'))[:80]}"
        for f in orph], open_=True)
    ect = data.get("en_cours_test") or []
    # collapsed by default - entries reappear in their
    # board column once handled; the section serves drift control (counter
    # in the summary), not day-to-day work tracking.
    bloc(f"in testing ({len(ect)}) - spotted/admitted claims + active candidat/CE findings", [
        f"- {x.get('kind')} {link(x['id'])} ({x.get('status')}, score {x.get('score')}) - {_md_escape(x.get('titre'))[:70]}"
        for x in ect[:60]], open_=False)
    bloc("holds", [
        f"- {link(f['id'])} - {_md_escape(f.get('blocked_on'))[:90]}"
        for f in holds])

    # --- 2) actually active submissions (composite status -> exclusion by pattern)
    DEAD_RE = re.compile(r"ferme|closed|duplicate|rejected|informative|wontfix|resolu|resolved|not applicable", re.I)
    live = [x for x in subs if not DEAD_RE.search(x.get("status") or "")]
    live.sort(key=lambda x: x.get("updated_at") or x.get("submitted_at") or "", reverse=True)
    A(f"## In flight ({len(live)} active submissions)\n")
    if live:
        A("<details><summary>table</summary>\n")
        A("| ref | finding | status | updated |")
        A("|---|---|---|---|")
        for x in live[:30]:
            ref = _md_escape(x.get("reference") or x.get("platform") or "?")
            ref = re.sub(r"https?://\S*?/(\d+)$", r"\1", ref)[:30]
            A("| {} | {} | {} | {} |".format(
                ref,
                link(x.get("finding_id")),
                _md_escape(x.get("status"))[:24],
                (x.get("updated_at") or x.get("submitted_at") or "?")[:10]))
        A("\n</details>")
    else:
        A("_None._")
    A("")


    # --- 4) one global pulse line
    usage = data.get("usage") or {}
    tok = (usage.get("input_tokens", 0) + usage.get("output_tokens", 0)) / 1e6
    A(f"---\n{len(findings)} findings tracked | {len(subs)} submissions | "
      f"{tok:.0f}M tokens | regenerated at every commit")
    out.write_text("\n".join(L) + "\n", encoding="utf-8")


def inline(payload):
    """Serializes for insertion into <script type="application/json">.

    `<` is escaped as \\u003c: without this, a `</script>` inside a text
    field would close the tag and break the page.
    """
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return raw.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-j", "--json", default=ROOT / "data/export/findings.json", type=pathlib.Path)
    ap.add_argument("-t", "--template", default=pathlib.Path(__file__).with_name("kanban_template.html"),
                    type=pathlib.Path)
    ap.add_argument("-o", "--out", default=ROOT / "data/export/kanban.html", type=pathlib.Path)
    ap.add_argument("--open", action="store_true", help="open the result in the browser")
    args = ap.parse_args()

    if not args.json.exists():
        sys.exit(f"not found: {args.json}")
    if not args.template.exists():
        sys.exit(f"template not found: {args.template}")

    data = json.loads(args.json.read_text(encoding="utf-8"))
    for key in ("findings", "submissions", "upstream_refs"):
        data.setdefault(key, [])
    # Chains view: data/export/chain-candidates.json written by watch-chains.py
    try:
        data["chain_candidates"] = json.loads(
            (ROOT / "data/export/chain-candidates.json").read_text(encoding="utf-8"))
    except Exception:
        data["chain_candidates"] = {"chains": [], "primitives": [], "rules": []}
    # B4 (review 2026-12-12): composite score has ONE implementation
    # (findings.score_composite); stamp it into the payload for findings that
    # predate the stamped field, so the template never recomputes it.
    try:
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        from findings import score_composite
        for f in data["findings"]:
            if f.get("score") is None:
                try:
                    f["score"] = score_composite(f)
                except Exception:
                    pass
    except Exception:
        pass
    data["generated_at"] = datetime.date.today().isoformat()

    # Closed findings never pushed (non-security: hardening, correctness,
    # false positives, by-design...) are excluded from the kanban. A tracked
    # submission (H1/GHSA/upstream issue) means "published" => kept.
    # program=public findings are also excluded unless they were posted
    # (tracked submission): unposted publics are only upstream issues to
    # write, not the active pipeline.
    pushed = {s["finding_id"] for s in data["submissions"]}
    kept = [f for f in data["findings"]
            if (f.get("status") not in ("ferme", "fixe") or f["id"] in pushed)
            and (f.get("program") != "public" or f["id"] in pushed)]
    data["excluded_count"] = len(data["findings"]) - len(kept)

    # Families: one card per family - the primary represents the bundle and
    # lists its instances, which are not displayed (detail in the report).
    # An instance is hidden only if its primary is displayed; otherwise it
    # stays visible (orphan family = anomaly to handle, not a duplicate to
    # hide).
    primaries = {(f.get("program"), f.get("family")) for f in kept
                 if f.get("family_role") == "primary" and f.get("family")}
    by_fam = {}
    for f in data["findings"]:
        if f.get("family"):
            by_fam.setdefault((f.get("program"), f.get("family")),
                              []).append(f)
    for f in kept:
        if f.get("family_role") == "primary" and f.get("family"):
            members = [m for m in by_fam.get(
                (f.get("program"), f.get("family")), [])
                if m.get("family_role") == "instance"]
            if members:
                f["family_members"] = [
                    {"id": m["id"], "status": m.get("status"),
                     "titre": m.get("titre")} for m in members]
    kept = [f for f in kept
            if not (f.get("family_role") == "instance"
                    and (f.get("program"), f.get("family")) in primaries)]
    data["findings"] = kept
    data["projects_scanned"] = projects_scanned(data["findings"])
    data["usage"] = usage_stats()  # canonical ledger or ACP fallback
    data["human_gate"] = human_gate(ROOT)
    orphans = flow_states(ROOT, data["findings"])
    data["human_gate"]["findings_orphan"] = orphans

    # + "in testing" section - claims
    # in audit/repro + candidat/contre_expertise findings, INCLUDING
    # non-submitted program=public (excluded from the board otherwise
    # -> invisible). an entry whose associated task
    # (repro-*/ce-*/r1-*) is `fait` has no reason to be displayed anymore
    # (the verdict is out, the status should have transitioned); only keep
    # an active or missing task.
    try:
        qdb = json.loads((ROOT / "data/queue.json").read_text(encoding="utf-8"))
        tstat = {t.get("id"): t.get("statut")
                 for t in qdb.get("tasks", [])}
    except Exception:
        tstat = {}
    def _active(cid, prefixes):
        # Active if AT LEAST one associated task is unfinished (or absent
        # when none exists yet); False only if all existing tasks are fait.
        seen = False
        for p in prefixes:
            s = tstat.get(p + cid)
            if s is not None:
                seen = True
                if s in ("a_faire", "en_cours", "bloque"):
                    return True
        return not seen
    try:
        cdb = json.loads((ROOT / "data/claims.json").read_text(encoding="utf-8"))
        claims_ec = [{"kind": "claim", "id": c.get("id"), "status": c.get("status"),
                      "titre": c.get("titre"), "score": c.get("ceiling_cvss"),
                      "repo": c.get("target_repo") or c.get("repo")}
                     for c in cdb.get("claims", [])
                     if c.get("status") in ("spotted", "admitted")
                     and _active(c.get("id"), ("repro-", "admit-"))]
    except Exception:
        claims_ec = []
    allf = json.loads(args.json.read_text(encoding="utf-8"))["findings"]
    finds_ec = [{"kind": "finding", "id": f["id"], "status": f.get("status"),
                 "titre": f.get("titre"), "score": f.get("cvss"),
                 "program": f.get("program")}
                for f in allf if f.get("status") in ("candidat", "contre_expertise")
                and _active(f["id"], ("ce-", "r1-", "report-"))]
    data["en_cours_test"] = sorted(claims_ec + finds_ec,
                                   key=lambda x: -(x.get("score") or 0))

    data["programs_ui"] = programs_ui()

    template = args.template.read_text(encoding="utf-8")
    if PLACEHOLDER not in template:
        sys.exit(f"{PLACEHOLDER} missing from the template")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(template.replace(PLACEHOLDER, inline(data)), encoding="utf-8")

    md_out = args.out.with_suffix(".md")
    write_markdown(data, md_out)

    usage = data["usage"] or {}
    tok = usage.get("input_tokens", 0) + usage.get("output_tokens", 0)
    print(f"{args.out}  ({args.out.stat().st_size / 1024:.0f} KB, "
          f"{len(data['findings'])} findings, {len(data['submissions'])} submissions, "
          f"{data['excluded_count']} non-security excluded, "
          f"{data['projects_scanned']} projects, {tok / 1e6:.1f}M tokens)")

    if args.open:
        import webbrowser
        webbrowser.open(args.out.resolve().as_uri())


if __name__ == "__main__":
    main()
