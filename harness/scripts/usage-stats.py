#!/usr/bin/env python3
"""usage-stats.py - build and verify the canonical token-usage base.

Collects local, offline usage traces from every supported channel, dedupes
overlapping sources, writes a versioned CSV base plus a summary JSON and a
coverage report, and offers sanity checks.

Supported sources (all optional, all local, never network):
  - data/devin-usage.csv                  Devin CLI sessions (one row/session)
  - data/runs/acp/**/export.json          ACP worker runs (devin/vibe/opencode)
  - data/runs/vibe/**/export.json         legacy Vibe worker runs (+ subagents)
  - data/usage/sources/*.jsonl            optional archived snapshots/estimates
  - OpenCode sqlite DB                    session_v2 (default ~/.local/share/opencode/opencode.db)
  - data/stats/openrouter-activity.csv    OpenRouter activity export (1 row/generation)
  - data/calibration/**/*.usage|response.json  one-shot API traces
  - data/**/meta.json                     local API gateway responses with usage

Dedupe rules:
  - ACP runtime=devin session_id already present in devin-usage.csv: the CSV
    row is authoritative (full Devin CLI session total); ACP metadata only
    enriches task/lane.
  - ACP runtime=opcode session_id already present in the OpenCode DB: the DB
    session_v2 row is authoritative (includes child sessions/thought tokens);
    the ACP export only enriches lane/task.
  - ACP export snapshots and on-disk exports are deduped by source_path
    (on-disk wins), then by record_id for the rest of the pipeline.

Usage:
  usage-stats.py                    regenerate data/usage/usage.csv + summary + coverage
  usage-stats.py --dry-run          print summary without writing
  usage-stats.py --verify           re-run sanity checks + compare with committed CSV
  usage-stats.py --self-test        run offline parser/dedupe fixtures
  usage-stats.py --summary          print totals by runtime/model only

Exit status is non-zero on any failed sanity check or (with --verify) if the
committed CSV differs from a fresh regeneration.
"""

import argparse
import collections
import csv
import datetime
import json
import os
import pathlib
import re
import sqlite3
import sys

FIELDS = [
    "record_id", "date", "timestamp", "runtime", "source", "provider",
    "model", "session_id", "parent_session_id", "task", "lane", "title",
    "input_tokens", "output_tokens", "reasoning_tokens",
    "cached_read_tokens", "cache_write_tokens", "requests", "cost_usd",
    "completeness", "estimated", "source_file", "notes",
]
TOKEN_FIELDS = ["input_tokens", "output_tokens", "reasoning_tokens",
                "cached_read_tokens", "cache_write_tokens"]
ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}|$)")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def repo_root():
    return pathlib.Path(__file__).resolve().parents[2]


def norm_ts(ts):
    if ts is None:
        return ""
    s = str(ts).strip()
    if not s:
        return ""
    if re.match(r"^\d{10}(?:\.\d+)?$", s):
        try:
            dt = datetime.datetime.fromtimestamp(float(s), tz=datetime.timezone.utc)
            return dt.isoformat()
        except (ValueError, OSError):
            return ""
    if re.match(r"^\d{13}$", s):
        try:
            dt = datetime.datetime.fromtimestamp(int(s) / 1000.0, tz=datetime.timezone.utc)
            return dt.isoformat()
        except (ValueError, OSError):
            return ""
    s = re.sub(r"^(\d{4}-\d{2}-\d{2})\s+", r"\1T", s)
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$", s):
        s += ":00"
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return s


def date_of(ts):
    m = re.match(r"^(\d{4}-\d{2}-\d{2})", ts or "")
    return m.group(1) if m else ""


def to_int(v):
    if v is None or v == "":
        return 0
    try:
        return int(round(float(v)))
    except (TypeError, ValueError):
        return 0


def to_float(v):
    if v is None or v == "":
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def clean(v):
    if v is None:
        return ""
    return re.sub(r"[\r\n]+", " ", str(v)).strip()


def model_provider(model):
    m = clean(model)
    if "/" in m:
        return m.split("/", 1)[0]
    if "-" in m:
        return m.split("-", 1)[0]
    return ""


def extract_usage(u):
    """Read camelCase / snake_case / OpenAI-style usage dicts."""
    u = u or {}
    return {
        "input_tokens": to_int(
            u.get("inputTokens") or u.get("input_tokens")
            or u.get("prompt_tokens") or u.get("promptTokens")),
        "output_tokens": to_int(
            u.get("outputTokens") or u.get("output_tokens")
            or u.get("completion_tokens") or u.get("completionTokens")),
        "reasoning_tokens": to_int(
            u.get("thoughtTokens") or u.get("reasoningTokens")
            or u.get("reasoning_tokens") or u.get("thought_tokens")),
        "cached_read_tokens": to_int(
            u.get("cachedReadTokens") or u.get("cached_input_tokens")
            or u.get("prompt_tokens_cached") or u.get("cachedTokens")
            or u.get("cached_tokens")),
        "cache_write_tokens": to_int(
            u.get("cacheWriteTokens") or u.get("cache_write_tokens")),
    }


def make_row(**kw):
    row = {f: "" for f in FIELDS}
    for f in TOKEN_FIELDS:
        row[f] = 0
    row["estimated"] = 0
    row["completeness"] = "measured"
    row.update(kw)
    for f in TOKEN_FIELDS:
        row[f] = to_int(row[f])
    row["requests"] = "" if row["requests"] in (None, "") else to_int(row["requests"])
    if row["estimated"] in ("1", 1, True, "true", "True"):
        row["estimated"] = 1
        if not row["completeness"] or row["completeness"] == "measured":
            row["completeness"] = "estimated"
    else:
        row["estimated"] = 0
    c = to_float(row["cost_usd"])
    row["cost_usd"] = "" if c is None else f"{c:.9f}".rstrip("0").rstrip(".")
    for f in ("record_id", "date", "timestamp", "runtime", "source", "provider",
              "model", "session_id", "parent_session_id", "task", "lane",
              "title", "source_file", "completeness", "notes"):
        row[f] = clean(row[f])
    return row


# --------------------------------------------------------------------------
# source readers

def read_devin_csv(path, root):
    rows = []
    if not path or not path.is_file():
        return rows
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            sid = clean(r.get("session_id"))
            if not sid or sid in ("TOTAL", "CTF-EXCLU"):
                continue
            ts = norm_ts(r.get("date"))
            rel = os.path.relpath(path, root) if path.is_relative_to(root) else str(path)
            rows.append(make_row(
                record_id=f"devin:{sid}", date=date_of(ts), timestamp=ts,
                runtime="devin", source="devin-usage-csv", provider="devin",
                model=r.get("model"), session_id=sid, title=r.get("title"),
                input_tokens=r.get("input_tokens"),
                output_tokens=r.get("output_tokens"),
                cached_read_tokens=r.get("cached_input_tokens"),
                reasoning_tokens=0, cache_write_tokens=0,
                source_file=rel, completeness="measured",
            ))
    return rows


def parse_acp_export(rec, source_file, root):
    d = rec.get("export") if isinstance(rec, dict) and "export" in rec else rec
    d = d or {}
    runtime = clean(d.get("runtime"))
    if runtime == "opcode":
        runtime = "opencode"
    usage = d.get("usage") or {}
    if not usage:
        return None, runtime
    model = clean(d.get("model"))
    provider = ""
    if runtime == "devin":
        provider = "devin"
    elif runtime == "vibe":
        provider = "mistral"
    elif runtime == "opencode":
        if "/" in model:
            provider, model = model.split("/", 1)
        else:
            provider = "opencode"
    ts = norm_ts(d.get("started_at") or d.get("ended_at"))
    u = extract_usage(usage)
    steps = d.get("steps")
    if steps is None:
        meta = (d.get("usage_update") or {}).get("_meta") or {}
        if isinstance(meta, dict):
            steps = meta.get("steps")
    cost = d.get("cost_usd")
    if cost is None:
        uc = (d.get("usage_update") or {}).get("cost")
        if isinstance(uc, dict) and uc.get("amount") is not None:
            cost = uc.get("amount")
    path = clean(source_file)
    task = pathlib.PurePosixPath(path).parent.name if path else ""
    sid = clean(d.get("session_id")) or path
    return make_row(
        record_id=f"{runtime}:acp:{sid}", date=date_of(ts), timestamp=ts,
        runtime=runtime, source="acp-export", provider=provider, model=model,
        session_id=sid, task=task, lane=d.get("lane"),
        input_tokens=u["input_tokens"], output_tokens=u["output_tokens"],
        reasoning_tokens=u["reasoning_tokens"],
        cached_read_tokens=u["cached_read_tokens"],
        cache_write_tokens=u["cache_write_tokens"],
        requests=steps, cost_usd=cost, source_file=path,
        completeness="measured",
    ), runtime


def parse_vibe_legacy(rec, source_file, root):
    d = rec.get("export") if isinstance(rec, dict) and "export" in rec else rec
    d = d or {}
    usage = d.get("usage") or {}
    if not usage:
        return []
    ts = norm_ts(d.get("started_at") or d.get("ended_at"))
    model = clean(d.get("model"))
    path = clean(source_file)
    task = pathlib.PurePosixPath(path).parent.name if path else ""
    sid = clean(d.get("session_id")) or path
    u = extract_usage(usage)
    out = [make_row(
        record_id=f"vibe:legacy:{sid}", date=date_of(ts), timestamp=ts,
        runtime="vibe", source="vibe-export", provider="mistral", model=model,
        session_id=sid, task=task, title="",
        input_tokens=u["input_tokens"], output_tokens=u["output_tokens"],
        reasoning_tokens=u["reasoning_tokens"],
        cached_read_tokens=u["cached_read_tokens"],
        cache_write_tokens=u["cache_write_tokens"],
        requests=d.get("steps"), cost_usd=d.get("cost_usd"),
        source_file=path, completeness="measured",
        notes="outcome=%s" % clean(d.get("outcome")) if d.get("outcome") else "",
    )]
    for s in d.get("subagents") or []:
        su = s.get("usage") or {}
        if not su:
            continue
        csid = clean(s.get("session_id"))
        if not csid:
            continue
        cs = norm_ts(None)
        cu = extract_usage(su)
        out.append(make_row(
            record_id=f"vibe:legacy:{csid}", date=date_of(ts), timestamp=ts,
            runtime="vibe", source="vibe-export", provider="mistral",
            model=s.get("model") or model, session_id=csid,
            parent_session_id=s.get("parent_session_id") or sid,
            task=task, title=clean(s.get("agent_name")),
            input_tokens=cu["input_tokens"], output_tokens=cu["output_tokens"],
            reasoning_tokens=cu["reasoning_tokens"],
            cached_read_tokens=cu["cached_read_tokens"],
            cache_write_tokens=cu["cache_write_tokens"],
            requests=s.get("steps"), cost_usd=s.get("cost_usd"),
            source_file=path, completeness="measured",
            notes="subagent root=%s" % clean(s.get("root_session_id")),
        ))
    return out


def load_jsonl_sources(sources_dir):
    by_kind = collections.defaultdict(list)
    meta = {"files": 0, "lines": 0, "bad": 0}
    if not sources_dir or not sources_dir.is_dir():
        return by_kind, meta
    for p in sorted(sources_dir.glob("*.jsonl")):
        meta["files"] += 1
        with open(p, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                meta["lines"] += 1
                try:
                    rec = json.loads(line)
                except Exception:
                    meta["bad"] += 1
                    continue
                kind = rec.get("kind") or "estimate"
                rec["_archive_file"] = str(p.relative_to(sources_dir))
                by_kind[kind].append(rec)
    return by_kind, meta


def load_acp_exports(root, runs_dir, archive_recs):
    """Return (rows, raw_counts, no_usage, seen_paths). On-disk exports win
    over archived snapshots for the same source_path."""
    seen = {}
    no_usage = collections.Counter()
    bad = []
    disk_paths = set()
    if runs_dir and runs_dir.is_dir():
        for exp in sorted(runs_dir.glob("**/export.json")):
            try:
                d = json.loads(exp.read_text(encoding="utf-8"))
            except Exception as e:
                bad.append((str(exp), str(e)))
                continue
            rel = os.path.relpath(exp, root)
            disk_paths.add(rel)
            row, runtime = parse_acp_export(d, rel, root)
            if row is None:
                no_usage[runtime or "?"] += 1
                continue
            seen[rel] = row
    archive_used = 0
    for rec in archive_recs:
        path = clean(rec.get("source_path"))
        if not path or path in disk_paths or path in seen:
            continue
        row, runtime = parse_acp_export(rec, path, root)
        if row is None:
            no_usage[runtime or "?"] += 1
            continue
        seen[path] = row
        archive_used += 1
    return list(seen.values()), {"disk_paths": len(disk_paths),
                                 "archive_used": archive_used,
                                 "bad": bad}, no_usage


def load_vibe_legacy(root, vibe_dir, archive_recs):
    seen_paths = set()
    rows = []
    disk_paths = 0
    if vibe_dir and vibe_dir.is_dir():
        for exp in sorted(vibe_dir.glob("**/export.json")):
            try:
                d = json.loads(exp.read_text(encoding="utf-8"))
            except Exception:
                continue
            rel = os.path.relpath(exp, root)
            seen_paths.add(rel)
            disk_paths += 1
            rows.extend(parse_vibe_legacy(d, rel, root))
    archive_used = 0
    for rec in archive_recs:
        path = clean(rec.get("source_path"))
        if not path or path in seen_paths:
            continue
        seen_paths.add(path)
        archive_used += 1
        rows.extend(parse_vibe_legacy(rec, path, root))
    return rows, {"disk_paths": disk_paths, "archive_used": archive_used}


def load_opencode(db_path, snapshot_recs):
    db_rows = {}
    origin = {"db": False, "db_rows": 0, "snapshot_rows": 0}
    if db_path and pathlib.Path(db_path).is_file():
        try:
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            req = dict(con.execute(
                "SELECT session_id, count(*) FROM session_message "
                "WHERE type='assistant' GROUP BY session_id"))
            for (sid, parent, title, model, cost, ti, to, tr, tc, tw,
                 agent, tcreated, tupdated) in con.execute(
                    "SELECT id,parent_id,title,model,cost,tokens_input,"
                    "tokens_output,tokens_reasoning,tokens_cache_read,"
                    "tokens_cache_write,agent,time_created,time_updated "
                    "FROM session_v2 ORDER BY time_created"):
                try:
                    m = json.loads(model) if model else {}
                except Exception:
                    m = {}
                rec = {"kind": "opencode_session", "id": sid,
                       "parent_id": parent, "title": title,
                       "provider": m.get("providerID"), "model": m.get("id"),
                       "cost": cost, "tokens_input": ti, "tokens_output": to,
                       "tokens_reasoning": tr, "tokens_cache_read": tc,
                       "tokens_cache_write": tw, "agent": agent,
                       "time_created": tcreated, "time_updated": tupdated,
                       "requests": req.get(sid, 0)}
                db_rows[sid] = rec
            con.close()
            origin["db"] = True
            origin["db_rows"] = len(db_rows)
        except sqlite3.Error:
            db_rows = {}
    for rec in snapshot_recs:
        sid = clean(rec.get("id"))
        if not sid or sid in db_rows:
            continue
        db_rows[sid] = rec
        origin["snapshot_rows"] += 1
    source_file = "~/.local/share/opencode/opencode.db"
    rows = []
    for sid, r in db_rows.items():
        ts = norm_ts(r.get("time_created"))
        rows.append(make_row(
            record_id=f"opencode:{sid}", date=date_of(ts), timestamp=ts,
            runtime="opencode", source="opencode-db",
            provider=r.get("provider"), model=r.get("model"),
            session_id=sid, parent_session_id=r.get("parent_id"),
            title=r.get("title"),
            input_tokens=r.get("tokens_input"),
            output_tokens=r.get("tokens_output"),
            reasoning_tokens=r.get("tokens_reasoning"),
            cached_read_tokens=r.get("tokens_cache_read"),
            cache_write_tokens=r.get("tokens_cache_write"),
            requests=r.get("requests"), cost_usd=r.get("cost"),
            source_file=source_file, completeness="measured",
            notes=("agent=%s" % clean(r.get("agent"))) if r.get("agent") else "",
        ))
    return rows, origin


def read_openrouter(path, root):
    rows = []
    if not path or not path.is_file():
        return rows
    rel = os.path.relpath(path, root) if path.is_relative_to(root) else str(path)
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            gid = clean(r.get("generation_id"))
            if not gid:
                continue
            ts = norm_ts(r.get("created_at"))
            notes = []
            if r.get("app_name"):
                notes.append("app=%s" % clean(r.get("app_name")))
            if r.get("api_key_name"):
                notes.append("key=%s" % clean(r.get("api_key_name")))
            if clean(r.get("cancelled")):
                notes.append("cancelled=%s" % clean(r.get("cancelled")))
            if clean(r.get("cost_cache")):
                notes.append("cost_cache=%s" % clean(r.get("cost_cache")))
            rows.append(make_row(
                record_id=f"openrouter:{gid}", date=date_of(ts), timestamp=ts,
                runtime="openrouter", source="openrouter-activity",
                provider=r.get("provider_name"),
                model=r.get("model_permaslug"), session_id=gid,
                task=r.get("app_name"), requests=1,
                input_tokens=r.get("tokens_prompt"),
                output_tokens=r.get("tokens_completion"),
                reasoning_tokens=r.get("tokens_reasoning"),
                cached_read_tokens=r.get("tokens_cached"),
                cache_write_tokens=0, cost_usd=r.get("cost_total"),
                source_file=rel, completeness="measured",
                notes="; ".join(notes),
            ))
    return rows


def _calibration_date_from_meta(path):
    try:
        txt = path.read_text(encoding="utf-8", errors="replace").splitlines()[0]
        m = re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[+-]\d{2}:\d{2}|Z)?", txt)
        if m:
            return norm_ts(m.group(0))
    except Exception:
        pass
    return ""


def read_calibration(root, cal_dir):
    rows = []
    gaps = {"empty_response_json": [], "runs_without_token_trace": 0}
    if not cal_dir or not cal_dir.is_dir():
        return rows, gaps
    # *.usage JSON traces (OpenRouter-style one-shot)
    for p in sorted(cal_dir.glob("**/*.usage")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            gaps["empty_response_json"].append(os.path.relpath(p, root))
            continue
        u = d.get("usage") or {}
        model = clean(d.get("model"))
        ts = norm_ts(d.get("created") or d.get("date") or d.get("timestamp"))
        rel = os.path.relpath(p, root)
        details = u.get("prompt_tokens_details") or {}
        cdetails = u.get("completion_tokens_details") or {}
        rows.append(make_row(
            record_id=f"calibration:usage:{rel}", date=date_of(ts),
            timestamp=ts, runtime="calibration",
            source="calibration-usage", provider=model_provider(model),
            model=model, session_id=rel, task=p.parent.name,
            title=p.name, requests=1,
            input_tokens=u.get("prompt_tokens"),
            output_tokens=u.get("completion_tokens"),
            reasoning_tokens=cdetails.get("reasoning_tokens"),
            cached_read_tokens=details.get("cached_tokens"),
            cache_write_tokens=details.get("cache_write_tokens"),
            cost_usd=u.get("cost"), source_file=rel,
            completeness="measured",
            notes="timestamp not recorded in usage trace" if not ts else "",
        ))
    # response.json OpenAI/Mistral-style responses
    for p in sorted(cal_dir.glob("**/response.json")):
        rel = os.path.relpath(p, root)
        try:
            raw = p.read_text(encoding="utf-8")
            d = json.loads(raw) if raw.strip() else None
        except Exception:
            d = None
        if not d or not d.get("usage"):
            gaps["empty_response_json"].append(rel)
            continue
        u = d.get("usage") or {}
        model = clean(d.get("model"))
        ts = norm_ts(d.get("created")) or _calibration_date_from_meta(p.with_name("meta.txt"))
        details = u.get("prompt_tokens_details") or {}
        cdetails = u.get("completion_tokens_details") or {}
        rows.append(make_row(
            record_id=f"calibration:response:{p.parent.name}",
            date=date_of(ts), timestamp=ts, runtime="calibration",
            source="calibration-response", provider=model_provider(model),
            model=model, session_id=p.parent.name, task=p.parent.name,
            requests=1, input_tokens=u.get("prompt_tokens"),
            output_tokens=u.get("completion_tokens"),
            reasoning_tokens=cdetails.get("reasoning_tokens"),
            cached_read_tokens=details.get("cached_tokens"),
            cache_write_tokens=details.get("cache_write_tokens"),
            cost_usd=u.get("cost"), source_file=rel,
            completeness="measured",
        ))
    # Count calibration run directories that only carry meta/log traces
    traced_dirs = set()
    for p in cal_dir.glob("**/response.json"):
        try:
            raw = p.read_text(encoding="utf-8")
            d = json.loads(raw) if raw.strip() else None
        except Exception:
            d = None
        if d and d.get("usage"):
            traced_dirs.add(p.parent)
    for p in cal_dir.glob("**/*.usage"):
        traced_dirs.add(p.parent)
    for d in sorted(x for x in cal_dir.glob("*/*") if x.is_dir()):
        # run directories live one level deeper (e.g. <campaign>/runs/<run>)
        if d.name == "runs":
            continue
    for run in sorted(cal_dir.glob("**/meta.txt")):
        if run.parent not in traced_dirs:
            gaps["runs_without_token_trace"] += 1
    return rows, gaps


def read_meta_json(root, runtime_cfg):
    rows = []
    files = []
    for p in sorted(root.glob("data/**/meta.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        u = d.get("usage")
        if not isinstance(u, dict) or not u:
            continue
        files.append(os.path.relpath(p, root))
        model = clean(d.get("model") or d.get("modele"))
        runtime = clean(runtime_cfg.get("runtime") or "gateway")
        provider = clean(runtime_cfg.get("provider")) or model_provider(model) or "gateway"
        ts = norm_ts(d.get("date") or d.get("timestamp") or d.get("created"))
        details = u.get("prompt_tokens_details") or {}
        rel = os.path.relpath(p, root)
        rid = clean(d.get("response_id")) or rel
        rows.append(make_row(
            record_id=f"{runtime}:meta:{rid}", date=date_of(ts), timestamp=ts,
            runtime=runtime, source="meta-json", provider=provider, model=model,
            session_id=clean(d.get("response_id")) or rel,
            task=p.parent.name, requests=1,
            input_tokens=u.get("prompt_tokens") or u.get("input_tokens"),
            output_tokens=u.get("completion_tokens") or u.get("output_tokens"),
            reasoning_tokens=u.get("reasoning_tokens"),
            cached_read_tokens=details.get("cached_tokens"),
            cache_write_tokens=details.get("cache_write_tokens"),
            cost_usd=d.get("cost_usd") if d.get("cost_usd") is not None else u.get("cost"),
            source_file=rel, completeness="measured",
            notes="finish_reason=%s" % clean(d.get("finish_reason")) if d.get("finish_reason") else "",
        ))
    return rows, {"files": files}


def read_estimates(recs):
    rows = []
    for r in recs:
        rid = clean(r.get("id") or r.get("record_id"))
        if not rid:
            continue
        ts = norm_ts(r.get("timestamp") or r.get("date"))
        rows.append(make_row(
            record_id=f"estimate:{rid}", date=date_of(ts), timestamp=ts,
            runtime=r.get("runtime") or "estimated",
            source=r.get("source") or "estimate", provider=r.get("provider"),
            model=r.get("model"), session_id=r.get("session_id") or rid,
            parent_session_id=r.get("parent_session_id"), task=r.get("task"),
            lane=r.get("lane"), title=r.get("title"),
            input_tokens=r.get("input_tokens"),
            output_tokens=r.get("output_tokens"),
            reasoning_tokens=r.get("reasoning_tokens"),
            cached_read_tokens=r.get("cached_read_tokens"),
            cache_write_tokens=r.get("cache_write_tokens"),
            requests=r.get("requests"), cost_usd=r.get("cost_usd"),
            source_file=r.get("source_file") or "data/usage/sources",
            completeness="estimated", estimated=1, notes=r.get("notes"),
        ))
    return rows


# --------------------------------------------------------------------------
# build / dedupe

def sum_tokens(rows):
    out = {f: 0 for f in TOKEN_FIELDS}
    out["rows"] = len(rows)
    cost = 0.0
    any_cost = False
    for r in rows:
        for f in TOKEN_FIELDS:
            out[f] += int(r.get(f) or 0)
        if r.get("cost_usd") not in ("", None):
            cost += float(r.get("cost_usd") or 0)
            any_cost = True
    out["cost_usd"] = cost if any_cost else None
    return out


def build_rows(opts, root):
    stats = {
        "sources": {}, "dedupe": {}, "gaps": {}, "skipped": {},
    }
    sources_dir = opts.sources_dir or (root / "data/usage/sources")
    by_kind, jsonl_meta = load_jsonl_sources(sources_dir)
    stats["sources"]["archive_jsonl"] = {
        "dir": os.path.relpath(sources_dir, root) if sources_dir.is_relative_to(root) else str(sources_dir),
        "files": jsonl_meta["files"], "lines": jsonl_meta["lines"],
        "bad_lines": jsonl_meta["bad"],
        "kinds": {k: len(v) for k, v in sorted(by_kind.items())},
    }

    runtime_cfg = {}
    cfg_path = root / "data/usage/channels.json"
    if cfg_path.is_file():
        try:
            runtime_cfg = json.loads(cfg_path.read_text(encoding="utf-8")).get("meta_json") or {}
        except Exception:
            runtime_cfg = {}

    raw_by_source = {}

    devin_path = opts.devin_csv or (root / "data/devin-usage.csv")
    devin_rows = read_devin_csv(devin_path, root)
    raw_by_source["devin-usage-csv"] = [dict(r) for r in devin_rows]
    stats["sources"]["devin_csv"] = {"path": str(devin_path), "rows": len(devin_rows)}

    runs_dir = opts.runs_dir or (root / "data/runs/acp")
    acp_rows, acp_meta, acp_no_usage = load_acp_exports(
        root, runs_dir, by_kind.get("acp_export") or [])
    raw_by_source["acp-export"] = [dict(r) for r in acp_rows]
    stats["sources"]["acp_exports"] = {
        "dir": os.path.relpath(runs_dir, root) if runs_dir.is_relative_to(root) else str(runs_dir),
        "disk_paths": acp_meta["disk_paths"],
        "archive_used": acp_meta["archive_used"],
        "rows_with_usage": len(acp_rows),
        "bad_json": len(acp_meta["bad"]),
        "no_usage_skipped": dict(sorted(acp_no_usage.items())),
    }
    stats["skipped"]["acp_no_usage"] = sum(acp_no_usage.values())

    vibe_dir = opts.vibe_dir or (root / "data/runs/vibe")
    vibe_rows, vibe_meta = load_vibe_legacy(
        root, vibe_dir, by_kind.get("vibe_legacy") or [])
    raw_by_source["vibe-export"] = [dict(r) for r in vibe_rows]
    parent_count = sum(1 for r in vibe_rows if not r.get("parent_session_id"))
    stats["sources"]["vibe_legacy_exports"] = {
        "dir": os.path.relpath(vibe_dir, root) if vibe_dir.is_relative_to(root) else str(vibe_dir),
        "disk_paths": vibe_meta["disk_paths"],
        "archive_used": vibe_meta["archive_used"],
        "rows": len(vibe_rows), "parents": parent_count,
        "subagents": len(vibe_rows) - parent_count,
    }

    db_path = opts.opencode_db or os.environ.get("OPENCODE_DB") or os.path.expanduser(
        "~/.local/share/opencode/opencode.db")
    opencode_rows, oc_meta = load_opencode(db_path, by_kind.get("opencode_session") or [])
    raw_by_source["opencode-db"] = [dict(r) for r in opencode_rows]
    stats["sources"]["opencode_db"] = {
        "path": str(db_path), "read_from_db": oc_meta["db"],
        "db_rows": oc_meta["db_rows"], "snapshot_fallback_rows": oc_meta["snapshot_rows"],
        "rows": len(opencode_rows),
    }

    or_path = opts.openrouter_csv or (root / "data/stats/openrouter-activity.csv")
    or_rows = read_openrouter(or_path, root)
    raw_by_source["openrouter-activity"] = [dict(r) for r in or_rows]
    stats["sources"]["openrouter"] = {"path": str(or_path), "rows": len(or_rows)}

    cal_dir = opts.calibration_dir or (root / "data/calibration")
    cal_rows, cal_gaps = read_calibration(root, cal_dir)
    raw_by_source["calibration-usage"] = [dict(r) for r in cal_rows if r["source"] == "calibration-usage"]
    raw_by_source["calibration-response"] = [dict(r) for r in cal_rows if r["source"] == "calibration-response"]
    stats["sources"]["calibration"] = {
        "dir": str(cal_dir),
        "usage_rows": len(raw_by_source["calibration-usage"]),
        "response_rows": len(raw_by_source["calibration-response"]),
        "empty_or_invalid_response_json": len(cal_gaps["empty_response_json"]),
        "runs_without_token_trace": cal_gaps["runs_without_token_trace"],
    }
    stats["gaps"]["calibration_empty_response_json"] = cal_gaps["empty_response_json"]
    stats["gaps"]["calibration_runs_without_token_trace"] = cal_gaps["runs_without_token_trace"]

    meta_rows, meta_meta = read_meta_json(root, runtime_cfg)
    meta_source = meta_rows[0]["source"] if meta_rows else "meta-json"
    raw_by_source[meta_source] = [dict(r) for r in meta_rows]
    stats["sources"]["meta_json"] = {"files": len(meta_meta["files"]),
                                     "rows": len(meta_rows),
                                     "runtime": runtime_cfg.get("runtime") or "gateway"}
    stats["sources"]["meta_json"]["files_list"] = meta_meta["files"]

    est_rows = read_estimates(by_kind.get("estimate") or [])
    raw_by_source["estimate"] = [dict(r) for r in est_rows]
    stats["sources"]["estimates"] = {"rows": len(est_rows),
                                     "ids": [r["record_id"] for r in est_rows]}

    # --- dedupe ACP devin vs devin CSV
    devin_by_sid = {r["session_id"]: r for r in devin_rows}
    oc_by_sid = {r["session_id"]: r for r in opencode_rows}
    kept_acp = []
    acp_dev_matched = acp_oc_matched = 0
    acp_dev_unmatched = acp_oc_unmatched = 0
    acp_dev_no_usage = 0
    for r in acp_rows:
        if r["runtime"] == "devin":
            target = devin_by_sid.get(r["session_id"])
            if target is not None:
                acp_dev_matched += 1
                if not target["task"]:
                    target["task"] = r["task"]
                if not target["lane"]:
                    target["lane"] = r["lane"]
                note = "acp_export=%s; deduped=acp-export-vs-devin-csv" % r["source_file"]
                target["notes"] = (target["notes"] + "; " + note).strip("; ")
                continue
            acp_dev_unmatched += 1
            kept_acp.append(r)
            continue
        if r["runtime"] == "opencode":
            target = oc_by_sid.get(r["session_id"])
            if target is not None:
                acp_oc_matched += 1
                if not target["task"]:
                    target["task"] = r["task"]
                if not target["lane"]:
                    target["lane"] = r["lane"]
                note = "acp_export=%s; deduped=acp-opcode-vs-opencode-db" % r["source_file"]
                target["notes"] = (target["notes"] + "; " + note).strip("; ")
                # record token delta for the coverage report
                deltas = {f: int(target[f]) - int(r[f]) for f in TOKEN_FIELDS}
                stats.setdefault("dedupe_deltas", []).append({
                    "session_id": r["session_id"], "path": r["source_file"],
                    "db_minus_acp": deltas,
                })
                continue
            acp_oc_unmatched += 1
            kept_acp.append(r)
            continue
        kept_acp.append(r)

    stats["dedupe"] = {
        "acp_devin_matched_csv": acp_dev_matched,
        "acp_devin_unmatched_kept": acp_dev_unmatched,
        "acp_opencode_matched_db": acp_oc_matched,
        "acp_opencode_unmatched_kept": acp_oc_unmatched,
        "acp_rows_dropped": acp_dev_matched + acp_oc_matched,
        "vibe_legacy_subagent_rows": len(vibe_rows) - parent_count,
    }

    rows = (devin_rows + kept_acp + vibe_rows + opencode_rows + or_rows
            + cal_rows + meta_rows + est_rows)
    # stable sort, undated rows last within runtime/id order
    rows.sort(key=lambda r: (r["timestamp"] == "", r["timestamp"],
                             r["runtime"], r["record_id"]))

    # expected source sums after dedupe (for sanity checks)
    expected = {}
    expected["devin-usage-csv"] = sum_tokens(devin_rows)
    expected["acp-export"] = sum_tokens(kept_acp)
    expected["vibe-export"] = sum_tokens(vibe_rows)
    expected["opencode-db"] = sum_tokens(opencode_rows)
    expected["openrouter-activity"] = sum_tokens(or_rows)
    expected["calibration-usage"] = sum_tokens(
        [r for r in cal_rows if r["source"] == "calibration-usage"])
    expected["calibration-response"] = sum_tokens(
        [r for r in cal_rows if r["source"] == "calibration-response"])
    expected[meta_source] = sum_tokens(meta_rows)
    expected["estimate"] = sum_tokens(est_rows)
    stats["expected_source_totals"] = expected
    stats["raw_source_totals"] = {k: sum_tokens(v) for k, v in raw_by_source.items()
                                  if k != "estimate"}
    return rows, stats


# --------------------------------------------------------------------------
# summary / coverage / checks

def summarize(rows):
    by_runtime = {}
    for (rt,), grp in sorted(_group(rows, "runtime").items()):
        s = sum_tokens(grp)
        s["measured_rows"] = sum(1 for r in grp if r.get("estimated") in (0, "", "0"))
        s["estimated_rows"] = sum(1 for r in grp if r.get("estimated") in (1, "1"))
        dates = [r["date"] for r in grp if r["date"]]
        s["date_min"] = min(dates) if dates else ""
        s["date_max"] = max(dates) if dates else ""
        by_runtime[rt] = s
    by_model = {}
    for key, grp in sorted(_group(rows, "runtime", "provider", "model").items()):
        s = sum_tokens(grp)
        by_model["|".join("" if x is None else str(x) for x in key)] = s
    by_source = {}
    for src, grp in sorted(_group(rows, "runtime", "source").items()):
        s = sum_tokens(grp)
        by_source["|".join("" if x is None else str(x) for x in src)] = s
    by_month = {}
    for (m,), grp in sorted(_group(rows, "month").items()):
        by_month[m] = sum_tokens(grp)
    total = sum_tokens(rows)
    total["measured_rows"] = sum(1 for r in rows if r.get("estimated") in (0, "", "0"))
    total["estimated_rows"] = sum(1 for r in rows if r.get("estimated") in (1, "1"))
    dates = [r["date"] for r in rows if r["date"]]
    total["date_min"] = min(dates) if dates else ""
    total["date_max"] = max(dates) if dates else ""
    return {"total": total, "by_runtime": by_runtime, "by_model": by_model,
            "by_source": by_source, "by_month": by_month}


def _group(rows, *fields):
    out = collections.defaultdict(list)
    for r in rows:
        key = []
        for f in fields:
            if f == "month":
                key.append((r.get("date") or "unknown")[:7])
            else:
                key.append(r.get(f) or "")
        out[tuple(key)].append(r)
    return out


def column_coverage(rows):
    cov = {}
    for f in FIELDS:
        nonempty = sum(1 for r in rows if str(r.get(f, "")).strip() not in ("", "0"))
        # treat numeric zero token as present for token columns
        if f in TOKEN_FIELDS:
            nonempty = len(rows)
        cov[f] = round(100.0 * nonempty / len(rows), 1) if rows else 0.0
    return cov


def run_sanity(rows, stats):
    checks = []
    def add(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    # unique record ids
    ids = collections.Counter(r.get("record_id") for r in rows)
    dups = [k for k, v in ids.items() if v > 1 or not k]
    add("unique_record_id", not dups, "duplicates=%s" % dups[:5] if dups else "all unique")
    # duplicate session identity within same runtime+source (excluding zero-token?)
    # (session_id may legitimately repeat across distinct sources/channels;
    # record_id is the canonical key)
    add("required_columns", all(f in (rows[0] if rows else {}) for f in FIELDS),
        "fields=%d" % len(FIELDS))
    # non-negative token counts
    neg = [(r["record_id"], f, r[f]) for r in rows for f in TOKEN_FIELDS
           if (r.get(f) or 0) < 0]
    add("non_negative_tokens", not neg, "negatives=%s" % neg[:5] if neg else "ok")
    # timestamps parse + date consistency
    bad_ts = [r["record_id"] for r in rows if r.get("timestamp")
              and not ISO_RE.match(r["timestamp"])]
    bad_date = [r["record_id"] for r in rows if r.get("date")
                and not DATE_RE.match(r["date"])]
    add("timestamps_parse", not bad_ts, "bad=%s" % bad_ts[:5] if bad_ts else "ok")
    add("dates_parse", not bad_date, "bad=%s" % bad_date[:5] if bad_date else "ok")
    # runtime/source/session must be present, model nearly always
    missing_rt = [r["record_id"] for r in rows if not r.get("runtime")]
    missing_src = [r["record_id"] for r in rows if not r.get("source")]
    missing_sid = [r["record_id"] for r in rows if not r.get("session_id")]
    missing_model = [r["record_id"] for r in rows if not r.get("model")]
    add("runtime_source_session_present",
        not (missing_rt or missing_src or missing_sid),
        "runtime=%d source=%d session=%d missing" %
        (len(missing_rt), len(missing_src), len(missing_sid)))
    model_cov = 100.0 * (len(rows) - len(missing_model)) / len(rows) if rows else 0.0
    add("model_coverage_ge_99", model_cov >= 99.0,
        "%.1f%% missing=%d %s" % (model_cov, len(missing_model), missing_model[:3]))
    # date bounds sane
    dates = [r["date"] for r in rows if r.get("date")]
    today = datetime.date.today().isoformat()
    add("date_range_sane", bool(dates) and min(dates) >= "2026-01-01" and max(dates) <= today,
        "%s -> %s" % (min(dates) if dates else "", max(dates) if dates else ""))
    # source totals equal expected after dedupe
    actual_by_source = {}
    for r in rows:
        actual_by_source.setdefault(r["source"], []).append(r)
    src_ok = True
    src_detail = []
    for src, exp in sorted((stats or {}).get("expected_source_totals", {}).items()):
        act = sum_tokens(actual_by_source.get(src, []))
        mism = [f for f in TOKEN_FIELDS if act[f] != exp[f]]
        exp_rows = exp.get("rows")
        if act["rows"] != exp_rows or mism:
            src_ok = False
            src_detail.append("%s rows %s/%s diff=%s" %
                              (src, act["rows"], exp_rows, mism))
    add("source_totals_match", src_ok, "; ".join(src_detail) if src_detail else "all sources reconciled")
    # column coverage report
    cov = column_coverage(rows)
    add("timestamp_coverage_ge_95", cov.get("timestamp", 0) >= 95.0,
        "%.1f%%" % cov.get("timestamp", 0))
    add("rows_nonzero", len(rows) > 0, "rows=%d" % len(rows))
    return checks, cov


def render_coverage(rows, stats, summary, checks, cov, root, notes_path):
    lines = []
    A = lines.append
    A("# Coverage report - canonical token usage base")
    A("")
    A("Generated by `harness/scripts/usage-stats.py` (offline; no network).")
    A("")
    t = summary["total"]
    A("## Global totals")
    A("")
    A("| metric | value |")
    A("|---|---|")
    A("| rows (sessions/runs/generations) | %d |" % t["rows"])
    A("| measured rows | %d |" % t["measured_rows"])
    A("| estimated rows | %d |" % t["estimated_rows"])
    for f in TOKEN_FIELDS:
        A("| %s | %d |" % (f, t[f]))
    A("| cost_usd (known only) | %s |" %
      ("%.4f" % t["cost_usd"] if t.get("cost_usd") is not None else "n/a"))
    A("| date_min | %s |" % t["date_min"])
    A("| date_max | %s |" % t["date_max"])
    A("")
    A("## Totals by runtime")
    A("")
    A("| runtime | rows | meas | est | input | output | reasoning | cached_read | cache_write | date_min | date_max | cost_usd |")
    A("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|---|---:|")
    for rt, s in summary["by_runtime"].items():
        A("| %s | %d | %d | %d | %d | %d | %d | %d | %d | %s | %s | %s |" % (
            rt, s["rows"], s["measured_rows"], s["estimated_rows"],
            s["input_tokens"], s["output_tokens"], s["reasoning_tokens"],
            s["cached_read_tokens"], s["cache_write_tokens"],
            s["date_min"], s["date_max"],
            ("%.4f" % s["cost_usd"]) if s.get("cost_usd") is not None else ""))
    A("")
    A("## Totals by runtime/source")
    A("")
    A("| runtime|source | rows | input | output | reasoning | cached_read | cache_write | cost_usd |")
    A("|---|---:|---:|---:|---:|---:|---:|---:|")
    for key, s in summary["by_source"].items():
        A("| %s | %d | %d | %d | %d | %d | %d | %s |" % (
            key, s["rows"], s["input_tokens"], s["output_tokens"],
            s["reasoning_tokens"], s["cached_read_tokens"],
            s["cache_write_tokens"],
            ("%.4f" % s["cost_usd"]) if s.get("cost_usd") is not None else ""))
    A("")
    A("## Totals by runtime/provider/model")
    A("")
    A("| runtime|provider|model | rows | input | output | reasoning | cached_read | cost_usd |")
    A("|---|---:|---:|---:|---:|---:|---:|")
    for key, s in summary["by_model"].items():
        A("| %s | %d | %d | %d | %d | %d | %s |" % (
            key, s["rows"], s["input_tokens"], s["output_tokens"],
            s["reasoning_tokens"], s["cached_read_tokens"],
            ("%.4f" % s["cost_usd"]) if s.get("cost_usd") is not None else ""))
    A("")
    A("## Sources scanned")
    A("")
    for name, info in sorted(stats.get("sources", {}).items()):
        A("- **%s**: `%s`" % (name, json.dumps(info, ensure_ascii=False, sort_keys=True)))
    A("")
    A("## Dedupe and skipped rows")
    A("")
    for k, v in sorted(stats.get("dedupe", {}).items()):
        A("- %s: %s" % (k, v))
    for k, v in sorted(stats.get("skipped", {}).items()):
        A("- skipped %s: %s" % (k, v))
    deltas = stats.get("dedupe_deltas") or []
    if deltas:
        A("- OpenCode DB vs ACP opcode export deltas (DB minus export):")
        for d in deltas:
            A("  - `%s` (`%s`): %s" % (d["session_id"], d["path"],
                                       json.dumps(d["db_minus_acp"], sort_keys=True)))
    A("")
    A("## Sanity checks")
    A("")
    A("| check | status | detail |")
    A("|---|---|---|")
    for c in checks:
        A("| %s | %s | %s |" % (c["check"], "OK" if c["ok"] else "FAIL",
                                 str(c["detail"]).replace("|", "/")))
    A("")
    A("## Column coverage (% non-empty; token columns always present)")
    A("")
    A("| column | coverage pct |")
    A("|---|---:|")
    for f in FIELDS:
        A("| %s | %.1f |" % (f, cov.get(f, 0)))
    A("")
    if notes_path and pathlib.Path(notes_path).is_file():
        A(pathlib.Path(notes_path).read_text(encoding="utf-8").rstrip())
        A("")
    return "\n".join(lines).rstrip() + "\n"


def write_csv(rows, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})


def read_csv_rows(path):
    rows = []
    if not path.is_file():
        return rows
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            for f in TOKEN_FIELDS:
                r[f] = to_int(r.get(f))
            r["estimated"] = 1 if str(r.get("estimated", "0")) in ("1", "true", "True") else 0
            r["requests"] = "" if r.get("requests") in ("", None) else to_int(r.get("requests"))
            rows.append(r)
    return rows


def print_summary(summary, rows=None):
    t = summary["total"]
    print("rows=%d measured=%d estimated=%d period=%s..%s" % (
        t["rows"], t["measured_rows"], t["estimated_rows"],
        t["date_min"], t["date_max"]))
    print("input=%d output=%d reasoning=%d cached_read=%d cache_write=%d cost_usd=%s" % (
        t["input_tokens"], t["output_tokens"], t["reasoning_tokens"],
        t["cached_read_tokens"], t["cache_write_tokens"],
        ("%.4f" % t["cost_usd"]) if t.get("cost_usd") is not None else "n/a"))
    print("\nBy runtime:")
    print("%-14s %6s %8s %14s %12s %10s %14s %8s" % (
        "runtime", "rows", "meas/est", "input", "output", "reasoning",
        "cached_read", "cost_usd"))
    for rt, s in summary["by_runtime"].items():
        print("%-14s %6d %4d/%-4d %14d %12d %10d %14d %8s" % (
            rt, s["rows"], s["measured_rows"], s["estimated_rows"],
            s["input_tokens"], s["output_tokens"], s["reasoning_tokens"],
            s["cached_read_tokens"],
            ("%.4f" % s["cost_usd"]) if s.get("cost_usd") is not None else "-"))


# --------------------------------------------------------------------------
# self-test with tiny offline fixtures

def self_test():
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        root = pathlib.Path(td)
        (root / "data/runs/acp/run1").mkdir(parents=True)
        (root / "data/runs/vibe").mkdir(parents=True)
        (root / "data/stats").mkdir(parents=True)
        (root / "data/calibration").mkdir(parents=True)
        (root / "data/usage/sources").mkdir(parents=True)
        # devin CSV + matching acp devin export (dedupe -> CSV wins)
        (root / "data/devin-usage.csv").write_text(
            "date,session_id,title,model,input_tokens,output_tokens,cached_input_tokens\n"
            "2026-08-14 12:13,sess-a,hello,model-a,100,10,5\n", encoding="utf-8")
        (root / "data/runs/acp/run1/export.json").write_text(json.dumps({
            "runtime": "devin", "lane": "r1", "started_at": "2026-08-14T12:13:00+00:00",
            "model": "model-a", "session_id": "sess-a",
            "usage": {"inputTokens": 50, "outputTokens": 5, "cachedReadTokens": 2}}),
            encoding="utf-8")
        # opencode DB snapshot + matching acp opcode export (dedupe -> DB wins)
        (root / "data/usage/sources/oc.jsonl").write_text(json.dumps({
            "kind": "opencode_session", "id": "ses_x", "parent_id": None,
            "title": "t", "provider": "prov", "model": "m", "cost": 0,
            "tokens_input": 200, "tokens_output": 20, "tokens_reasoning": 7,
            "tokens_cache_read": 50, "tokens_cache_write": 0, "agent": "build",
            "time_created": 1796459763267, "time_updated": 1796459763267,
            "requests": 3}) + "\n", encoding="utf-8")
        (root / "data/runs/acp/run2").mkdir(parents=True)
        (root / "data/runs/acp/run2/export.json").write_text(json.dumps({
            "runtime": "opcode", "lane": "r1", "started_at": "2026-12-05T08:36:03+00:00",
            "model": "prov/m", "session_id": "ses_x",
            "usage": {"inputTokens": 199, "outputTokens": 19, "thoughtTokens": 7,
                      "cachedReadTokens": 50}}), encoding="utf-8")
        (root / "data/usage/sources/q.jsonl").write_text(json.dumps({
            "kind": "estimate", "id": "est1", "runtime": "calibration",
            "source": "estimate", "model": "m", "input_tokens": 10,
            "output_tokens": 2, "timestamp": "2026-11-01T00:00:00+00:00",
            "notes": "fixture"}) + "\n", encoding="utf-8")
        opts = argparse.Namespace(
            devin_csv=root / "data/devin-usage.csv",
            runs_dir=root / "data/runs/acp",
            vibe_dir=root / "data/runs/vibe",
            opencode_db=root / "nonexistent.db",
            openrouter_csv=root / "data/stats/openrouter-activity.csv",
            calibration_dir=root / "data/calibration",
            sources_dir=root / "data/usage/sources",
        )
        rows, stats = build_rows(opts, root)
        ids = [r["record_id"] for r in rows]
        assert len(ids) == len(set(ids)), ids
        by = {r["record_id"]: r for r in rows}
        assert by["devin:sess-a"]["input_tokens"] == 100
        assert by["devin:sess-a"]["lane"] == "r1"
        assert "devin:acp" not in " ".join(ids)
        assert by["opencode:ses_x"]["input_tokens"] == 200
        assert by["opencode:ses_x"]["parent_session_id"] == ""
        assert any(r["record_id"] == "estimate:est1" and r["estimated"] == 1
                   for r in rows)
        checks, _ = run_sanity(rows, stats)
        assert all(c["ok"] for c in checks), [c for c in checks if not c["ok"]]
        # round-trip CSV
        outp = root / "data/usage/usage.csv"
        write_csv(rows, outp)
        back = read_csv_rows(outp)
        assert len(back) == len(rows)
        total_in = sum(r["input_tokens"] for r in rows)
        assert total_in == 100 + 200 + 10
    print("self-test: OK")


# --------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", type=pathlib.Path, default=repo_root())
    ap.add_argument("--devin-csv", type=pathlib.Path, default=None)
    ap.add_argument("--runs-dir", type=pathlib.Path, default=None)
    ap.add_argument("--vibe-dir", type=pathlib.Path, default=None)
    ap.add_argument("--opencode-db", default=None)
    ap.add_argument("--openrouter-csv", type=pathlib.Path, default=None)
    ap.add_argument("--calibration-dir", type=pathlib.Path, default=None)
    ap.add_argument("--sources-dir", type=pathlib.Path, default=None)
    ap.add_argument("--out", type=pathlib.Path, default=None,
                    help="canonical CSV (default: <root>/data/usage/usage.csv)")
    ap.add_argument("--summary-out", type=pathlib.Path, default=None)
    ap.add_argument("--coverage-out", type=pathlib.Path, default=None)
    ap.add_argument("--coverage-notes", type=pathlib.Path, default=None)
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--stable-dates", action="store_true",
                    help="accepted for compatibility; no effect")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return
    root = args.root.resolve()
    opts = argparse.Namespace(
        devin_csv=args.devin_csv,
        runs_dir=args.runs_dir,
        vibe_dir=args.vibe_dir,
        opencode_db=args.opencode_db,
        openrouter_csv=args.openrouter_csv,
        calibration_dir=args.calibration_dir,
        sources_dir=args.sources_dir,
    )
    rows, stats = build_rows(opts, root)
    summary = summarize(rows)
    checks, cov = run_sanity(rows, stats)

    if args.summary:
        print_summary(summary, rows)
        return

    failed = [c for c in checks if not c["ok"]]
    if failed:
        print("SANITY CHECKS FAILED:", file=sys.stderr)
        for c in failed:
            print(" - %s: %s" % (c["check"], c["detail"]), file=sys.stderr)

    out = args.out or (root / "data/usage/usage.csv")
    summary_out = args.summary_out or (root / "data/usage/usage-summary.json")
    coverage_out = args.coverage_out or (root / "data/usage/COVERAGE.md")
    notes_path = args.coverage_notes or (root / "data/usage/coverage-notes.md")

    if args.verify:
        existing = read_csv_rows(out)
        errors = []
        drift = []
        if not existing:
            errors.append("committed CSV missing or empty: %s" % out)
        else:
            checks_existing, _ = run_sanity(existing, {"expected_source_totals": {}})
            for c in checks_existing:
                if not c["ok"]:
                    errors.append("committed CSV sanity: %s (%s)" %
                                  (c["check"], c["detail"]))
            old_by = {r["record_id"]: r for r in existing}
            new_by = {r["record_id"]: r for r in rows}
            missing = sorted(k for k in old_by if k not in new_by)
            extra = sorted(k for k in new_by if k not in old_by)
            if missing:
                errors.append("rows in committed CSV missing from fresh regeneration: %d %s" %
                              (len(missing), missing[:3]))
            updated = 0
            for rid in sorted(set(old_by) & set(new_by)):
                e, n = old_by[rid], new_by[rid]
                diffs = [f for f in FIELDS if str(e.get(f, "")) != str(n.get(f, ""))]
                if not diffs:
                    continue
                live_ok = False
                if n.get("runtime") == "opencode" and n.get("source") == "opencode-db":
                    live_ok = True
                    for f in TOKEN_FIELDS:
                        if (n.get(f) or 0) < (e.get(f) or 0):
                            live_ok = False
                    for f in diffs:
                        if f in TOKEN_FIELDS:
                            continue
                        # allow empty -> value enrichment only (task/lane/title/notes)
                        if f in ("task", "lane", "title", "notes", "date", "timestamp"):
                            if str(e.get(f, "")) and str(e.get(f, "")) != str(n.get(f, "")):
                                live_ok = False
                        elif str(e.get(f, "")) != str(n.get(f, "")):
                            live_ok = False
                if live_ok:
                    updated += 1
                else:
                    errors.append("row differs from fresh regeneration: %s fields=%s" %
                                  (rid, diffs))
            if updated:
                drift.append("%d live OpenCode row(s) grew since snapshot" % updated)
            if extra:
                drift.append("%d new row(s) in fresh sources (not yet committed)" % len(extra))
        print_summary(summary, rows)
        if drift:
            print("\nverify drift: " + "; ".join(drift))
        print("verify: rows_fresh=%d rows_committed=%d errors=%d sanity=%s" % (
            len(rows), len(existing), len(errors),
            "OK" if not failed else "FAIL"))
        for e in errors:
            print(" - " + e, file=sys.stderr)
        if failed or errors:
            sys.exit(1)
        return

    if args.dry_run:
        print_summary(summary, rows)
        if failed:
            sys.exit(1)
        return

    write_csv(rows, out)
    summary_payload = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "schema": "usage-stats/1",
        "fields": FIELDS,
        "totals": summary["total"],
        "by_runtime": summary["by_runtime"],
        "by_model": summary["by_model"],
        "by_source": summary["by_source"],
        "by_month": summary["by_month"],
        "sources": stats.get("sources"),
        "dedupe": stats.get("dedupe"),
        "gaps": stats.get("gaps"),
        "skipped": stats.get("skipped"),
        "checks": checks,
        "column_coverage": cov,
    }
    summary_out.write_text(json.dumps(summary_payload, ensure_ascii=False,
                                      indent=1, sort_keys=True) + "\n",
                           encoding="utf-8")
    coverage_out.write_text(render_coverage(rows, stats, summary, checks, cov,
                                            root, notes_path),
                            encoding="utf-8")
    print_summary(summary, rows)
    print("\nwrote %s (%d rows)" % (out, len(rows)))
    print("wrote %s" % summary_out)
    print("wrote %s" % coverage_out)
    if failed:
        sys.exit(1)


if __name__ == "__main__":
    main()
