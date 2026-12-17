#!/usr/bin/env python3
"""task-stats.py - aggregate ACP worker run durations per lane and per
lane x task type (method: harness/methods/task-stats.md).

Source: data/runs/acp/<task>-a<attempt>/export.json (started_at / ended_at /
lane, written by acp-worker.py). A task's type is the prefix of its id
before the first dash (repro-, ce-, admit-, intake-, audit-, report-,
watch-...).

Output: data/export/task-stats.json with, per lane and per lane x type:
duration stats (n, median, mean, p90, max in minutes) and claims-created
stats (claims per run / per minute, from the `claims_created` field that
acp-worker.py stores on done tasks in data/queue.json). Verdict: task
types whose median exceeds 60 min are candidates for splitting.

Usage:
  task-stats.py [--runs DIR] [--queue FILE] [--claims FILE] [-o FILE] [--dry-run]
"""

import argparse
import datetime
import json
import pathlib
import re
import statistics
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
OUT = ROOT / "data/export/task-stats.json"
RUNS = ROOT / "data/runs/acp"
QUEUE = ROOT / "data/queue.json"
CLAIMS = ROOT / "data/claims.json"
SLOW_MIN = 60.0
ATTEMPT_RE = re.compile(r"-a\d+$")


def _parse(ts):
    try:
        return datetime.datetime.fromisoformat(ts)
    except (TypeError, ValueError):
        return None


def task_type(tid):
    return tid.split("-", 1)[0] if "-" in tid else (tid or "?")


def run_rows(runs_dir, tasks, live_ids):
    """One row per queued task having a usable ACP run:
    (lane, type, task, minutes, claims | None). Minutes = first start to
    last stop across all attempts/fallbacks (one task = one logical run,
    same convention as the claims_created instrumentation)."""
    span = {}
    for p in sorted(pathlib.Path(runs_dir).glob("*/export.json")):
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except Exception:
            continue
        start, end = _parse(d.get("started_at")), _parse(d.get("ended_at"))
        if not start or not end or end < start:
            continue
        tid = ATTEMPT_RE.sub("", p.parent.name.split("-fb", 1)[0])
        lane = d.get("lane") or "?"
        s = span.setdefault(tid, {"lane": lane, "start": start, "end": end})
        s["start"] = min(s["start"], start)
        s["end"] = max(s["end"], end)
        s["lane"] = lane  # lane of the last attempt (fallback included)
    rows = []
    for tid, s in span.items():
        t = tasks.get(tid) or {}
        rows.append({"lane": s["lane"], "type": task_type(tid), "task": tid,
                     "minutes": (s["end"] - s["start"]).total_seconds() / 60.0,
                     "claims": claims_of(t, live_ids),
                     "statut": t.get("statut")})
    return rows


def task_claims():
    """(tasks by id, live claim id set) from data/queue.json + data/claims.json."""
    try:
        db = json.loads(QUEUE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        db = {}
    try:
        live = {c.get("id") for c in
                json.loads(CLAIMS.read_text(encoding="utf-8"))
                .get("claims", []) if c.get("id")}
    except (OSError, ValueError, AttributeError):
        live = None
    return {t.get("id"): t for t in db.get("tasks", [])}, live


def claims_of(t, live_ids):
    """Number of claims created by the task, None when not instrumented
    or stale (every recorded claim id has since disappeared from
    claims.json: the diff is no longer reliable)."""
    cc = t.get("claims_created")
    if not isinstance(cc, dict) or not isinstance(cc.get("n"), int):
        return None
    ids = cc.get("ids")
    if isinstance(ids, list) and ids and live_ids is not None \
            and not any(i in live_ids for i in ids):
        return None
    return cc["n"]


def claim_summary(rows):
    """claims/run, claims/min (medians over instrumented done tasks) +
    % without claim."""
    done = [r for r in rows if r.get("statut") == "fait"]
    inst = [r for r in done if r["claims"] is not None]
    zero = sum(1 for r in inst if r["claims"] == 0)
    per_min = [r["claims"] / r["minutes"] for r in inst if r["minutes"] >= 1.0]
    return {
        "n": len(done),
        "instrumented": len(inst),
        "claims_total": sum(r["claims"] for r in inst),
        "claims_per_run": round(statistics.fmean(r["claims"] for r in inst), 2) if inst else None,
        "claims_per_min": round(statistics.median(per_min), 3) if per_min else None,
        "zero_pct": round(100.0 * zero / len(inst), 1) if inst else None,
    }


def summarize(rows):
    """n, median, mean, p90, max (minutes) - None when empty."""
    if not rows:
        return {"n": 0, "med": None, "mean": None, "p90": None, "max": None}
    m = sorted(r["minutes"] for r in rows)
    p90 = m[min(len(m) - 1, int(round(0.9 * (len(m) - 1))))]
    return {"n": len(m), "med": round(statistics.median(m), 1),
            "mean": round(statistics.fmean(m), 1), "p90": round(p90, 1),
            "max": round(m[-1], 1)}


def compute(runs_dir=RUNS):
    tasks, live_ids = task_claims()
    rows = run_rows(runs_dir, tasks, live_ids)
    by_lane, by_lane_type = {}, {}
    for r in rows:
        by_lane.setdefault(r["lane"], []).append(r)
        by_lane_type.setdefault((r["lane"], r["type"]), []).append(r)
    lanes = [{"lane": k, **summarize(v)} for k, v in by_lane.items()]
    lanes.sort(key=lambda x: -x["n"])
    lane_types = [{"lane": k[0], "type": k[1], **summarize(v)}
                  for k, v in by_lane_type.items()]
    lane_types.sort(key=lambda x: -x["n"])
    # slowest types: median over at least 2 runs, all lanes pooled
    by_type = {}
    for r in rows:
        by_type.setdefault(r["type"], []).append(r)
    slow_types = [{"type": k, **summarize(v)} for k, v in by_type.items()
                  if len(v) >= 2]
    slow_types.sort(key=lambda x: -(x["med"] or 0))
    overall = summarize(rows)
    claims_lanes = [{"lane": k, **claim_summary(v)} for k, v in by_lane.items()]
    claims_lanes.sort(key=lambda x: -x["instrumented"])
    claims_lane_types = [{"lane": k[0], "type": k[1], **claim_summary(v)}
                         for k, v in by_lane_type.items()]
    claims_lane_types.sort(key=lambda x: -x["instrumented"])
    return {
        "generated_at": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "runs": len(rows),
        "threshold_min": SLOW_MIN,
        "overall": overall,
        "lanes": lanes,
        "lane_types": lane_types,
        "slow_types": slow_types[:10],
        "verdict": verdict(lanes, lane_types),
        "claims": {
            "overall": claim_summary(rows),
            "lanes": claims_lanes,
            "lane_types": claims_lane_types,
        },
    }


def verdict(lanes, lane_types):
    """Global verdict + list of targets (lane or lane x type) to split.
    (The claims-throughput signal lives in data['claims'], not here.)"""
    over = [f"lane {x['lane']}" for x in lanes if (x["med"] or 0) > SLOW_MIN]
    over += [f"{x['lane']}x{x['type']}" for x in lane_types
             if x["n"] >= 3 and (x["med"] or 0) > SLOW_MIN]
    if over:
        return {"level": "split",
                "text": f"tasks >{SLOW_MIN:.0f} min median = split "
                        f"({len(over)} target(s): {', '.join(over[:6])})",
                "targets": over}
    return {"level": "ok",
            "text": f"no task type >{SLOW_MIN:.0f} min median - no split required",
            "targets": []}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--runs", default=RUNS, type=pathlib.Path,
                    help="ACP runs directory (default data/runs/acp)")
    ap.add_argument("--queue", default=None, type=pathlib.Path,
                    help="queue file (claims_created), default data/queue.json")
    ap.add_argument("--claims", default=None, type=pathlib.Path,
                    help="claims.json (staleness check), default data/claims.json")
    ap.add_argument("-o", "--out", default=OUT, type=pathlib.Path,
                    help="output JSON file")
    ap.add_argument("--dry-run", action="store_true",
                    help="print the JSON to stdout instead of writing it")
    args = ap.parse_args()
    global QUEUE, CLAIMS
    QUEUE, CLAIMS = args.queue or QUEUE, args.claims or CLAIMS
    data = compute(args.runs)
    text = json.dumps(data, indent=1, ensure_ascii=False) + "\n"
    if args.dry_run:
        sys.stdout.write(text)
    else:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    co = data["claims"]["overall"]
    print(f"{args.out if not args.dry_run else '<stdout>'}  "
          f"({data['runs']} tasks, {len(data['lanes'])} lanes) - "
          f"{data['verdict']['text']}")
    print(f"claims: {co['instrumented']}/{co['n']} instrumented tasks, "
          f"{co['claims_per_run']} claims/run, "
          f"{co['claims_per_min']} claims/min (medians)")


if __name__ == "__main__":
    main()
