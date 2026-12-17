#!/usr/bin/env bash
# usine-acp.sh - drives the ACP factory (acp-worker.py) inside a tmux session.
#
# The lane -> runtime subscription and model live in harness.yaml, section
# `lanes:`; each worker re-reads it before every task, so a change applies
# from the next task on without restart.
# Window 0 is the interactive session (section `interactive:`), launched
# WITHOUT BK_LANE: it keeps control of the whole queue and does not pick
# tasks from lanes held by a worker (see queue.py foreign_explicit_worker).
#
# Usage:
#   usine-acp.sh up [--yolo]     # create what is missing: window 0 + one worker per lane
#                               # --yolo: interactive session in auto-approve
#                               # (config equivalent: harness.yaml interactive.yolo: true)
#   usine-acp.sh status          # effective config, worker alive or not, active task progress, last log line
#   usine-acp.sh check [lane]    # check every runtime/model (and fallback), no prompt
#   usine-acp.sh drain [lane..]  # graceful stop after the current task (all if empty)
#   usine-acp.sh down [lane..]   # immediate stop (Ctrl-C): current task is requeued
#   usine-acp.sh watch [start|stop|status|run] [interval]
#                               # lane liveness watchdog (auto-started by up/down)
# Windows are named after the lane `window:` (default the lane) and follow
# harness.yaml order from index 1; drain/down accept the lane or window name.
# A stop marker data/runs/acp/.stopped-<lane> (set by drain/down <lane>,
# cleared by up) tells the watchdog NOT to recreate that lane.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SESSION="usine-$(basename "$ROOT")"
RUNS="$ROOT/data/runs/acp"
WATCH_PID="$ROOT/.git/lane-watch.pid"
WATCH_LOG="$ROOT/.git/lane-watch.log"
WATCH_ALERT="$ROOT/.git/LANE-ALERTE"
WATCH_INTERVAL="${LANE_WATCH_INTERVAL:-15}"
cd "$ROOT" || exit 1
mkdir -p "$RUNS"
if [ ! -f harness.yaml ]; then
  echo "harness.yaml not found: copy harness/config.example.yaml -> harness.yaml and adapt it first." >&2
  exit 1
fi

cfg() {
  python3 - "$1" "${2:-}" <<'PY'
import sys, yaml
sys.path.insert(0, "harness/scripts")
from config import interactive_command, valid_lane_name
d = yaml.safe_load(open("harness.yaml")) or {}
if sys.argv[1] == "lanes":
    out = []
    for k, v in (d.get("lanes") or {}).items():
        w = (v or {}).get("window") or k
        # both end up in a shell command line (tmux new-window) and in pgrep
        if not (valid_lane_name(k) and valid_lane_name(w)):
            print(f"ERROR: lane {k!r} / window {w!r}: invalid name ([A-Za-z0-9_-], max 40), lane skipped",
                  file=sys.stderr)
            continue
        out.append(f"{k}:{w}")
    print(" ".join(out))
elif sys.argv[1] == "interactive_cmd":
    kw = {"yolo": True} if sys.argv[2] == "--yolo" else {}
    info = interactive_command(d, **kw)
    for w in info.get("warnings") or []:
        print(f"WARNING: {w}", file=sys.stderr)
    print(info["cmd"])
elif sys.argv[1] == "interactive_runtime":
    print(interactive_command(d)["runtime"])
else:
    print((d.get("interactive") or {}).get("model") or "")
PY
}

interactive_cmd() { cfg interactive_cmd "${1:-}"; }

interactive_check() {
  python3 - "$@" <<'PY'
import sys, yaml
sys.path.insert(0, "harness/scripts")
from config import interactive_check
kw = {"yolo": True} if "--yolo" in sys.argv[1:] else {}
d = yaml.safe_load(open("harness.yaml")) or {}
res = interactive_check(d, **kw)
print(f"interactive runtime {res['runtime']}: {res['cmd'] or '(empty)'} "
      f"(source: {res['source']})")
print(f"  binary: {res['binary'] or '(none)'}")
for w in res.get("warnings") or []:
    print(f"WARNING: {w}")
for issue in res.get("issues") or []:
    print(f"ERROR: {issue}", file=sys.stderr)
sys.exit(1 if res.get("issues") else 0)
PY
}

alive() { python3 - "$1" <<'PY'
import os, subprocess, sys
lane = sys.argv[1]
out = subprocess.run(["pgrep", "-f", f"acp-worker.py --lane {lane}( |$)"],
                     capture_output=True).stdout.decode().split()
me = os.path.realpath(os.getcwd())
for p in out:
    try:
        if os.path.realpath(f"/proc/{p}/cwd") == me:
            sys.exit(0)   # a worker of THIS instance is alive
    except OSError:
        pass
sys.exit(1)
PY
}

window_exists() {
  tmux list-windows -t "$SESSION" -F '#W' 2>/dev/null | grep -qx "$1"
}

# Ghost-worker reaper: any acp-worker.py process whose BK_LANE is no
# longer a lane defined in harness.yaml gets SIGTERM. Lanes that are defined
# but paused are left alive (their worker sleeps in the pause loop and resumes
# on paused: false). Called by up and `reap` only (never by status, read-only).
reap() {
  python3 - <<'PY'
import os, signal, yaml
try:
    d = yaml.safe_load(open("harness.yaml")) or {}
except Exception:
    raise SystemExit(0)
lanes = d.get("lanes") or {}
me = os.getpid()
for p in os.listdir("/proc"):
    if not p.isdigit() or int(p) == me:
        continue
    try:
        with open(f"/proc/{p}/cmdline", "rb") as f:
            if b"acp-worker.py" not in f.read():
                continue
        # C1 (review 2026-12-12): never touch workers of another instance:
        # only reap if the process cwd is this repo's ROOT
        if os.path.realpath(f"/proc/{p}/cwd") != os.path.realpath(os.getcwd()):
            continue
        with open(f"/proc/{p}/environ", "rb") as f:
            env = f.read()
    except OSError:
        continue
    lane = None
    for kv in env.split(b"\0"):
        if kv.startswith(b"BK_LANE="):
            lane = kv[len(b"BK_LANE="):].decode(errors="replace")
    if lane is not None and lane not in lanes:
        try:
            os.kill(int(p), signal.SIGTERM)
            print(f"reap: ghost worker lane={lane} pid={p} -> SIGTERM")
        except OSError:
            pass
PY
}

lanes_or_all() {
  local e
  for e in $(cfg lanes); do
    if [ $# -eq 0 ]; then echo "$e"; continue; fi
    for a in "$@"; do [ "$a" = "${e%%:*}" ] || [ "$a" = "${e#*:}" ] && echo "$e"; done
  done
}

start_notices_watch() {
  # Start notices-watch.sh (push worker completions to window 0) unless
  # already running. Stopped by down().
  if [ -f "$ROOT/.git/notices-watch.pid" ] && kill -0 "$(cat "$ROOT/.git/notices-watch.pid")" 2>/dev/null; then
    return 0
  fi
  nohup sh "$ROOT/harness/scripts/notices-watch.sh" >> "$ROOT/.git/notices-watch.log" 2>&1 &
  sleep 0.2
  echo "notices-watch: started (pid $(cat "$ROOT/.git/notices-watch.pid" 2>/dev/null || echo '?'))"
}

stop_notices_watch() {
  [ -f "$ROOT/.git/notices-watch.pid" ] && kill "$(cat "$ROOT/.git/notices-watch.pid")" 2>/dev/null
  rm -f "$ROOT/.git/notices-watch.pid"
}

lane_cmd() {
  local l="$1"
  printf '%s' "BK_LANE=$l python3 harness/scripts/acp-worker.py --lane $l 2>&1 | tee -a $(printf %q "$RUNS/worker-$l.log"); echo \"worker $l stopped (code \${PIPESTATUS[0]})\"; exec bash"
}

spawn_lane_window() {
  local l="$1" w="$2" idx="$3" cmd
  cmd="$(lane_cmd "$l")"
  if window_exists "$w"; then
    tmux respawn-window -k -t "$SESSION:$w" -c "$ROOT" "$cmd" && return 0
    tmux kill-window -t "$SESSION:$w" 2>/dev/null || true
  fi
  tmux new-window -d -t "$SESSION:$idx" -n "$w" -c "$ROOT" "$cmd" 2>/dev/null \
    || tmux new-window -d -t "$SESSION" -n "$w" -c "$ROOT" "$cmd"
}

terminate_lane_worker() {
  python3 - "$1" <<'PY'
import os, signal, subprocess, sys
lane = sys.argv[1]
me = os.path.realpath(os.getcwd())
out = subprocess.run(["pgrep", "-f", f"acp-worker.py --lane {lane}( |$)"],
                     capture_output=True).stdout.decode().split()
for p in out:
    try:
        if os.path.realpath(f"/proc/{p}/cwd") == me:
            os.kill(int(p), signal.SIGTERM)
    except OSError:
        pass
PY
}

lane_watch_alive() {
  [ -f "$WATCH_PID" ] || return 1
  local pid
  pid=$(cat "$WATCH_PID" 2>/dev/null || true)
  [ -n "$pid" ] || return 1
  kill -0 "$pid" 2>/dev/null || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q "usine-acp.sh.*watch" || return 1
  return 0
}

watch_log() {
  printf '[%s] lane-watch: %s\n' "$(date -u +%FT%TZ)" "$*"
}

start_lane_watch() {
  local yolo="${1:-0}"
  if lane_watch_alive; then
    return 0
  fi
  mkdir -p "$ROOT/.git" "$RUNS"
  rm -f "$WATCH_PID"
  ( setsid nohup bash "$0" watch run "$WATCH_INTERVAL" "$yolo" >> "$WATCH_LOG" 2>&1 & )
  sleep 0.3
  if lane_watch_alive; then
    echo "lane-watch: started (pid $(cat "$WATCH_PID"))"
  else
    echo "lane-watch: failed to start (see $WATCH_LOG)" >&2
  fi
}

stop_lane_watch() {
  if [ -f "$WATCH_PID" ]; then
    local pid
    pid=$(cat "$WATCH_PID" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      local i
      for i in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
      done
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$WATCH_PID"
}

rebuild_interactive() {
  local yolo="${1:-0}"
  local m icmd wname yopt="" rcfile launch touched=0 i erc
  m="$(cfg interactive)"
  [ "$yolo" = 1 ] && yopt="--yolo"
  if ! interactive_check $yopt; then
    echo "up: fix the interactive command (harness.yaml interactive:) before starting - nothing launched." >&2
    return 1
  fi
  icmd="$(interactive_cmd $yopt)"
  wname="$(cfg interactive_runtime)"
  rcfile="$RUNS/.interactive-exit"
  launch="env -u BK_LANE $icmd; rc=\$?; printf '%s' \"\$rc\" > \"$rcfile\"; exec bash"
  if ! tmux has-session -t "$SESSION" 2>/dev/null; then
    rm -f "$rcfile"
    tmux new-session -d -s "$SESSION" -n "$wname" -c "$ROOT" "$launch"
    touched=1
    echo "window 0: $wname interactive: $icmd"
  elif ! window_exists "$wname"; then
    rm -f "$rcfile"
    tmux new-window -d -t "$SESSION:0" -n "$wname" -c "$ROOT" "$launch" 2>/dev/null \
      || tmux new-window -d -t "$SESSION" -n "$wname" -c "$ROOT" "$launch"
    touched=1
    echo "window $wname: $wname interactive: $icmd"
  fi
  if [ "$touched" = 1 ]; then
    for i in 1 2 3 4 5; do
      sleep 0.2
      [ -f "$rcfile" ] && break
    done
    if [ -f "$rcfile" ]; then
      erc="$(cat "$rcfile" 2>/dev/null || echo '?')"
      rm -f "$rcfile"
      echo "ERROR: interactive window exited immediately (code $erc): $icmd" >&2
      echo "       check harness.yaml interactive: (TUI command, not the ACP server)." >&2
      if tmux has-session -t "$SESSION" 2>/dev/null; then
        if [ "$(tmux list-windows -t "$SESSION" -F '#W' | wc -l)" = "1" ]; then
          tmux kill-session -t "$SESSION" 2>/dev/null || true
        else
          tmux kill-window -t "$SESSION:$wname" 2>/dev/null || true
        fi
      fi
      return 1
    fi
  fi
  return 0
}

watch_loop() {
  local yolo="${1:-0}" interval="${2:-$WATCH_INTERVAL}"
  mkdir -p "$ROOT/.git" "$RUNS"
  echo $$ > "$WATCH_PID"
  trap 'rm -f "$WATCH_PID"' EXIT
  local max="${LANE_WATCH_MAX_RESTARTS:-5}"
  local stable="${LANE_WATCH_STABLE_SECONDS:-300}"
  declare -A fails=() next_try=() healthy_since=() giveup=()
  local iter=0 now e idx l w wname f delay why
  sleep 1
  while :; do
    iter=$((iter + 1))
    now=$(date +%s)
    wname="$(cfg interactive_runtime 2>/dev/null || true)"
    if ! tmux has-session -t "$SESSION" 2>/dev/null \
       || { [ -n "$wname" ] && ! window_exists "$wname"; }; then
      watch_log "tmux session/interactive window missing; recreating"
      if rebuild_interactive "$yolo"; then
        start_notices_watch >/dev/null 2>&1 || true
      else
        watch_log "interactive rebuild failed; retrying next pass"
      fi
    fi
    if tmux has-session -t "$SESSION" 2>/dev/null; then
      idx=0
      for e in $(cfg lanes); do
        idx=$((idx + 1))
        l="${e%%:*}"
        w="${e#*:}"
        if [ -f "$RUNS/.stopped-$l" ]; then
          unset 'healthy_since[$l]' 2>/dev/null || true
          continue
        fi
        if alive "$l" && window_exists "$w"; then
          if [ -z "${healthy_since[$l]:-}" ]; then
            healthy_since[$l]=$now
          elif [ $((now - healthy_since[$l])) -ge "$stable" ]; then
            if [ "${fails[$l]:-0}" -gt 0 ]; then
              watch_log "lane $l: stable for ${stable}s, restart counter reset"
              fails[$l]=0
            fi
          fi
          continue
        fi
        unset 'healthy_since[$l]' 2>/dev/null || true
        if [ "$now" -lt "${next_try[$l]:-0}" ]; then
          continue
        fi
        f=${fails[$l]:-0}
        if [ "$f" -ge "$max" ]; then
          if [ "${giveup[$l]:-0}" != 1 ]; then
            giveup[$l]=1
            mkdir -p "$ROOT/.git"
            if ! grep -q "lane $l:" "$WATCH_ALERT" 2>/dev/null; then
              printf '[%s] lane %s: watchdog gave up after %s restarts\n' \
                "$(date -u +%FT%TZ)" "$l" "$max" >> "$WATCH_ALERT"
            fi
            watch_log "lane $l: giving up after $max restarts (see $WATCH_ALERT)"
          fi
          continue
        fi
        if alive "$l"; then
          watch_log "lane $l: worker alive without tmux window -> SIGTERM (task will be reclaimed)"
          terminate_lane_worker "$l" || true
          fails[$l]=$((f + 1))
          next_try[$l]=$((now + 5))
          continue
        fi
        why="window missing"
        window_exists "$w" && why="worker dead"
        if spawn_lane_window "$l" "$w" "$idx"; then
          fails[$l]=$((f + 1))
          delay=$(( 5 * (1 << (fails[$l] - 1)) ))
          [ "$delay" -gt 300 ] && delay=300
          next_try[$l]=$((now + delay))
          watch_log "lane $l ($w): restarted ($why, attempt ${fails[$l]})"
        else
          fails[$l]=$((f + 1))
          next_try[$l]=$((now + 5))
          watch_log "lane $l ($w): restart FAILED ($why)"
        fi
      done
      if [ $((iter % 4)) -eq 1 ]; then
        reap || true
      fi
    fi
    sleep "$interval"
  done
}

up() {
  local a yolo=0
  for a in "$@"; do
    case "$a" in
      --yolo) yolo=1 ;;
      *) echo "up: unknown option '$a' (usage: up [--yolo])" >&2; return 2 ;;
    esac
  done
  reap
  rebuild_interactive "$yolo" || return 1
  stop_lane_watch
  start_notices_watch
  rm -f "$WATCH_ALERT"
  local idx=0 e l w
  for e in $(cfg lanes); do
    idx=$((idx + 1)); l="${e%%:*}"; w="${e#*:}"
    rm -f -- "$RUNS/.drain-$l" "$RUNS/.stopped-$l"
    if alive "$l"; then echo "$w ($l): already active"; continue; fi
    if spawn_lane_window "$l" "$w" "$idx"; then
      echo "$w ($l): started"
    else
      echo "$w ($l): FAILED to start" >&2
    fi
  done
  start_lane_watch "$yolo"
  echo "attach with: tmux attach -t \"$SESSION\"   (session name = usine-<repo basename>)"
}

status() {
  # read-only: never reap here (C1)
  python3 - <<'PY'
import glob, json, os, subprocess, sys, time, yaml
from datetime import datetime, timezone
sys.path.insert(0, "harness/scripts")
d = yaml.safe_load(open("harness.yaml")) or {}
i = d.get('interactive') or {}
yo = " +yolo" if i.get('yolo') else ""
lanes = d.get("lanes") or {}
first_lane_rt = next(iter(lanes.values()), {}).get("runtime") if lanes else None
try:
    from config import interactive_command
    ic = interactive_command(d)
    command = ic.get("cmd") or "(empty)"
except Exception as e:
    command = f"(config error: {e})"
print(f"interactive: {i.get('runtime') or first_lane_rt or 'vibe'} {command}{yo}")
try:
    q = json.load(open("data/queue.json"))
    active_tasks = {}
    for t in q.get("tasks") or []:
        own = str(t.get("owner") or "")
        if t.get("statut") == "en_cours" and own.startswith("worker:"):
            active_tasks.setdefault(own.split(":", 1)[1], t)
except Exception:
    active_tasks = {}

def progress(lane, up):
    t = active_tasks.get(lane)
    if not t:
        return ""
    tid = t.get("id") or "?"
    esc = tid.replace("/", "__")
    runs = sorted(glob.glob(f"data/runs/acp/{esc}-a*"),
                  key=lambda p: os.path.getmtime(p))
    act = ""
    age = None
    if runs:
        p = os.path.join(runs[-1], "activity.log")
        if os.path.isfile(p):
            try:
                with open(p, encoding="utf-8", errors="replace") as fh:
                    lines = [x.rstrip("\n") for x in fh if x.strip()]
                if lines:
                    line = lines[-1]
                    if len(line) > 9 and line[2] == ":" and line[5] == ":":
                        line = line[9:].strip()
                    act = line[:100]
                age = max(0, int(time.time() - os.path.getmtime(p)))
            except OSError:
                pass
    elapsed = ""
    try:
        started = datetime.fromisoformat(
            str(t.get("updated_at") or "").replace("Z", "+00:00"))
        secs = max(0, int((datetime.now(timezone.utc) - started).total_seconds()))
        elapsed = f"{secs // 60}m{secs % 60:02d}s"
    except (TypeError, ValueError):
        pass
    state = "running" if up else "en_cours"
    parts = [f"task {tid} {state}"]
    if elapsed:
        parts.append(elapsed)
    if act:
        parts.append(f"last activity {age}s ago: {act}"
                     if age is not None else f"last activity: {act}")
    elif runs:
        parts.append("no activity logged yet")
    else:
        parts.append("no run dir yet")
    return " | ".join(parts)

for lane, c in (d.get("lanes") or {}).items():
    c = c or {}
    chain = [f"{c.get('runtime', 'vibe')}:{c.get('model') or 'default'}"]
    chain += [f"{f.get('runtime', c.get('runtime', 'vibe'))}:{f.get('model') or 'default'}" for f in c.get("fallback") or []]
    me = os.path.realpath(os.getcwd())
    pids = subprocess.run(["pgrep", "-f", f"acp-worker.py --lane {lane}( |$)"], capture_output=True).stdout.decode().split()
    up = False
    for pid in pids:
        try:
            if os.path.realpath(f"/proc/{pid}/cwd") == me:
                up = True
                break
        except OSError:
            pass
    flags = ["active" if up else "STOPPED"]
    gsb = d.get("sandbox") or {}
    gkind = gsb if isinstance(gsb, str) else gsb.get("kind", "none")
    lsb = c.get("sandbox")
    kind = (lsb if isinstance(lsb, str) else (lsb or {}).get("kind")) or gkind or "none"
    flags.append(f"sandbox {kind}")
    if c.get("paused"):
        flags.append("PAUSED")
    if os.path.exists(f"data/runs/acp/.drain-{lane}"):
        flags.append("DRAIN requested")
    if os.path.exists(f"data/runs/acp/.stopped-{lane}"):
        flags.append("STOP requested")
    try:
        last = open(f"data/runs/acp/worker-{lane}.log").read().splitlines()[-1]
        last = last.split("]: ", 1)[-1][:120] if "]: " in last else last[:120]
    except (OSError, IndexError):
        last = "-"
    win = c.get("window") or lane
    print(f"{win:9} {lane:8} {' + '.join(chain):60} [{', '.join(flags)}]\n          {last}")
    prog = progress(lane, up)
    if prog:
        print(f"          {prog}")
PY
  if lane_watch_alive; then
    echo "lane-watch: running (pid $(cat "$WATCH_PID"))"
  else
    echo "lane-watch: stopped"
  fi
  if [ -f "$WATCH_ALERT" ]; then
    echo "lane-watch alert: $WATCH_ALERT"
  fi
  python3 harness/scripts/queue.py status | head -1
}

case "${1:-status}" in
  up) shift; up "$@" ;;
  status) status ;;
  reap) reap ;;
  watch)
    shift
    sub="${1:-status}"
    [ $# -gt 0 ] && shift
    case "$sub" in
      start) start_lane_watch 0 ;;
      stop) stop_lane_watch ;;
      status)
        if lane_watch_alive; then
          echo "lane-watch: running (pid $(cat "$WATCH_PID"))"
        else
          echo "lane-watch: stopped"
        fi ;;
      run)
        interval="${1:-$WATCH_INTERVAL}"
        yolo="${2:-0}"
        watch_loop "$yolo" "$interval" ;;
      *) echo "usage: usine-acp.sh watch [start|stop|status|run] [interval]" >&2; exit 2 ;;
    esac ;;
  check) shift; python3 harness/scripts/acp-worker.py --check ${1:+--lane "$1"} || exit 1
    interactive_check || exit 1
    ;;
  drain) shift; for e in $(lanes_or_all "$@"); do touch "$RUNS/.drain-${e%%:*}" "$RUNS/.stopped-${e%%:*}"; echo "${e#*:} (${e%%:*}): drain requested"; done ;;
  down)
    shift
    if [ $# -eq 0 ]; then
      stop_lane_watch
      stop_notices_watch
    fi
    for e in $(lanes_or_all "$@"); do
      l="${e%%:*}"; w="${e#*:}"
      [ $# -gt 0 ] && touch "$RUNS/.stopped-$l"
      if alive "$l"; then
        tmux send-keys -t "$SESSION:$w" C-c 2>/dev/null && echo "$w ($l): Ctrl-C sent"
      fi
    done
    exit 0 ;;
  *) sed -n 2,26p "$0"; exit 2 ;;
esac
