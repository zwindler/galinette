#!/bin/sh
# notices-watch.sh - push worker task completions to the interactive tmux
# window (window 0) via tmux send-keys, like the old watcher wake-up pings.
# Started by `usine-acp.sh up`, stopped by `down`.
#
#   notices-watch.sh            # loop every 15 s
#   notices-watch.sh --once     # single pass (test)
#   notices-watch.sh --dry-run  # print what would be sent, no send-keys
#
# Notices come from data/worker-notices.jsonl (written by queue.py
# done/block). Watcher-local cursor: .git/notices-watch.cursor.
# Disabled when harness.yaml worker_notices.enabled is false.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SESSION="usine-$(basename "$ROOT")"
WIN=0   # interactive window (usine-acp.sh up starts it as window 0)
CURSOR="$ROOT/.git/notices-watch.cursor"
PIDFILE="$ROOT/.git/notices-watch.pid"
INTERVAL=15
DRY=0; ONCE=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    --once) ONCE=1 ;;
  esac
done

enabled() {
  python3 - "$ROOT/harness.yaml" <<'PY' 2>/dev/null
import sys, yaml
try:
    c = (yaml.safe_load(open(sys.argv[1])) or {}).get("worker_notices") or {}
    sys.exit(0 if c.get("enabled", True) else 1)
except Exception:
    sys.exit(0)
PY
}

send_notice() {
  # $1 = formatted line; idempotent: skip if the pane already shows this notice
  local line="$1" id
  id=$(printf '%s' "$line" | grep -oE '(finished|BLOCKED) [^ ]+' | head -1 | awk '{print $2}')
  if [ -n "$id" ] && tmux capture-pane -t "$SESSION:$WIN" -p 2>/dev/null | tail -60 | grep -qE "Worker notice.*$id"; then
    return 0
  fi
  local msg="Worker notice: $line"
  if [ ${#msg} -gt 400 ]; then msg=$(printf '%s' "$msg" | cut -c1-400); fi
  if [ "$DRY" = 1 ]; then
    echo "DRY-RUN send-keys $SESSION:$WIN : $msg"
    return 0
  fi
  # usine-acp.sh falls back to `exec bash` when the interactive TUI exits:
  # never type worker-written text (then Enter) into a shell prompt. The
  # launch wrapper (`bash -c 'env -u BK_LANE <TUI>; ...; exec bash'`) keeps
  # pane_current_command=bash while the TUI is alive, so when tmux reports a
  # shell, allow only if a non-shell process of the pane process group
  # descends from the pane process through group members (the TUI). Orphans
  # left by a crashed TUI are reparented out of that chain, and jobs of the
  # fallback interactive bash get their own process group.
  pane_info=$(tmux display-message -p -t "$SESSION:$WIN" '#{pane_pid} #{pane_current_command}' 2>/dev/null)
  set -- $pane_info
  pane_pid=${1:-}
  pane_cmd=${2:-}
  case "$pane_cmd" in
    ''|bash|sh|zsh|dash|ksh|fish|-bash|-sh|-zsh)
      allow=0
      if [ -n "$pane_pid" ]; then
        pgid=$(ps -o pgid= -p "$pane_pid" 2>/dev/null | tr -d ' ')
        if [ -n "$pgid" ]; then
          allow=$(ps -eo pid=,ppid=,pgid=,comm= 2>/dev/null | awk -v g="$pgid" -v root="$pane_pid" '
            $3 == g { pp[$1] = $2; c[$1] = $4 }
            END {
              for (p in c) {
                if (c[p] ~ /^-?(bash|sh|zsh|dash|ksh|fish)$/) continue
                q = p
                for (i = 0; i < 64 && (q in pp) && q != root; i++) q = pp[q]
                if (q == root) { print 1; exit }
              }
              print 0
            }')
        fi
      fi
      if [ "$allow" != 1 ]; then
        echo "notices-watch: window $WIN is a shell or unknown, notice not sent: $msg" >&2
        return 0
      fi ;;
  esac
  tmux send-keys -t "$SESSION:$WIN" "$msg"
  tmux send-keys -t "$SESSION:$WIN" Enter
}

mkdir -p "$ROOT/.git"
# --once/--dry-run are test modes: they must NOT kill a running daemon
if [ "$ONCE" = 0 ] && [ "$DRY" = 0 ]; then
  [ -f "$PIDFILE" ] && kill "$(cat "$PIDFILE")" 2>/dev/null && rm -f "$PIDFILE"
  echo $$ > "$PIDFILE"
fi

while true; do
  if enabled && tmux has-session -t "$SESSION" 2>/dev/null; then
    feed_cursor="$CURSOR"
    # test modes must not consume the daemon's real cursor
    if [ "$ONCE" = 1 ] || [ "$DRY" = 1 ]; then feed_cursor=$(mktemp); fi
    out=$(python3 "$ROOT/harness/scripts/queue.py" notices-feed "$feed_cursor" 2>/dev/null)
    [ -n "$feed_cursor" ] && [ "$feed_cursor" != "$CURSOR" ] && rm -f "$feed_cursor"
    if [ -n "$out" ]; then
      printf '%s\n' "$out" | while IFS= read -r line; do
        [ -n "$line" ] && send_notice "$line"
      done
    fi
  fi
  [ "$ONCE" = 1 ] && break
  sleep "$INTERVAL"
done
[ "$ONCE" = 0 ] && [ "$DRY" = 0 ] && rm -f "$PIDFILE"
exit 0
