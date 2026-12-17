#!/usr/bin/env python3
"""acp-worker.py - generic lane worker driving an agent over ACP
(Agent Client Protocol, JSON-RPC over stdio). Alternative to
the previous worker script, without changing anything to the existing setup: same
queue (queue.py stop-check), same prompt, same closing (agent
self-report done/block, else bounded requeue or auto-close), same
post-run hooks.

Differences with the previous worker script:
- end of turn comes from the protocol (stopReason), not an export.json;
- timeout and token budget applied client-side: session/cancel, grace
  delay, then kill of the process group. The group kill happens at
  EVERY run end: `devin acp` does not kill the running shell command
  on a cancel (observed 2026-11-27), only the group's death cleans
  it up;
- a model refusal (stopReason refusal) blocks the task instead of
  closing it;
- provider quota exhausted (devin -32011 resource_exhausted, opencode
  provider.quota, or quota/rate limit message), provider 5xx
  (provider.internal/503), or requested model absent from the runtime
  configOptions: try the next fallback, and if the whole chain fails
  requeue without consuming an attempt then worker stop (exit 3), else
  the loop would block the whole queue within seconds;
- per run (data/runs/acp/<task>-a<attempt>/): prompt.txt, acp.jsonl
  (raw traffic), activity.log (tools launched, statuses, messages),
  export.json.

Subscription and model per lane: `lanes:` section of harness.yaml
(runtime, model, mode, time_limit, max_tokens, paused, fallback),
re-read before every task; a change applies to the next task without
restart. The --runtime/--model/... options take precedence over the
file. A data/runs/acp/.drain-<lane> file stops the worker between two
tasks. Launch and monitoring of all lanes:
harness/scripts/usine-acp.sh.

Usage:
  acp-worker.py --lane L [--runtime vibe|devin|opencode] [--model M] [--once]
  acp-worker.py --check [--lane L]               # checks runtimes and models
  acp-worker.py --prompt-file F [--lane L ...]    # isolated run, outside the queue
Outside the consumer repo (test copy), always pass --no-hooks: the
said hooks read the original repo's queue and would destroy resources
currently in use by the factory.

Env (defaults if neither option nor harness.yaml): BK_LANE, ACP_RUNTIME,
ACP_MODEL, ACP_TIME_LIMIT (9000 s), ACP_MAX_TOKENS (25000000, cumulative
prompt+completion cache included; ~2 USD at the Large 4 rate if the
cache dominates), ACP_GRACE (30 s), ACP_IDLE_SLEEP (60 s),
ACP_MAX_ATTEMPTS (2), MISTRAL_API_KEY (or file pointed to by
ACP_TOKEN_FILE, e.g. a file containing your API key, for
the vibe runtime). One instance per lane: a stop-check outside a worker
process does not check the lane owner.
"""

import argparse
import hashlib
import json
import os
import pathlib
import sys

# harness/scripts/queue.py would shadow the standard `queue` module: its
# import would take the global bench flock and block every stop-check.
_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or ".") != _HERE]

import queue
import re
import shutil
import signal
import subprocess
import tempfile
import atexit
import threading
import time
from datetime import datetime, timezone

# appended (not prepended): stdlib modules keep precedence, see _HERE above
sys.path.append(_HERE)
from config import push_allowed, valid_lane_name  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
QPY = os.path.join(ROOT, "harness", "scripts", "queue.py")
RUNS = os.path.join(ROOT, "data", "runs", "acp")
HOME = os.path.expanduser("~")

# Built-in ACP runtimes. Overridable/extendable via the `runtimes:` section
# of harness.yaml (see config.example.yaml). An unknown runtime name falls
# back to a binary of that name found in PATH.
DEFAULT_RUNTIMES = {
    "vibe": {"cmd": [shutil.which("vibe-acp") or f"{HOME}/.local/bin/vibe-acp"], "mode": "auto-approve",
             "model": "mistral-large-4-0", "model_flag": False,
             "key_env": "MISTRAL_API_KEY", "cheatsheet": True},
    "devin": {"cmd": [f"{HOME}/.local/bin/devin", "acp"], "mode": "bypass",
              "model": None, "model_flag": True, "cheatsheet": False},
    "opencode": {"cmd": [shutil.which("opencode") or "opencode", "acp"], "mode": "auto-approve",
                 "model": None, "model_flag": False, "cheatsheet": False},
}


def runtimes():
    """Merged runtime registry: DEFAULT_RUNTIMES + harness.yaml `runtimes:`
    + PATH fallback for unknown names."""
    try:
        custom = load_config().get("runtimes") or {}
    except Exception:
        custom = {}
    merged = {k: dict(v) for k, v in DEFAULT_RUNTIMES.items()}
    for k, v in custom.items():
        if isinstance(v, dict):
            merged[k] = {**merged.get(k, {}), **v}
    return merged


def resolve_runtime(name):
    """Runtime spec for `name`: registry first, then a binary of that name
    in PATH (agnostic default). None when nothing matches."""
    rts = runtimes()
    if name in rts:
        return rts[name]
    if shutil.which(name):
        return {"cmd": [name], "mode": "auto-approve", "model": None}
    return None
RETRYABLE = ("timeout", "budget", "max_tokens", "max_turn_requests", "crash",
             "error", "interrupted", "disk_full")

LANE = "?"


def _own_starttime():
    try:
        with open("/proc/self/stat", encoding="utf-8") as f:
            return f.read().split(") ", 1)[1].split(" ")[19]
    except Exception:
        return "0"


def write_worker_pidfile(lane):
    """data/runs/acp/.worker-<lane>.pid with 'pid:starttime' so queue.py can
    detect a dead worker and auto-requeue its orphaned en_cours task."""
    try:
        os.makedirs(RUNS, exist_ok=True)
        with open(os.path.join(RUNS, f".worker-{lane}.pid"), "w") as f:
            f.write(f"{os.getpid()}:{_own_starttime()}")
    except OSError:
        pass


def remove_worker_pidfile(lane):
    try:
        os.unlink(os.path.join(RUNS, f".worker-{lane}.pid"))
    except OSError:
        pass

DISK_MIN_MB = int(os.environ.get("ACP_DISK_MIN_MB", "1024"))


class DiskFull(Exception):
    pass


def disk_free_mb():
    return shutil.disk_usage(ROOT).free // (1024 * 1024)


def disk_relief():
    """Automatic cleanup on ENOSPC, opt-in via harness.yaml
    `disk_relief: {docker_prune: false, go_clean_cache: true}` (defaults:
    docker prune OFF - it destroys unrelated host volumes; go clean cache ON)."""
    cfg = (load_config().get("disk_relief") or {}) if callable(globals().get("load_config")) else {}
    cmds = []
    if cfg.get("go_clean_cache", True):
        cmds.append(["go", "clean", "-cache"])
    if cfg.get("docker_prune", False):
        cmds += [["docker", "volume", "prune", "-f"], ["docker", "image", "prune", "-f"]]
    for cmd in cmds:
        try:
            subprocess.run(cmd, capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            pass
    # age-based retention of worker run artifacts (acp.jsonl/activity/export):
    # data/runs/acp grows unbounded otherwise
    max_age = cfg.get("runs_max_age_days")
    if max_age:
        try:
            cutoff = time.time() - float(max_age) * 86400
            n = 0
            for f in pathlib.Path(RUNS).glob("**/*"):
                if f.is_file() and f.stat().st_mtime < cutoff:
                    f.unlink()
                    n += 1
            if n:
                log(f"disk_relief: pruned {n} run files older than {max_age}d")
        except OSError:
            pass
    log(f"disk_relief: {disk_free_mb()} MB free after cleanup")


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def log(msg):
    print(f"[{now_iso()}] acp-worker[{LANE}]: {msg}", flush=True)


class Agent:
    def __init__(self, cmd, cwd, env, rundir):
        self.raw = open(os.path.join(rundir, "acp.jsonl"), "w")
        self.act = open(os.path.join(rundir, "activity.log"), "w")
        self.p = subprocess.Popen(
            cmd, cwd=cwd, env=env, text=True, bufsize=1,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=open(os.path.join(rundir, "agent.stderr"), "w"),
            start_new_session=True)
        self.inbox = queue.Queue()
        self.wlock = threading.Lock()
        self.nid = 0
        self.tools = {}
        self.msg_buf = []
        self.tokens = 0
        self.usage_meta = None
        self.permissions = 0
        self.io_dead = False
        threading.Thread(target=self._read, daemon=True).start()

    def _rec(self, direction, msg):
        if self.io_dead:
            return
        try:
            self.raw.write(json.dumps({"t": round(time.time(), 3), "dir": direction,
                                       "msg": msg}, ensure_ascii=False) + "\n")
            self.raw.flush()
        except OSError:
            self.io_dead = True

    def activity(self, line):
        if self.io_dead:
            return
        try:
            self.act.write(f"{datetime.now().strftime('%H:%M:%S')} {line}\n")
            self.act.flush()
        except OSError:
            self.io_dead = True

    def _read(self):
        for line in self.p.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                self._rec("noise", line)
                continue
            self._rec("in", msg)
            self.inbox.put(msg)
        self.inbox.put(None)

    def _send(self, msg):
        self._rec("out", msg)
        with self.wlock:
            try:
                self.p.stdin.write(json.dumps(msg) + "\n")
                self.p.stdin.flush()
            except (BrokenPipeError, ValueError, OSError):
                pass

    def _new_request(self, method, params):
        self.nid += 1
        self._send({"jsonrpc": "2.0", "id": self.nid, "method": method,
                    "params": params})
        return self.nid

    def _flush_msg(self):
        if self.msg_buf:
            text = " ".join("".join(self.msg_buf).split())
            self.activity(f"MSG   {text[:400]}")
            self.msg_buf = []

    def _on_update(self, u):
        kind = u.get("sessionUpdate")
        if kind == "agent_message_chunk":
            c = u.get("content") or {}
            if c.get("type") == "text":
                self.msg_buf.append(c.get("text", ""))
            return
        if kind in ("agent_thought_chunk", "session_info_update", "available_commands_update"):
            return
        if kind != "usage_update":
            self._flush_msg()
        if kind == "tool_call":
            tid = u.get("toolCallId")
            self.tools[tid] = u.get("title") or "?"
            self.activity(f"TOOL  [{u.get('kind') or '?'}] {self.tools[tid]}")
        elif kind == "tool_call_update" and u.get("status") in ("completed", "failed"):
            title = u.get("title") or self.tools.get(u.get("toolCallId"), "?")
            self.activity(f"  {u['status']:9} {title}")
        elif kind == "usage_update":
            m = u.get("_meta") or {}
            total = m.get("totalTokens")
            if total is None and "cognition.ai/inputTokens" in m:
                total = m["cognition.ai/inputTokens"] + m.get("cognition.ai/outputTokens", 0)
            if total is None:
                total = u.get("used") or 0
            self.tokens = max(self.tokens, total)
            self.usage_meta = u

    def _on_agent_request(self, msg):
        if msg.get("method") == "session/request_permission":
            self.permissions += 1
            opts = msg["params"].get("options") or []
            pick = next((o for o in opts if o.get("kind") == "allow_once"),
                        next((o for o in opts if (o.get("kind") or "").startswith("allow")), None))
            title = (msg["params"].get("toolCall") or {}).get("title") or "?"
            if pick:
                self.activity(f"PERM  allow_once {title}")
                outcome = {"outcome": "selected", "optionId": pick["optionId"]}
            else:
                self.activity(f"PERM  no allow option, cancelled: {title}")
                outcome = {"outcome": "cancelled"}
            self._send({"jsonrpc": "2.0", "id": msg["id"], "result": {"outcome": outcome}})
        else:
            self._send({"jsonrpc": "2.0", "id": msg["id"],
                        "error": {"code": -32601, "message": f"method not found: {msg.get('method')}"}})

    def _pump(self, timeout):
        """Processes an incoming message. Returns the message if it is
        a response, 'eof' at the end of the stream, None otherwise."""
        if self.io_dead:
            raise DiskFull("acp.jsonl/activity write impossible (disk full)")
        try:
            msg = self.inbox.get(timeout=timeout)
        except queue.Empty:
            return None
        if msg is None:
            return "eof"
        if "method" in msg and "id" in msg:
            self._on_agent_request(msg)
            return None
        if msg.get("method") == "session/update":
            self._on_update(msg["params"].get("update") or {})
            return None
        if "id" in msg:
            return msg
        return None

    def request(self, method, params, timeout):
        rid = self._new_request(method, params)
        t0 = time.time()
        while time.time() - t0 < timeout:
            r = self._pump(1)
            if r == "eof":
                return None
            if isinstance(r, dict) and r.get("id") == rid:
                return r
        return None

    def prompt(self, sid, text, time_limit, max_tokens, grace):
        """Returns (JSON-RPC response or None, client-side reason or None)."""
        rid = self._new_request("session/prompt", {
            "sessionId": sid, "prompt": [{"type": "text", "text": text}]})
        t0 = time.time()
        reason = None
        cancelled_at = None
        while True:
            r = self._pump(1)
            if r == "eof":
                self._flush_msg()
                return None, reason or "crash"
            if isinstance(r, dict) and r.get("id") == rid:
                self._flush_msg()
                return r, reason
            t = time.time()
            if cancelled_at is None:
                if t - t0 > time_limit:
                    reason = "timeout"
                elif max_tokens and self.tokens > max_tokens:
                    reason = "budget"
                if reason:
                    self._flush_msg()
                    self.activity(f"WORKER cancel ({reason}, {int(t - t0)}s, {self.tokens} tokens)")
                    self._send({"jsonrpc": "2.0", "method": "session/cancel",
                                "params": {"sessionId": sid}})
                    cancelled_at = t
            elif t - cancelled_at > grace:
                self.activity(f"WORKER no response {grace}s after cancel")
                return None, reason

    def close(self):
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            pass
        for sig, wait in ((signal.SIGTERM, 5), (signal.SIGKILL, 0)):
            try:
                os.killpg(self.p.pid, sig)
            except (ProcessLookupError, PermissionError):
                break
            time.sleep(wait)
        if self.p.poll() is None:
            self.p.kill()
        self.raw.close()
        self.act.close()


def build_env(runtime, lane, sb=None):
    """Agent environment. Unsandboxed: the worker's whole environment.
    Sandboxed: an allowlist (SANDBOX_ENV_BASE + sandbox.env + the runtime
    key_env) - secrets travel through the environment, never through the
    bwrap argv (visible to every user in ps)."""
    sandboxed = bool(sb) and sb.get("kind", "none") != "none"
    key_env = (resolve_runtime(runtime) or {}).get("key_env")
    if sandboxed:
        keep = set(SANDBOX_ENV_BASE) | {str(k) for k in sb.get("env") or []}
        if key_env:
            keep.add(key_env)
        env = {k: v for k, v in os.environ.items() if k in keep}
        env["HOME"] = HOME
        # marker for helpers (run-go-test.sh auto mode): they are already
        # inside the lane sandbox, so a nested bwrap may be impossible
        env["GALINETTE_SANDBOXED"] = "1"
        env.update(git_identity_env())
    else:
        env = os.environ.copy()
    env["BK_LANE"] = lane
    env["BK_NO_FEED"] = "1"
    env["PATH"] = env.get("PATH", "") + f":{HOME}/.local/bin"
    if key_env and not env.get(key_env):
        try:
            tf = os.environ.get("ACP_TOKEN_FILE")
            if tf:
                env[key_env] = open(tf).read().strip()
        except OSError:
            pass
    return env


# --- worker sandbox (harness.yaml `sandbox:`, per lane `lanes.<l>.sandbox:`) --
# The worker stays outside (queue, hooks, requeue); only the ACP runtime and
# everything the agent launches run inside. Fail closed: a sandboxed lane
# whose sandbox cannot be built does not run, it never falls back to none.

SANDBOX_KINDS = ("none", "bwrap")
# repo dirs the agents write to; everything else under ROOT is read-only
SANDBOX_RW_DEFAULT = ["data", "notes", "private-reports", "public-reports",
                      "archive", "scratch"]
SANDBOX_ENV_BASE = ["PATH", "LANG", "LANGUAGE", "LC_ALL", "LC_CTYPE", "TERM",
                    "TZ", "USER", "LOGNAME"]
# sockets that hand out more than the sandbox (docker/podman = root or
# host-equivalent); /run/user/<uid> (ssh-agent, systemd --user bus, podman
# user socket) and /tmp (tmux server socket) are always replaced by tmpfs
SANDBOX_MASK_DEFAULT = ["/run/docker.sock", "/var/run/docker.sock",
                        "/run/podman/podman.sock", "/run/containerd/containerd.sock"]


class SandboxError(Exception):
    pass


def sandbox_cfg(lane, cfg_all=None):
    """Effective sandbox of a lane: global `sandbox:` updated by
    `lanes.<lane>.sandbox` (a lane key replaces the global one; a bare
    string is the kind)."""
    cfg_all = cfg_all if cfg_all is not None else load_config()
    glob = cfg_all.get("sandbox") or {}
    sb = dict({"kind": glob} if isinstance(glob, str) else glob)
    lane_sb = ((cfg_all.get("lanes") or {}).get(lane) or {}).get("sandbox")
    if isinstance(lane_sb, str):
        lane_sb = {"kind": lane_sb}
    if isinstance(lane_sb, dict):
        sb.update(lane_sb)
    sb["kind"] = str(sb.get("kind") or "none")
    return sb


def sandbox_rw_dirs(sb):
    """Repo-relative writable dirs of a sandbox (also the push allowlist)."""
    dirs = sb.get("repo_rw")
    return [str(d).strip("/") for d in (SANDBOX_RW_DEFAULT if dirs is None else dirs)]


def git_identity_env():
    """GIT_AUTHOR_*/GIT_COMMITTER_* from the repo's git config, read outside
    the sandbox: inside, $HOME is empty so ~/.gitconfig is not visible."""
    env = {}
    for key, names in (("user.name", ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME")),
                       ("user.email", ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"))):
        try:
            v = subprocess.run(["git", "-C", ROOT, "config", key], capture_output=True,
                               text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.TimeoutExpired):
            v = ""
        if v:
            for n in names:
                env[n] = v
    return env


def _git_dirs():
    try:
        out = subprocess.run(["git", "-C", ROOT, "rev-parse", "--path-format=absolute",
                              "--git-dir", "--git-common-dir"], capture_output=True,
                             text=True, timeout=10).stdout.split()
    except (OSError, subprocess.TimeoutExpired):
        out = []
    return list(dict.fromkeys(os.path.realpath(d) for d in out if d))


def _expand(p):
    return os.path.realpath(os.path.expanduser(str(p)))


def sandbox_argv(cmd, sb, add_dirs=()):
    """argv running `cmd` inside the lane sandbox (cmd unchanged for none).
    Raises SandboxError when the sandbox cannot be built."""
    kind = sb.get("kind", "none")
    if kind == "none":
        return list(cmd)
    if kind not in SANDBOX_KINDS:
        raise SandboxError(f"unknown sandbox kind {kind!r} (known: {', '.join(SANDBOX_KINDS)})")
    bw = shutil.which(str(sb.get("bwrap") or "bwrap"))
    if not bw:
        raise SandboxError("sandbox kind bwrap but no bwrap binary on PATH "
                           "(install bubblewrap); lane not started")
    root = os.path.realpath(ROOT)
    home = os.path.realpath(HOME)
    a = [bw, "--die-with-parent", "--new-session", "--unshare-all"]
    if sb.get("share_net", True):
        a.append("--share-net")
    a += ["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
          "--tmpfs", "/tmp", "--tmpfs", home]
    run_user = f"/run/user/{os.getuid()}"
    if os.path.isdir(run_user):
        a += ["--tmpfs", run_user]
    # outside paths first: the repo binds below must win when a path
    # (e.g. ~/src) contains the repo
    for p in add_dirs:
        p = _expand(p)
        if os.path.isdir(p):
            a += ["--ro-bind", p, p]
    for flag, key in (("--ro-bind", "ro_paths"), ("--bind", "rw_paths")):
        for p in sb.get(key) or []:
            p = _expand(p)
            if os.path.exists(p):
                a += [flag, p, p]
    # the repo itself (may live under $HOME): read-only, then writable dirs
    a += ["--ro-bind", root, root]
    for d in sandbox_rw_dirs(sb):
        p = os.path.join(root, d)
        if os.path.isdir(p):
            a += ["--bind", p, p]
    # git: objects/refs/index writable so agents can commit; config and hooks
    # read-only (core.fsmonitor, core.hooksPath, aliases would run code in the
    # operator's next git command)
    for g in _git_dirs():
        a += ["--bind", g, g]
    for g in _git_dirs():
        for sub in ("config", "config.worktree", "hooks", "info"):
            p = os.path.join(g, sub)
            # also protect paths absent today (a hooks/ or config.worktree
            # created by the agent would persist in the writable .git).
            # Create them here, outside, with their real type: bwrap would
            # otherwise leave an empty file on the host as mount point, and
            # a file at hooks/ or info/ breaks the operator's git tooling.
            try:
                if sub in ("hooks", "info"):
                    if os.path.isfile(p) and not os.path.getsize(p):
                        os.remove(p)
                    os.makedirs(p, exist_ok=True)
                elif not os.path.lexists(p):
                    open(p, "a").close()
            except OSError as e:
                raise SandboxError(f"cannot prepare {p}: {e}")
            a += ["--ro-bind", p, p]
    # worker-side state (run artifacts, hooks.log, push refusals): read-only
    runs = os.path.join(root, "data", "runs")
    if os.path.isdir(runs):
        a += ["--ro-bind", runs, runs]
    seen_masks = set()
    for p in SANDBOX_MASK_DEFAULT + [str(x) for x in sb.get("mask_paths") or []]:
        p = os.path.realpath(os.path.expanduser(p))
        if p in seen_masks:
            continue
        seen_masks.add(p)
        if os.path.isdir(p):
            a += ["--tmpfs", p]
        elif os.path.exists(p):
            a += ["--ro-bind", "/dev/null", p]
    a += ["--chdir", root, "--"]
    return a + list(cmd)


SANDBOX_SELFTEST = r'''
r="$1"
for p in "$HOME/.ssh" "$HOME/.kube" "$HOME/.config/gh" "$HOME/.aws" "$HOME/.azure" \
         "$HOME/.config/gcloud" "$HOME/.gitconfig" "$HOME/.netrc" /var/run/docker.sock /run/docker.sock; do
  [ -e "$p" ] && [ ! -c "$p" ] && echo "LEAK visible: $p"
done
ls /tmp/tmux-* >/dev/null 2>&1 && echo "LEAK visible: tmux server socket"
[ -n "${SSH_AUTH_SOCK:-}" ] && echo "LEAK env: SSH_AUTH_SOCK"
for f in "$r/harness" "$r/harness.yaml" "$r/AGENTS.md" "$r/.githooks" "$r/data/runs"; do
  [ -e "$f" ] && [ -w "$f" ] && echo "WRITABLE: $f"
done
g=$(git -C "$r" rev-parse --path-format=absolute --git-common-dir 2>/dev/null)
[ -n "$g" ] && [ -w "$g/config" ] && echo "WRITABLE: $g/config"
[ -n "$g" ] && [ -d "$g/hooks" ] && [ -w "$g/hooks" ] && echo "WRITABLE: $g/hooks"
[ -w "$r/data" ] || echo "NOT WRITABLE: $r/data (agents cannot record anything)"
env | cut -d= -f1 | grep -iE 'token|secret|passw|_key$|credential' | sed 's/^/ENV passed: /'
exit 0
'''


def sandbox_selftest(spec):
    """Runs a probe shell inside the lane sandbox; returns (issues, notes).
    Issues = something the sandbox should hide/protect; notes = informational
    (allowed secret-like env names)."""
    sb = getattr(spec, "sandbox", None) or {}
    if sb.get("kind", "none") == "none":
        return [], ["sandbox none: the agent runs with the worker's full rights"]
    try:
        argv = sandbox_argv(["sh", "-c", SANDBOX_SELFTEST, "selftest", os.path.realpath(ROOT)],
                            sb, spec.add_dir)
    except SandboxError as e:
        return [str(e)], []
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=60,
                           env=build_env(spec.runtime, LANE, sb), cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"sandbox probe failed to run: {e}"], []
    if p.returncode != 0:
        err = (p.stderr or p.stdout).strip()[:300]
        if "uid map" in err or "Operation not permitted" in err:
            err += (" (unprivileged user namespaces refused: on Ubuntu >= 23.10 install the "
                    "distribution bubblewrap package, whose AppArmor profile allows them, or see "
                    "kernel.apparmor_restrict_unprivileged_userns)")
        return [f"sandbox probe exit {p.returncode}: {err}"], []
    lines = [x for x in p.stdout.splitlines() if x.strip()]
    return ([x for x in lines if not x.startswith("ENV passed")],
            [x for x in lines if x.startswith("ENV passed")])


def set_option(agent, sid, options, cid, value):
    opt = next((o for o in options if o.get("id") == cid), None)
    if not opt:
        return f"option {cid} absent"
    values = [o.get("value") for o in opt.get("options") or []]
    if value not in values:
        return f"{cid}={value} unknown (available: {', '.join(map(str, values[:20]))})"
    r = agent.request("session/set_config_option",
                      {"sessionId": sid, "configId": cid, "value": value}, 60)
    if not r or "error" in r:
        return f"set {cid}={value} refused: {(r or {}).get('error')}"
    return None


def classify_prompt_error(err):
    """Classify an ACP session/prompt error as quota, provider_unavailable or error.

    Quota/rate-limit responses trigger the fallback chain and a requeue
    without consuming a task attempt (see close_task/run_candidates).
    """
    if not isinstance(err, dict):
        return "error"
    data = err.get("data") if isinstance(err.get("data"), dict) else {}
    kind = data.get("cognition.ai/errorKind")
    error_name = data.get("errorName")
    status = data.get("status")
    msg = str(err.get("message", "")).lower()
    quota = err.get("code") == -32011 or kind == "resource_exhausted" or \
        error_name in ("provider.quota", "provider.go-limit") or \
        status == 429 or \
        any(k in msg for k in ("quota", "rate limit", "usage limit", "requests limit",
                               "request limit", "hour limit", "too many requests",
                               "exhausted", "insufficient credit", "balance is empty"))
    provider_unavailable = error_name == "provider.internal" or \
        (isinstance(status, int) and status in (500, 502, 503, 504)) or \
        "authentication is unavailable" in msg
    return "quota" if quota else ("provider_unavailable" if provider_unavailable else "error")


def run_agent(text, rundir, a):
    os.makedirs(rundir, exist_ok=True)
    with open(os.path.join(rundir, "prompt.txt"), "w") as f:
        f.write(text)
    rt = resolve_runtime(a.runtime)
    export = {"schema": "acp-worker/1", "runtime": a.runtime, "lane": LANE,
              "started_at": now_iso(), "model": None, "mode": None,
              "stop_reason": None, "client_reason": None, "usage": None,
              "tokens_seen": 0, "permissions": 0, "warnings": []}
    model = a.model or rt["model"]
    cmd = list(rt["cmd"])
    # devin accepts fuzzy model names as a CLI argument, but the
    # ACP configOption "model" only accepts the exact values of its list.
    cli_model = rt.get("model_flag") and model
    if cli_model:
        cmd += ["--model", model]
    agent = None
    try:
        sb = getattr(a, "sandbox", None) or {}
        try:
            argv = sandbox_argv(cmd, sb, a.add_dir)
        except SandboxError as e:
            export["stop_reason"] = "sandbox"
            export["warnings"].append(str(e))
            log(f"WORKER not started: {e}")
            return export
        export["sandbox"] = sb.get("kind", "none")
        agent = Agent(argv, ROOT, build_env(a.runtime, LANE, sb), rundir)
        init = agent.request("initialize", {
            "protocolVersion": 1,
            "clientInfo": {"name": "acp-worker", "version": "0.1"},
            "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False},
                                   "terminal": False}}, 60)
        if not init or "result" not in init:
            export["stop_reason"] = "error"
            export["warnings"].append(f"initialize KO: {init}")
            return export
        res = init["result"]
        export["agent"] = res.get("agentInfo")
        caps = res.get("agentCapabilities") or {}
        params = {"cwd": ROOT, "mcpServers": []}
        dirs = [d for d in a.add_dir if os.path.isdir(d)]
        if dirs:
            if "additionalDirectories" in (caps.get("sessionCapabilities") or {}):
                params["additionalDirectories"] = dirs
            else:
                export["warnings"].append("additionalDirectories unsupported, ignored")
        sess = agent.request("session/new", params, 120)
        if not sess or "result" not in sess:
            export["stop_reason"] = "error"
            export["warnings"].append(f"session/new KO: {sess}")
            return export
        sid = sess["result"]["sessionId"]
        export["session_id"] = sid
        options = sess["result"].get("configOptions") or []
        for cid, value in (("mode", a.mode or rt["mode"]), ("model", None if cli_model else model)):
            if value:
                err = set_option(agent, sid, options, cid, value)
                if err:
                    export["warnings"].append(err)
                    if cid == "mode":
                        agent.activity(f"WORKER {err} (permissions will be granted one by one)")
                    elif cid == "model":
                        # Never run the prompt with the session default:
                        # the requested model is unavailable (provider
                        # config load failure, unknown name). Mark the
                        # candidate failed so run_candidates tries fallbacks.
                        export["requested_model"] = value
                        export["stop_reason"] = "model_unavailable"
                        agent.activity(f"WORKER {err}; candidate unavailable, no prompt sent")
                        return export
                else:
                    export[cid] = value
        if not export["model"]:
            current = next((o.get("currentValue") for o in options if o.get("id") == "model"), None)
            export["model"] = f"{current} (requested: {model})" if cli_model else current
        agent.activity(f"WORKER start runtime={a.runtime} model={export['model']} "
                       f"time_limit={a.time_limit}s max_tokens={a.max_tokens}")
        resp, reason = agent.prompt(sid, text, a.time_limit, a.max_tokens, a.grace)
        result = (resp or {}).get("result") or {}
        stop = result.get("stopReason")
        if resp and "error" in resp:
            err = resp["error"] or {}
            export["warnings"].append(f"session/prompt error: {err}")
            stop = classify_prompt_error(err)
        export["client_reason"] = reason
        export["stop_reason"] = reason if reason and stop in (None, "cancelled") else (stop or reason or "error")
        export["usage"] = result.get("usage")
        export["usage_update"] = agent.usage_meta
        agent.activity(f"WORKER end stop={export['stop_reason']} usage={export['usage']}")
        return export
    except DiskFull:
        export["stop_reason"] = "disk_full"
        export["warnings"].append(f"disk full ({disk_free_mb()} MB free)")
    except FileNotFoundError:
        export["stop_reason"] = "error"
        export["warnings"].append(f"runtime binary not found: {' '.join(cmd)} "
                                   "(install it, or declare it in runtimes: / harness.yaml)")
        log(f"WORKER cannot start: binary not found {' '.join(cmd)}")
    except OSError as e:
        if getattr(e, "errno", None) != 28:
            export["stop_reason"] = "error"
            export["warnings"].append(f"cannot start runtime {' '.join(cmd)}: {e}")
        else:
            export["stop_reason"] = "disk_full"
            export["warnings"].append(f"disk full ({disk_free_mb()} MB free)")
    except KeyboardInterrupt:
        export["stop_reason"] = "interrupted"
        raise
    finally:
        export["tokens_seen"] = agent.tokens if agent else 0
        export["permissions"] = agent.permissions if agent else 0
        export["ended_at"] = now_iso()
        if agent:
            agent.close()
        try:
            with open(os.path.join(rundir, "export.json"), "w") as f:
                json.dump(export, f, ensure_ascii=False, indent=1)
        except OSError:
            pass


def qpy(*args):
    env = os.environ.copy()
    env["BK_LANE"] = LANE
    return subprocess.run([sys.executable, QPY, *args], input="", text=True,
                          capture_output=True, env=env, cwd=ROOT)


def task_statut(tid):
    r = qpy("show", tid)
    try:
        return json.loads(r.stdout).get("statut", "?")
    except ValueError:
        return "?"


def task_budget_tokens(tid):
    """Token budget carried by the task (queue.py add --budget-tokens), or
    None. budget concept, original implementation: client-side
    enforcement via the existing max_tokens mechanism (clean cancel +
    requeue). Turns are not observable on the ACP client side; only the
    token budget applies."""
    try:
        return json.loads(qpy("show", tid).stdout).get("budget_tokens")
    except ValueError:
        return None


def claims_snapshot():
    """Ids of the claims in data/claims.json (claims.py the only mutator;
    direct read, the file can be atomically replaced between reads)."""
    try:
        with open(os.path.join(ROOT, "data", "claims.json"), encoding="utf-8") as f:
            return {c.get("id") for c in json.load(f).get("claims", []) if c.get("id")}
    except (OSError, ValueError, AttributeError):
        return set()


def claims_link(tid, before):
    """Diff of claim ids before/after the task -> claims_created
    .

    Writes nb + ids (cap 50, full nb) and claims_snapshot (fingerprint,
    so the stats exporter can discard tasks whose claims moved outside
    the task - the normal case in a parallel factory). Only filled if
    the task is done: a requeued task will be re-measured at its next
    run."""
    if before is None:
        return
    new = sorted(claims_snapshot() - before)
    if task_statut(tid) != "fait":
        log(f"claims_link {tid}: task not done, claims_created not filled")
        return
    val = {"n": len(new), "ids": new[:50]}
    snap = "".join(sorted(before)) + "|" + "".join(new)
    r = qpy("set", tid, "claims_created", json.dumps(val, ensure_ascii=False))
    if r.returncode != 0:
        log(f"claims_link {tid}: set failed ({(r.stderr or r.stdout).strip()[:200]})")
        return
    qpy("set", tid, "claims_snapshot", hashlib.sha1(snap.encode()).hexdigest()[:16])
    log(f"claims_link {tid}: {len(new)} claim(s) created "
        + ", ".join(new[:5]) + ("..." if len(new) > 5 else ""))


def prompt_for(tid, runtime):
    t = json.loads(qpy("show", tid).stdout)
    p = ""
    rt0 = resolve_runtime(runtime) or {}
    if rt0.get("cheatsheet"):
        p += ("Read the harness conventions first (harness/SPEC.md, harness/methods/): "
              "exact claims.py/coverage-add syntax, git and queue conventions. "
              "Do not guess any format, the docs are authoritative.\n\n")
    p += t.get("prompt") or ""
    if t.get("criteres"):
        p += f"\n\nAcceptance criteria: {t['criteres']}"
    if t.get("reponse"):
        p += f"\n\nUser answer to your question: {t['reponse']}"
    p += ("\n\nWhen the task is done: `python3 harness/scripts/queue.py done "
          f"{tid} --resultat \"<short summary>\"` BEFORE your final commit (the "
          "pre-commit hook regenerates the kanban at commit; done first = "
          "up-to-date kanban, cf. feedback). Commit afterwards.\n"
          "If a user decision is indispensable: `python3 "
          f"harness/scripts/queue.py block {tid} --question \"<the question>\"`.\n"
          "You are a one-shot worker: handle this task then finish (do not look "
          "for other work in the queue).\n"
          "INFRA: if you provision cloud resources (cluster, VM, RG), write "
          "your results/verdicts and commit them BEFORE teardown, then destroy "
          "ALL the infra before `queue.py done`. A sweeper destroys leftover "
          "orphan lab resources left running = pure cost.")
    return p


def close_task(tid, export, statut, rundir, attempts_file):
    stop = export.get("stop_reason") or "error"
    where = os.path.relpath(rundir, ROOT)
    if statut in ("fait", "bloque"):
        log(f"task {tid} self-reported: {statut}")
        remove(attempts_file)
        return
    if stop in ("quota", "model_unavailable", "provider_unavailable"):
        why = {"quota": "provider quota exhausted",
               "model_unavailable": "model unavailable",
               "provider_unavailable": "provider unavailable (5xx)"}[stop]
        model_label = export.get("requested_model") or export.get("model")
        qpy("requeue", tid, "--resultat",
            f"acp-worker: {why} ({model_label}), requeue without consuming an attempt")
        remove(attempts_file)
        log(f"task {tid} requeued ({why})")
    elif stop == "sandbox":
        qpy("block", tid, "--force", "--question",
            f"acp-worker: sandbox of lane {LANE} cannot be built ({'; '.join(export.get('warnings') or [])[:200]}); "
            "fix harness.yaml sandbox: then `usine-acp.sh check`")
        remove(attempts_file)
        log(f"task {tid} blocked (sandbox)")
    elif stop == "refusal":
        qpy("block", tid, "--force", "--question",
            f"acp-worker: model refusal ({export.get('model')}), see {where}/activity.log")
        remove(attempts_file)
        log(f"task {tid} blocked (refusal)")
    elif stop in RETRYABLE:
        r = qpy("requeue", tid, "--resultat",
                f"acp-worker auto-close (stop={stop}): run interrupted, requeue; artifacts in {where}")
        if r.returncode != 0:
            qpy("block", tid, "--force", "--question",
                f"acp-worker stop={stop} without done and requeue impossible ({where})")
            remove(attempts_file)
        log(f"task {tid} requeued (stop={stop})")
    else:
        r = qpy("done", tid, "--force", "--resultat",
                f"acp-worker auto-close (stop={stop}): the agent did not self-report done/block; artifacts in {where}")
        if r.returncode != 0:
            qpy("block", tid, "--force", "--question", f"acp-worker stop={stop} without done ({where})")
        remove(attempts_file)
        log(f"task {tid} auto-close (done)")


def remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def post_hooks(a):
    if a.no_hooks:
        return
    os.makedirs(RUNS, exist_ok=True)
    with open(os.path.join(RUNS, "hooks.log"), "a") as out:
        # materialize repro tasks for admitted claims (incl. claims admitted
        # directly by an audit task, outside the admit flow)
        subprocess.run([sys.executable, os.path.join(ROOT, "harness/scripts/queue.py"), "admit-sync"],
                       stdout=out, stderr=out, cwd=ROOT)
        subprocess.run([sys.executable, os.path.join(ROOT, "harness/scripts/queue.py"), "repro-sync"],
                       stdout=out, stderr=out, cwd=ROOT)
        # optional operator hooks: harness.yaml `post_hooks: [script, ...]`,
        # resolved in harness/scripts/ then harness/scripts/local/ (personal,
        # gitignored); .py via python, else executed directly
        try:
            extra = load_config().get("post_hooks") or []
        except Exception:
            extra = []
        for hook in extra:
            hp = None
            for base in ("harness/scripts", os.path.join("harness/scripts", "local")):
                cand = os.path.join(ROOT, base, hook)
                if os.path.exists(cand):
                    hp = cand
                    break
            if hp:
                cmd = [sys.executable, hp] if hook.endswith(".py") else [hp]
                subprocess.run(cmd, stdout=out, stderr=out, cwd=ROOT)


SPEC_KEYS = ("runtime", "model", "mode", "time_limit", "max_tokens")


# Lane keys an operator tunes while workers run (re-read before every task).
# Everything else that decides WHAT a worker executes is pinned at start.
HOT_LANE_KEYS = ("paused", "model", "time_limit", "max_tokens", "fallback")
PINNED_GLOBAL_KEYS = ("runtimes", "post_hooks", "sandbox", "disk_relief")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def harness_fingerprint(lane):
    """{item: sha256} of what defines the code and instructions a worker runs:
    every file under harness/ and .githooks/, AGENTS.md, and the pinned keys
    of harness.yaml (PINNED_GLOBAL_KEYS + the lane entry minus HOT_LANE_KEYS).
    Compared before every task: an unsandboxed agent that rewrote any of them
    would otherwise get its change run by the next task."""
    fp = {}
    for base in ("harness", ".githooks"):
        for dirpath, dirnames, files in os.walk(os.path.join(ROOT, base)):
            dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
            for fn in sorted(files):
                if fn.endswith(".pyc"):
                    continue
                path = os.path.join(dirpath, fn)
                rel = os.path.relpath(path, ROOT)
                try:
                    with open(path, "rb") as f:
                        fp[rel] = _sha(f.read())
                except OSError:
                    fp[rel] = "unreadable"
    agents = os.path.join(ROOT, "AGENTS.md")
    if os.path.isfile(agents):
        with open(agents, "rb") as f:
            fp["AGENTS.md"] = _sha(f.read())
    cfg = load_config()
    lane_cfg = {k: v for k, v in (((cfg.get("lanes") or {}).get(lane)) or {}).items()
                if k not in HOT_LANE_KEYS}
    pinned = {"global": {k: cfg.get(k) for k in PINNED_GLOBAL_KEYS}, "lane": lane_cfg}
    fp["harness.yaml (pinned keys)"] = _sha(json.dumps(pinned, sort_keys=True, default=str).encode())
    return fp


def fingerprint_drift(ref, cur):
    return sorted(k for k in set(ref) | set(cur) if ref.get(k) != cur.get(k))




def load_config():
    try:
        import yaml
        p = os.path.join(ROOT, "harness.yaml")
        if not os.path.isfile(p):
            # fresh clone / CI: fall back to the shipped example config
            p = os.path.join(ROOT, "harness", "config.example.yaml")
        with open(p) as f:
            return yaml.safe_load(f) or {}
    except FileNotFoundError:
        return {}  # --check prints the explicit "harness.yaml missing" message
    except Exception as e:
        log(f"harness.yaml unreadable ({e}), default config")
        return {}


def lane_candidates(a, lane, cfg_all=None):
    """Specs to try in order for a task of the lane: the main config
    then its fallbacks. Re-read before every task."""
    cfg = ((cfg_all if cfg_all is not None else load_config()).get("lanes") or {}).get(lane) or {}
    base = {"runtime": os.environ.get("ACP_RUNTIME", "vibe"), "model": os.environ.get("ACP_MODEL"),
            "mode": None, "time_limit": int(os.environ.get("ACP_TIME_LIMIT", 9000)),
            "max_tokens": int(os.environ.get("ACP_MAX_TOKENS", 25_000_000))}
    base.update({k: cfg[k] for k in SPEC_KEYS if k in cfg})
    for k in SPEC_KEYS:
        if getattr(a, k, None) is not None:
            base[k] = getattr(a, k)
    sb = sandbox_cfg(lane, cfg_all)
    if sb["kind"] not in SANDBOX_KINDS:
        log(f"lane {lane}: unknown sandbox kind {sb['kind']!r}, lane not started (fail closed)")
        return [], bool(cfg.get("paused"))
    cands = [base]
    for fb in cfg.get("fallback") or []:
        c = dict(base, model=None) if fb.get("runtime", base["runtime"]) != base["runtime"] else dict(base)
        c.update({k: fb[k] for k in SPEC_KEYS if k in fb})
        cands.append(c)
    specs = []
    for c in cands:
        if resolve_runtime(c["runtime"]) is None:
            log(f"unknown runtime ignored: {c['runtime']} (not in runtimes: and not in PATH)")
            continue
        specs.append(argparse.Namespace(**c, grace=a.grace, add_dir=a.add_dir,
                                        sandbox=sb))
    return specs, bool(cfg.get("paused"))


def spec_label(s):
    return f"{s.runtime}:{s.model or (resolve_runtime(s.runtime) or {}).get('model') or 'default'}"


def probe(spec):
    """Checks that a runtime starts and accepts the model, without a prompt."""
    rt = resolve_runtime(spec.runtime)
    if rt is None:
        return f"KO unknown runtime {spec.runtime} (not in runtimes:, not in PATH)"
    model = spec.model or rt.get("model")
    cmd = list(rt["cmd"]) + (["--model", model] if rt.get("model_flag") and model else [])
    sb = getattr(spec, "sandbox", None) or {}
    try:
        argv = sandbox_argv(cmd, sb, spec.add_dir)
    except SandboxError as e:
        return f"KO sandbox: {e}"
    tmp = tempfile.mkdtemp(prefix="acp-check-")
    try:
        agent = Agent(argv, ROOT, build_env(spec.runtime, LANE, sb), tmp)
    except OSError as e:
        shutil.rmtree(tmp, ignore_errors=True)
        return f"KO cannot start runtime binary {' '.join(cmd)!r}: {e.strerror or e}"
    try:
        init = agent.request("initialize", {
            "protocolVersion": 1, "clientInfo": {"name": "acp-worker-check", "version": "0.1"},
            "clientCapabilities": {"fs": {"readTextFile": False, "writeTextFile": False}, "terminal": False}}, 60)
        sess = agent.request("session/new", {"cwd": ROOT, "mcpServers": []}, 120)
        res = (sess or {}).get("result") or {}
        if not res.get("sessionId"):
            return f"KO startup ({(sess or init or {}).get('error')})"
        caps = (((init or {}).get("result") or {}).get("agentCapabilities") or {}).get("sessionCapabilities") or {}
        if "delete" in caps:
            agent.request("session/delete", {"sessionId": res["sessionId"]}, 30)
        mo = next((o for o in res.get("configOptions") or [] if o.get("id") == "model"), {})
        values = [o.get("value") for o in mo.get("options") or []]
        if not mo:
            return "OK (runtime exposes no model configOption; default model used)"
        if rt.get("model_flag"):
            tl = next((o.get("currentValue") for o in res.get("configOptions") or [] if o.get("id") == "thought_level"), None)
            return f"OK, resolved to {mo.get('currentValue')}" + (f" (thought {tl})" if tl else "")
        if model in values:
            return "OK"
        return f"UNKNOWN MODEL (available: {', '.join(map(str, values))})"
    finally:
        agent.close()
        shutil.rmtree(tmp, ignore_errors=True)


def check(a):
    cfg_all = load_config()
    lanes = [a.lane] if a.lane_given else list((cfg_all.get("lanes") or {}).keys())
    if not a.lane_given and not lanes:
        if not os.path.exists(os.path.join(ROOT, "harness.yaml")):
            print("harness.yaml missing: copy harness/config.example.yaml to harness.yaml first")
        else:
            print("harness.yaml defines no lanes: nothing to check (add a `lanes:` section)")
        return 1
    rc = 0
    for lane in lanes:
        specs, paused = lane_candidates(a, lane, cfg_all)
        if not specs:
            print(f"{lane:8} {'-':10} NO VALID RUNTIME (check runtimes: / PATH)")
            rc |= 1
        for i, s in enumerate(specs):
            verdict = probe(s)
            rc |= 0 if verdict.startswith("OK") else 1
            tag = "main" if i == 0 else f"fallback {i}"
            print(f"{lane:8} {tag:10} {spec_label(s):40} {verdict}{'  [PAUSED]' if paused and i == 0 else ''}")
        if specs:
            issues, notes = sandbox_selftest(specs[0])
            kind = (specs[0].sandbox or {}).get("kind", "none")
            rc |= 1 if issues else 0
            print(f"{lane:8} {'sandbox':10} {kind:40} {'KO' if issues else 'OK'}")
            for x in issues + notes:
                print(f"{'':8} {'':10} {x}")
    kinds = {lane: sandbox_cfg(lane, cfg_all)["kind"] for lane in lanes}
    if "none" in kinds.values() and set(kinds.values()) != {"none"}:
        print("WARNING: unsandboxed lanes (" + ", ".join(l for l, k in kinds.items() if k == "none")
              + ") can rewrite harness.yaml and harness/ for the sandboxed ones")
    if "git-push.py" in (cfg_all.get("post_hooks") or []):
        branch = subprocess.run(["git", "-C", ROOT, "symbolic-ref", "--short", "HEAD"],
                                capture_output=True, text=True).stdout.strip()
        remote = subprocess.run(["git", "-C", ROOT, "config", f"branch.{branch}.remote"],
                                capture_output=True, text=True).stdout.strip() or "origin"
        ok, why = push_allowed(ROOT, remote)
        rc |= 0 if ok else 1
        print(f"{'push':8} {remote:10} {'OK' if ok else 'KO'}: {why}")
        if not ok:
            print(f"{'':8} {'':10} set post_hooks: [] for local-only runs (no push), "
                  "or vouch for a private non-GitHub remote with "
                  "`git config galinette.trustRemote true`")
    # CE invariant warning: if every lane's main model resolves to the same
    # canonical author, the `ce` lane self-blocks on ce_author != author.
    aliases = cfg_all.get("author_aliases") or {}
    authors = {}
    for lane in lanes:
        specs, _p = lane_candidates(a, lane, cfg_all)
        if specs:
            m = specs[0].model or specs[0].runtime
            authors[lane] = aliases.get(m, m)
    if "ce" in authors and len(set(authors.values())) == 1:
        print(f"WARNING: all lanes resolve to the same author '{next(iter(set(authors.values())))}'; "
              "the ce lane will self-block on ce_author != author - give ce a different model/runtime")
    return rc


def run_candidates(tid, att, specs, a):
    """Runs the task on each spec as long as the previous one's quota is
    exhausted. Returns (export, rundir) of the last run."""
    budget = task_budget_tokens(tid)
    if budget:
        for s in specs:
            if not s.max_tokens or s.max_tokens > budget:
                s.max_tokens = budget
        log(f"task {tid}: budget_tokens={budget} applied "
            f"(takes precedence over the lane max_tokens if lower)")
    export, rundir = {"stop_reason": "error"}, None
    for i, s in enumerate(specs):
        # '/' in the id -> unintentional subfolder; escaped
        rundir = os.path.join(RUNS, f"{tid.replace('/', '__')}-a{att}" + (f"-fb{i}" if i else ""))
        if os.path.exists(rundir):
            rundir += datetime.now().strftime("-%Y%m%d-%H%M%S")
        log(f"task {tid} attempt {att} -> {spec_label(s)}")
        export = {"stop_reason": "interrupted"}
        try:
            export = run_agent(prompt_for(tid, s.runtime), rundir, s)
        finally:
            log(f"task {tid} finished: stop={export.get('stop_reason')} usage={export.get('usage')}")
        if export.get("stop_reason") not in ("quota", "model_unavailable", "provider_unavailable") or i == len(specs) - 1:
            break
        if task_statut(tid) != "en_cours":
            break
        if export.get("stop_reason") == "quota":
            log(f"quota of {spec_label(s)} exhausted, falling back to {spec_label(specs[i + 1])}")
        elif export.get("stop_reason") == "model_unavailable":
            log(f"model unavailable on {spec_label(s)}, falling back to {spec_label(specs[i + 1])}")
        else:
            log(f"provider unavailable on {spec_label(s)}, falling back to {spec_label(specs[i + 1])}")
    return export, rundir


def main():
    global LANE
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--runtime", help="runtime name (runtimes: in harness.yaml, a builtin, or a binary in PATH); takes precedence over harness.yaml")
    ap.add_argument("--lane")
    ap.add_argument("--model", help="takes precedence over harness.yaml")
    ap.add_argument("--mode", help="approval mode (default: auto-approve for vibe, bypass for devin)")
    ap.add_argument("--time-limit", type=int, help="takes precedence over harness.yaml (default 9000)")
    ap.add_argument("--max-tokens", type=int, help="takes precedence over harness.yaml (default 25000000)")
    ap.add_argument("--check", action="store_true",
                    help="checks the runtime and model of each lane of harness.yaml (or of --lane), without a prompt")
    ap.add_argument("--grace", type=int, default=int(os.environ.get("ACP_GRACE", 30)))
    ap.add_argument("--idle-sleep", type=int, default=int(os.environ.get("ACP_IDLE_SLEEP", 60)))
    ap.add_argument("--max-attempts", type=int, default=int(os.environ.get("ACP_MAX_ATTEMPTS", 2)))
    ap.add_argument("--add-dir", action="append", default=[os.path.expanduser(os.environ.get("ACP_ADD_DIR", "~/src"))])
    ap.add_argument("--once", action="store_true", help="handles one task then exits")
    ap.add_argument("--prompt-file", help="isolated run outside the queue (test); implies --once")
    ap.add_argument("--no-hooks", action="store_true",
                    help="no post-task hooks (mandatory outside the original repo)")
    a = ap.parse_args()
    a.lane_given = bool(a.lane)
    LANE = a.lane or os.environ.get("BK_LANE") or "vibe"
    write_worker_pidfile(LANE)
    atexit.register(remove_worker_pidfile, LANE)
    a.lane = LANE
    if not valid_lane_name(LANE):
        sys.exit(f"error: invalid lane name {LANE!r} (allowed: [A-Za-z0-9_-], "
                 "starting with an alphanumeric, max 40 chars)")
    os.makedirs(os.path.join(RUNS, ".attempts"), exist_ok=True)

    if a.check:
        sys.exit(check(a))

    if a.prompt_file:
        specs, _ = lane_candidates(a, LANE)
        if not specs:
            sys.exit("error: no valid runtime for lane "
                     f"{LANE!r} (check runtimes: in harness.yaml / PATH)")
        spec = specs[0]
        rundir = os.path.join(RUNS, f"adhoc-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{os.getpid()}")
        exp = run_agent(open(a.prompt_file).read(), rundir, spec)
        log(f"isolated run finished: stop={exp['stop_reason']} usage={exp['usage']} -> {rundir}")
        post_hooks(a)
        return

    log(f"start lane={LANE} root={ROOT} (config re-read before every task; "
        f"harness code and {', '.join(PINNED_GLOBAL_KEYS)} pinned)")
    ref_fp = harness_fingerprint(LANE)
    drain = os.path.join(RUNS, f".drain-{LANE}")
    was_paused, last_label = False, None
    while True:
        if os.path.exists(drain):
            remove(drain)
            log("drain requested: stopping between two tasks")
            break
        drift = fingerprint_drift(ref_fp, harness_fingerprint(LANE))
        if drift:
            log(f"STOP: harness changed since this worker started ({', '.join(drift[:10])}"
                + (" ..." if len(drift) > 10 else "")
                + "). Review the change, then restart with usine-acp.sh up")
            sys.exit(4)
        specs, paused = lane_candidates(a, LANE)
        if LANE not in (load_config().get("lanes") or {}):
            # Lane removed from harness.yaml: this worker is a ghost (it
            # would otherwise run on its env's runtime/model, paying).
            # Immediate stop; queue.py lane_active() also blocks its picks.
            log(f"lane '{LANE}' absent from harness.yaml (ghost worker), stopping")
            break
        if paused or not specs:
            if not was_paused:
                log("lane paused (harness.yaml paused: true)" if paused else "no valid runtime for the lane")
            was_paused = True
            time.sleep(a.idle_sleep)
            continue
        if was_paused:
            log("lane resumed")
        was_paused = False
        label = " then ".join(spec_label(s) for s in specs)
        if label != last_label:
            log(f"config: {label}")
            last_label = label
        out = qpy("stop-check").stdout.strip()
        if not out:
            if a.once:
                log("empty lane")
                break
            log(f"empty lane, sleep {a.idle_sleep}s")
            time.sleep(a.idle_sleep)
            continue
        try:
            reason = json.loads(out).get("reason", "")
        except ValueError:
            reason = ""
        if "SAFETY CEILING REACHED" in reason:
            log(f"SAFETY PAUSE: {reason[:300]} (queue.py resume to restart)")
            print(reason, flush=True)   # surface to the operator in the window
            time.sleep(60)
            continue
        m = re.search(r"\[([^\]]+)\]", reason)
        if not m:
            log(f"stop-check unusable: {out[:200]}")
            time.sleep(30)
            continue
        tid = m.group(1)
        free_mb = disk_free_mb()
        if free_mb < DISK_MIN_MB:
            disk_relief()
            free_mb = disk_free_mb()
            if free_mb < DISK_MIN_MB:
                log(f"disk full ({free_mb} MB < {DISK_MIN_MB}), task {tid} deferred")
                time.sleep(a.idle_sleep)
                continue
        # a task id containing '/' broke the attempts
        # file path (FileNotFoundError -> worker crash)
        attempts_file = os.path.join(RUNS, ".attempts", tid.replace("/", "__"))
        try:
            att = int(open(attempts_file).read().strip()) + 1
        except (OSError, ValueError):
            att = 1
        with open(attempts_file, "w") as f:
            f.write(str(att))
        if att > a.max_attempts:
            qpy("block", tid, "--force", "--question",
                f"acp-worker: {a.max_attempts} consecutive runs without done/block, see data/runs/acp/{tid}-a*")
            remove(attempts_file)
            log(f"task {tid}: {a.max_attempts} attempts without a report, block")
            continue
        # claims created during the task = before/after diff
        before = claims_snapshot()
        try:
            export, rundir = run_candidates(tid, att, specs, a)
        except KeyboardInterrupt:
            qpy("requeue", tid, "--resultat", "acp-worker interrupted (SIGINT/SIGTERM), requeue")
            log(f"interrupted, task {tid} requeued")
            claims_link(tid, before)
            post_hooks(a)
            sys.exit(130)
        close_task(tid, export, task_statut(tid), rundir, attempts_file)
        claims_link(tid, before)
        post_hooks(a)
        if export.get("stop_reason") in ("quota", "model_unavailable", "provider_unavailable"):
            log(f"{export.get('stop_reason')} across the whole chain ({label}): stopping the worker to avoid draining the queue")
            sys.exit(3)
        if a.once:
            break
    log("exit")


def on_sigterm(*_):
    raise KeyboardInterrupt


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, on_sigterm)
    main()
