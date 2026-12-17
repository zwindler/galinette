#!/usr/bin/env python3
"""Task queue shared by the agent sessions of this repo.

Source of truth: data/queue.json (do not edit by hand, go through this
CLI). The runtime Stop hook (e.g. .devin/hooks.v1.json on devin) calls `stop-check` when the
agent wants to end its turn: if the queue contains work, the stop is
bloque and the next task is injected as an instruction.

Statuses: a_faire -> en_cours -> fait
                       \\-> bloque (user question) -> a_faire (answer)

Single owner: only one owner session (ancestor /proc of a configured runtime,
PID+starttime in .git/queue-owner.json) consumes the queue; other
sessions get a silent stop-check. See owner/release/steal.
"""

import argparse
import fcntl
import functools
import json
import os
import secrets
import sys
import tempfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from config import check_id, data_envelope, safe_line  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT_REAL = os.path.realpath(ROOT)
QUEUE_PATH = os.path.join(ROOT, "data", "queue.json")
CLAIMS_PATH = os.path.join(ROOT, "data", "claims.json")
LOCK_PATH = QUEUE_PATH + ".lock"
# Worker -> interactive session: every `done`/`block` appends a notice here
# (flocked JSONL). The interactive session's stop-check (no BK_LANE branch)
# drains undelivered notices via a cursor and injects them to the user.
# Config: `worker_notices:` in harness.yaml.
NOTICES_PATH = os.path.join(ROOT, "data", "worker-notices.jsonl")
NOTICES_CURSOR = os.path.join(ROOT, "data", "worker-notices.cursor")
NOTICES_LOCK = os.path.join(ROOT, "data", "worker-notices.lock")
# Queue owner: a single Devin session consumes the tasks.
# Local (non-committed) state stored in .git/; otherwise next to the queue.
GIT_DIR = os.path.join(ROOT, ".git")
OWNER_PATH = (os.path.join(GIT_DIR, "queue-owner.json")
              if os.path.isdir(GIT_DIR) else QUEUE_PATH + ".owner")

STATUTS = ("a_faire", "en_cours", "bloque", "fait")
# Factory task types (cf. harness/methods/usine.md); optional field,
# existing tasks without a type stay consumable.
TASK_TYPES = ("intake", "promptgen", "ideate", "audit",
              "admit", "repro", "ce", "watch", "human-gate", "report",
              "recheck", "")


def extra_types():
    """Custom task types declared by the consumer in harness.yaml
    `extra_types:` (extensibility: they are accepted by `add` and routed via
    `routing.types` or --lane)."""
    try:
        import yaml
        for name in ("harness.yaml", os.path.join("harness", "config.example.yaml")):
            p = os.path.join(ROOT, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as f:
                    return [str(t) for t in ((yaml.safe_load(f) or {}).get("extra_types") or [])]
    except Exception:
        pass
    return []


def known_types():
    return {t for t in TASK_TYPES if t} | set(extra_types())
# Max nb of tasks injected in a row without a user message (anti-loop
# guard of the Stop hook). Reset to zero on every user prompt.
FEED_CAP = 100

# Lanes: distribution of types across parallel workers. A session's
# lane is chosen via the BK_LANE env (default "r1"). Any unmapped type
# falls back to "r1" (backwards compat: mono-worker queue unchanged).
# recheck-* tasks (adversarial re-verifications of kills, mechanical)
# have their dedicated "recheck" lane: a separate worker drains the
# batch without polluting r1 (audits/repros). Routed by id, not by
# type (they are type=audit like legitimate audits).
TYPE_LANE = {"ce": "ce", "intake": "r0", "promptgen": "r0",
             "ideate": "r0"}


# Destination of r1 tasks (audit, repro, report, admit...): optional
# field t["lane"], set by `add --lane` or `route`. "auto" = the first
# free worker of the equivalent-auditors pool takes it; "both" (at add
# or routing time) creates one copy per pool auditor. Default
# destination and pool: `routing` section of harness.yaml.
ROUTING_DEFAULTS = {"default": "auto", "pool": ["r1"]}


@functools.lru_cache(maxsize=1)
def routing():
    try:
        import yaml
        with open(os.path.join(ROOT, "harness.yaml"), encoding="utf-8") as f:
            r = (yaml.safe_load(f) or {}).get("routing") or {}
    except Exception:
        r = {}
    return {**ROUTING_DEFAULTS, **r}


def task_program(t):
    """Task program: the program field, else a program slug from
    program_meta prefixes found in the id (audit-<slug>-*), else
    lookup of the claim reference in the id (repro-<claim>, ...)."""
    p = t.get("program")
    if p:
        return p
    tid = t.get("id") or ""
    for prog in (routing().get("programs") or {}):
        slugs = [prog.split("-", 1)[-1]]
        try:
            from config import load_config, program_meta
            slugs += (program_meta(load_config(), prog).get("prefixes") or [])
        except Exception:
            pass
        for slug in slugs:
            if slug and (f"-{slug}-" in tid or tid.endswith("-" + slug)
                         or tid.startswith("audit-" + slug)):
                return prog
    try:
        with open(os.path.join(ROOT, "data/claims.json"), encoding="utf-8") as f:
            claims = json.load(f)
        cl = claims if isinstance(claims, list) else claims.get("claims", [])
        by_id = {c.get("id"): c for c in cl}
        for prefix in ("repro-", "ce-", "report-", "recheck-", "audit-", "admit-"):
            if tid.startswith(prefix):
                rest = tid[len(prefix):]
                for k, c in by_id.items():
                    if rest == k or rest.startswith(k + "-"):
                        return c.get("program")
    except Exception:
        pass
    return None


def task_lane(t):
    if (t.get("id") or "").startswith("recheck-"):
        return "recheck"
    if t.get("lane"):
        return t["lane"]
    ty = t.get("type") or ""
    r = routing()
    # dedicated lanes (ce, r0...) take priority over per-program routing:
    # a program-scoped CE must NOT go to the auditor lane (invariant model != author)
    if ty in TYPE_LANE:
        return TYPE_LANE[ty]
    # per-program routing before per-type routing: a program-specific
    # lane wins even if the task type maps to another lane
    progs = r.get("programs") or {}
    tp = task_program(t)
    if tp in progs:
        return progs[tp]
    types = r.get("types") or {}
    if ty in types:
        return types[ty]
    return r["default"]


def lane_matches(t, lane):
    """Can the task be handled by a worker of `lane`?"""
    tl = task_lane(t)
    return tl == lane or (tl == "auto" and lane in routing()["pool"])


def lane_has_living_worker(lane):
    """Is an explicit worker (BK_LANE=<lane>) or an owner session of this
    lane alive? (scan /proc, no self-exclusion)."""
    try:
        return foreign_explicit_worker(lane, None)
    except Exception:
        return True  # doubt -> consider the lane alive (fail safe)


def pickable(t, lane):
    """Cross-lane hardening (feedback): a task with an
    explicit non-auto lane can only be taken by another lane if the
    target lane has no living worker (avoids spending mistral quota on
    a task destined for the owner runtime)."""
    if lane_matches(t, lane):
        return True
    tl = task_lane(t)
    if tl == "auto":
        return False  # unmatched auto = lane outside the pool, not for us
    return not lane_has_living_worker(tl)


def valid_dests():
    lanes = set(TYPE_LANE.values()) | {"r1", "recheck", "auto", "both"} | set(routing()["pool"])
    try:  # any lane defined in harness.yaml is a valid destination
        import yaml
        with open(os.path.join(ROOT, "harness.yaml"), encoding="utf-8") as f:
            lanes |= set((yaml.safe_load(f) or {}).get("lanes") or {})
    except Exception:
        pass
    return lanes


def my_lane():
    return os.environ.get("BK_LANE") or "r1"


def lane_active(lane):
    """Is the lane defined in harness.yaml and not paused?

    Anti-ghost-worker guard (incident 2026-12-07: workers launched
    with a BK_LANE since removed from the config kept picking tasks on
    a paid model). queue.py is re-executed at every stop-check: this
    guard therefore also applies to already-running workers, without
    waiting for them to re-read the code."""
    try:
        import yaml
        with open(os.path.join(ROOT, "harness.yaml"), encoding="utf-8") as f:
            lanes = (yaml.safe_load(f) or {}).get("lanes") or {}
    except Exception:
        return True  # unreadable config: fail-open, do not block the factory
    cfg = lanes.get(lane)
    return cfg is not None and not (cfg or {}).get("paused")


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load():
    if not os.path.exists(QUEUE_PATH):
        return {"version": 1, "paused": False, "consecutive_feeds": 0,
                "tasks": []}
    with open(QUEUE_PATH, encoding="utf-8") as f:
        return json.load(f)


def save(db):
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(QUEUE_PATH), suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(db, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, QUEUE_PATH)


class Locked:
    """File lock around a read-modify-write (parallel sessions)."""
    def __enter__(self):
        os.makedirs(os.path.dirname(LOCK_PATH), exist_ok=True)
        self.fd = open(LOCK_PATH, "w")
        fcntl.flock(self.fd, fcntl.LOCK_EX)
        self.db = load()
        return self.db

    def __exit__(self, exc_type, *rest):
        if exc_type is None:
            save(self.db)
        fcntl.flock(self.fd, fcntl.LOCK_UN)
        self.fd.close()
        return False


def find(db, tid, statuts=None):
    for t in db["tasks"]:
        if t["id"] == tid and (statuts is None or t["statut"] in statuts):
            return t
    return None


def new_task_id(db, base):
    """Task id for a newly enqueued task. Returns (tid, None) when free, or
    (None, active_task) when a task with this base id (or a timestamped
    suffix of it) is still active. A closed task with the base id gets a
    timestamped suffix so a re-opened finding can be queued again."""
    active = next((t for t in db["tasks"]
                   if (t["id"] == base or t["id"].startswith(base + "-"))
                   and t.get("statut") in ("a_faire", "en_cours", "bloque")),
                  None)
    if active:
        return None, active
    ids = {t["id"] for t in db["tasks"]}
    if base not in ids:
        return base, None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    cand = f"{base}-{stamp}"
    n = 2
    while cand in ids:
        cand = f"{base}-{stamp}-{n}"
        n += 1
    return cand, None


def next_afaire(db):
    for t in db["tasks"]:
        if t["statut"] == "a_faire":
            return t
    return None


def en_cours(db):
    return [t for t in db["tasks"] if t["statut"] == "en_cours"]


def touch(t):
    t["updated_at"] = now_iso()


def emit_block(reason):
    print(json.dumps({"decision": "block", "reason": reason},
                     ensure_ascii=False))


def notices_cfg():
    """`worker_notices:` section of harness.yaml. Default: all lanes,
    all types, 12 notices max shown per injection."""
    try:
        import yaml
        with open(os.path.join(ROOT, "harness.yaml"), encoding="utf-8") as f:
            c = (yaml.safe_load(f) or {}).get("worker_notices") or {}
    except Exception:
        c = {}
    return {"enabled": c.get("enabled", True),
            "lanes": c.get("lanes") or [],
            "types": c.get("types") or [],
            "max_shown": int(c.get("max_shown", 12))}


def record_notice(kind, t, detail=""):
    """Append a worker notice (done/blocked) if the config allows it."""
    try:
        cfg = notices_cfg()
        if not cfg["enabled"]:
            return
        route = t.get("lane") or task_lane(t)
        # `lane` = the worker that actually consumed the task (BK_LANE);
        # `route` = the routing destination the task was created with
        lane = os.environ.get("BK_LANE") or route
        typ = t.get("type") or ""
        if cfg["lanes"] and lane not in cfg["lanes"]:
            return
        if cfg["types"] and typ not in cfg["types"]:
            return
        n = {"ts": now_iso(), "kind": kind, "lane": lane, "route": route,
             "id": t["id"],
             "titre": (t.get("titre") or "")[:120], "type": typ,
             "detail": (detail or "")[:300]}
        os.makedirs(os.path.dirname(NOTICES_PATH), exist_ok=True)
        fd = open(NOTICES_LOCK, "w")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            with open(NOTICES_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(n, ensure_ascii=False) + "\n")
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            fd.close()
    except Exception:
        pass  # a notice must never break the calling command


def _read_notices():
    if not os.path.exists(NOTICES_PATH):
        return []
    out = []
    with open(NOTICES_PATH, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def drain_notices():
    """Undelivered notices for the interactive session + advance the cursor."""
    cfg = notices_cfg()
    if not cfg["enabled"]:
        return []
    fd = open(NOTICES_LOCK, "w")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        cursor = 0
        if os.path.exists(NOTICES_CURSOR):
            try:
                cursor = int(open(NOTICES_CURSOR).read().strip() or 0)
            except ValueError:
                cursor = 0
        all_n = _read_notices()
        new = all_n[cursor:]
        with open(NOTICES_CURSOR, "w") as f:
            f.write(str(len(all_n)))
        return new
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        fd.close()


def _fmt_notice(n):
    # detail/titre are free text written by workers: safe_line() keeps them
    # inert once notices-watch.sh types them into the interactive window
    hhmm = safe_line(n.get("ts", "")[11:16], 5)
    lane = safe_line(n.get("lane"), 40)
    nid = safe_line(n.get("id"), 120)
    text = n.get("detail") or n.get("titre")
    if n.get("kind") == "bloque":
        return f"[{hhmm}] lane {lane}: BLOCKED {nid} - {safe_line(text, 200)}"
    route = n.get("route")
    rs = f" [route {safe_line(route, 40)}]" if route and route != n.get("lane") else ""
    return (f"[{hhmm}] lane {lane}{rs}: finished {nid} "
            f"({safe_line(n.get('type') or 'task', 40)}) - {safe_line(text, 200)}")


def _emit_pending_notices():
    """Interactive branch of stop-check: inject undelivered worker task
    completions to the user (each once, via the cursor)."""
    try:
        new = drain_notices()
        if not new:
            return
        cfg = notices_cfg()
        shown = new[-cfg["max_shown"]:]
        more = len(new) - len(shown)
        lines = [f"Worker notifications ({len(new)} event(s)):"]
        lines += [_fmt_notice(n) for n in shown]
        if more:
            lines.append(f"... and {more} older one(s) (`queue.py notices --all`)")
        lines.append("Just supervision info; nothing to run here.")
        emit_block("\n".join(lines))
    except Exception:
        pass  # the Stop hook must never crash the interactive session


# --- session owner --------------------------------------------------------

def _proc_stat(pid):
    """(comm, ppid, starttime) from /proc/<pid>/stat, or None."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            data = f.read()
        comm = data[data.index("(") + 1:data.rindex(")")]
        rest = data.rsplit(")", 1)[1].split()
        return comm, int(rest[1]), rest[19]
    except Exception:
        return None


def _runtime_comms():
    """Process names recognized as agent runtimes: basenames of the
    configured runtimes: cmd entries (e.g. devin, vibe-acp -> devin),
    plus acp-worker.py hosts (python). Derived from harness.yaml so the
    ownership detection is not tied to one vendor."""
    names = set()
    try:
        from config import load_config
        for rt in (load_config().get("runtimes") or {}).values():
            if isinstance(rt, dict) and rt.get("cmd"):
                names.add(os.path.basename(str(rt["cmd"][0])).replace("-acp", ""))
        for lane in (load_config().get("lanes") or {}).values():
            if isinstance(lane, dict) and lane.get("runtime"):
                names.add(str(lane["runtime"]))
    except Exception:
        pass
    names.add("devin")  # built-in default
    return names


def _comm_is_runtime(comm, names):
    """comm matches a runtime name, including derived process names:
    a runtime binary may exec e.g. vibe-rs / vibe-app-server (vibe),
    so comm == name or comm.startswith(name + "-") both count."""
    if comm in names:
        return True
    return any(comm.startswith(n + "-") for n in names)


def session_id():
    """Identifies the calling agent session: PID+starttime of the nearest
    ancestor whose process name is a configured runtime (e.g. devin,
    vibe). None if the caller is not under a runtime process (manual use)."""
    pid = os.getpid()
    names = _runtime_comms()
    for _ in range(64):
        st = _proc_stat(pid)
        if st is None:
            return None
        comm, ppid, starttime = st
        if _comm_is_runtime(comm, names):
            return {"pid": pid, "starttime": starttime, "comm": comm}
        if ppid <= 1 or ppid == pid:
            return None
        pid = ppid
    return None


def owner_alive(owner):
    st = _proc_stat(owner.get("pid", -1))
    return st is not None and st[2] == owner.get("starttime")


def read_owners():
    """Ownership records per lane. Migrates the legacy flat format
    ({sid,pid,...}) to the "r1" lane."""
    try:
        with open(OWNER_PATH, encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        return {}
    if not isinstance(d, dict):
        return {}
    if "lanes" in d and isinstance(d["lanes"], dict):
        return d["lanes"]
    if "sid" in d:
        return {"r1": d}
    return {}


def write_owners(lanes):
    lanes = {k: v for k, v in lanes.items() if v}
    if not lanes:
        try:
            os.remove(OWNER_PATH)
        except OSError:
            pass
        return
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(OWNER_PATH),
                               suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump({"lanes": lanes}, f)
    os.replace(tmp, OWNER_PATH)


def read_owner(lane=None):
    return read_owners().get(lane or my_lane())


def write_owner(owner, lane=None):
    owners = read_owners()
    owners[lane or my_lane()] = owner
    write_owners(owners)


def foreign_explicit_worker(lane, sid):
    """Is a LIVING worker from another session running with an explicit
    BK_LANE=<lane> in its environment?

    An interactive session without BK_LANE (default lane) must not
    compete with a factory worker (the legacy launcher exports BK_LANE). We
    detect via /proc/*/environ: the runtime process inherits the env
    of its tmux window. An acp-worker.py (launched by usine-acp.sh with
    BK_LANE=<lane>) also counts: between two tasks it has no living
    runtime process, and an interactive session would pick from its lane.
    """
    if sid is not None and os.environ.get("BK_LANE"):
        return False  # the caller is itself an explicit worker
    # sid=None (lane_has_living_worker/pickable path): we MUST scan,
    # even if the caller has BK_LANE set - otherwise an r0/r1 worker
    # would never see another lane's worker and would pick its tasks
    # cross-lane (a past drift on ce-* tasks routed to another lane).
    needle = f"BK_LANE={lane}".encode()
    # compute once: harness.yaml is re-read on every _runtime_comms call,
    # doing it per /proc entry made each pickable() scan take seconds
    rt_comms = _runtime_comms()
    try:
        for p in os.listdir("/proc"):
            if not p.isdigit():
                continue
            try:
                with open(f"/proc/{p}/comm") as f:
                    comm = f.read().strip()
                if not _comm_is_runtime(comm, rt_comms):
                    if not comm.startswith("python"):
                        continue
                    with open(f"/proc/{p}/cmdline", "rb") as f:
                        if b"acp-worker.py" not in f.read():
                            continue
                if sid is not None and int(p) == sid["pid"]:
                    continue
                # scope to this repo clone: a worker of another galinette
                # instance on the same box must not count (multi-instance)
                try:
                    if os.path.realpath(f"/proc/{p}/cwd") != ROOT_REAL:
                        continue
                except OSError:
                    continue
                with open(f"/proc/{p}/environ", "rb") as f:
                    if needle in f.read():
                        return True
            except (OSError, ValueError):
                continue
    except OSError:
        return False
    return False


def claim_queue(db, sid, lane=None):
    """Consumption verdict of lane `lane` for caller `sid`.

    - sid None (outside any owner session): legacy behavior, always allowed.
    - foreign living lane owner: False (the session never sees that
      lane's work).
    - interactive session (BK_LANE undefined): False if an explicit
      BK_LANE=<lane> worker is alive - the factory keeps control.
    - dead / absent owner: lane takeover; the orphaned en_cours tasks
      OF THIS LANE go back to a_faire (other lanes are untouched).
    """
    if sid is None:
        return True
    lane = lane or my_lane()
    if foreign_explicit_worker(lane, sid):
        return False
    owner = read_owner(lane)
    if owner and owner_alive(owner) and owner.get("sid") != sid_label(sid):
        return False
    stale = owner is not None and not owner_alive(owner)
    if owner is None or stale or owner.get("sid") != sid_label(sid):
        prev = owner.get("sid") if stale else None
        write_owner({"sid": sid_label(sid), "pid": sid["pid"],
                     "starttime": sid["starttime"], "since": now_iso()},
                    lane)
        if prev:  # takeover: requeue the lane's orphaned tasks
            for t in db["tasks"]:
                if t["statut"] == "en_cours" and t.get("owner") == prev \
                        and task_lane(t) == lane:
                    t["statut"] = "a_faire"
                    touch(t)
    return True


def sid_label(sid):
    rt = sid.get("comm") or "agent"
    return f"{rt}:{sid['pid']}:{sid['starttime']}"


def claim_label(sid, lane):
    """Owner of a claimed task: the owner session, or the explicit
    worker (acp-worker, BK_LANE set, outside an owner session)."""
    if sid:
        return sid_label(sid)
    return f"worker:{lane}" if os.environ.get("BK_LANE") else None


def owner_dead(label):
    if not label:
        return False
    if label.startswith("worker:"):
        # worker:<lane> orphan recovery: liveness from the worker's pidfile
        # (data/runs/acp/.worker-<lane>.pid, "pid:starttime")
        lane = label.split(":", 1)[1]
        try:
            with open(os.path.join(ROOT, "data/runs/acp", f".worker-{lane}.pid"),
                      encoding="utf-8") as f:
                pid_s, st = f.read().strip().split(":", 1)
            return not owner_alive({"pid": int(pid_s), "starttime": st})
        except (OSError, ValueError):
            return True  # no pidfile = no living worker
    if ":" not in label:
        return False
    try:
        _, pid_s, st = label.split(":", 2)
        return not owner_alive({"pid": int(pid_s), "starttime": st})
    except ValueError:
        return False


def task_owned_by_other(t, sid):
    """Is the task claimed by another living session?

    The t.owner field is a '<runtime>:<pid>:<starttime>' label: the
    claimant's liveness is verified directly in /proc, independently
    of the global owner file (which only tracks the queue holder).
    """
    owner_id = t.get("owner")
    if not owner_id or sid is None or owner_id == sid_label(sid):
        return False
    try:
        _, pid_s, st = owner_id.split(":", 2)
        return owner_alive({"pid": int(pid_s), "starttime": st})
    except (ValueError, AttributeError):
        return False


# --- commands -------------------------------------------------------------

def cmd_add(a):
    if a.type and a.type not in known_types():
        print(f"warning: custom task type '{a.type}' (not a factory type); route it "
              f"via routing.types in harness.yaml or --lane, else it follows routing.default",
              file=sys.stderr)
    check_id(a.id)
    with Locked() as db:
        if find(db, a.id):
            sys.exit(f"error: id already used: {a.id}")
        prompt = a.prompt
        if a.prompt_file:
            with open(a.prompt_file, encoding="utf-8") as f:
                prompt = f.read().strip()
        if not prompt:
            sys.exit("error: --prompt or --prompt-file required "
                     "(the task must carry its full context)")
        t = {"id": a.id, "titre": a.titre or a.id, "prompt": prompt,
             "criteres": a.criteres or "", "statut": "a_faire",
             "question": None, "reponse": None, "resultat": None,
             "owner": None, "type": a.type or "",
             "created_at": now_iso(), "updated_at": now_iso()}
        if a.budget_tokens is not None:
            if a.budget_tokens <= 0:
                sys.exit("error: --budget-tokens must be > 0")
            t["budget_tokens"] = a.budget_tokens
        if a.lane:
            check_dest(a.lane)
            t["lane"] = a.lane
        if getattr(a, "program", None):
            t["program"] = a.program
        pos = a.position if a.position is not None else len(db["tasks"])
        db["tasks"].insert(pos, t)
        copies = split_both(db, t)
    print(f"task added: {t['id']} (position {pos}){dest_note(t)}")
    for c in copies:
        print(f"task added: {c['id']}{dest_note(c)}")
    # warn when the EFFECTIVE lane (type routing, no --lane given) is not a
    # configured lane: e.g. --type intake routes to r0, --type ce to ce
    lanes = cfg_lanes()
    if lanes:
        for tt in [t] + copies:
            ln = task_lane(tt)
            if ln not in ("auto", "both") and ln not in lanes:
                print(f"warning: {tt['id']} routes to lane '{ln}' (type "
                      f"'{tt.get('type') or '-'}') which is not defined in "
                      f"lanes: it will idle until defined/unpaused - pass "
                      f"--lane to force another lane", file=sys.stderr)


def cfg_lanes():
    """Configured lanes, reading harness.yaml then (fresh clone/CI) the
    shipped config.example.yaml."""
    try:
        import yaml
        for name in ("harness.yaml", os.path.join("harness", "config.example.yaml")):
            p = os.path.join(ROOT, name)
            if os.path.isfile(p):
                with open(p, encoding="utf-8") as f:
                    return (yaml.safe_load(f) or {}).get("lanes") or {}
    except Exception:
        pass
    return {}


def check_dest(dest):
    if dest not in valid_dests():
        sys.exit(f"error: unknown destination '{dest}' "
                 f"(possible: {', '.join(sorted(valid_dests()))})")
    if dest not in ("auto", "both"):
        lanes = cfg_lanes()
        if lanes and dest not in lanes:
            print(f"warning: lane '{dest}' is not defined in harness.yaml "
                  f"lanes: the task will not be picked until it is defined "
                  f"(and not paused)", file=sys.stderr)


def dest_note(t):
    return f" -> {task_lane(t)}" if t.get("lane") else ""


def split_both(db, t):
    """lane=both: the task keeps the pool's 1st auditor, a <id>-<lane>
    copy is inserted right after for each of the others."""
    if t.get("lane") != "both":
        return []
    pool = routing()["pool"]
    t["lane"] = pool[0]
    copies = []
    pos = db["tasks"].index(t)
    for i, lane in enumerate(pool[1:], 1):
        cid = f"{t['id']}-{lane}"
        if find(db, cid):
            sys.exit(f"error: id already used: {cid}")
        c = dict(t, id=cid, lane=lane, created_at=now_iso(), updated_at=now_iso())
        db["tasks"].insert(pos + i, c)
        copies.append(c)
    return copies


def cmd_route(a):
    check_dest(a.dest)
    with Locked() as db:
        t = find(db, a.id, ("a_faire", "bloque"))
        if not t:
            sys.exit(f"error: '{a.id}' not found or not a_faire/bloque "
                     "(an en_cours or done task is not re-routed)")
        t["lane"] = a.dest
        touch(t)
        copies = split_both(db, t)
    print(f"task routed: {t['id']}{dest_note(t)}")
    for c in copies:
        print(f"task added: {c['id']}{dest_note(c)}")


def cmd_list(a):
    db = load()
    tasks = db["tasks"]
    if a.statut:
        tasks = [t for t in tasks if t["statut"] == a.statut]
    if a.type is not None:
        tasks = [t for t in tasks if (t.get("type") or "") == a.type]
    if not tasks:
        print("empty queue")
        return
    flag = " [PAUSED]" if db.get("paused") else ""
    print(f"queue{flag} - consecutive feeds: {db.get('consecutive_feeds', 0)}"
          f"/{FEED_CAP}")
    icons = {"a_faire": " ", "en_cours": ">", "bloque": "?", "fait": "x"}
    for t in tasks:
        extra = ""
        if t["statut"] == "bloque" and t.get("question"):
            extra = f"  Q: {t['question']}"
        if t.get("owner"):
            extra += f"  (owner: {t['owner']})"
        ty = f"<{t['type']}> " if t.get("type") else ""
        if t.get("lane"):
            ty += f"@{t['lane']} "
        print(f"{icons[t['statut']]} [{t['statut']:8}] {t['id']:24} "
              f"{ty}{t['titre']}{extra}")


def cmd_show(a):
    t = find(load(), a.id)
    if not t:
        sys.exit(f"error: unknown task: {a.id}")
    print(json.dumps(t, ensure_ascii=False, indent=2))


# Free fields a worker can set on ITS OWN task via `set` (instrumentation).
# Never id/statut/prompt: those go through done/block/requeue/add.
SETTABLE = ("claims_created", "claims_snapshot")


def cmd_set(a):
    """Sets an instrumentation field on a task (JSON if parseable)."""
    if a.key not in SETTABLE:
        sys.exit(f"error: field '{a.key}' not modifiable (possible: {', '.join(SETTABLE)})")
    try:
        value = json.loads(a.value)
    except ValueError:
        value = a.value
    with Locked() as db:
        t = find(db, a.id)
        if not t:
            sys.exit(f"error: unknown task: {a.id}")
        # No _guard_foreign_task: this field has no effect on the queue;
        # the worker writing it already owns the task (it just handled it).
        t[a.key] = value
        touch(t)
    print(f"task {a.id}: {a.key} = {a.value}")


def _guard_foreign_task(t, a):
    sid = session_id()
    if a.force:
        return
    if task_owned_by_other(t, sid):
        sys.exit(f"error: '{a.id}' is claimed by another session "
                 f"({t['owner']}). Use --force to override.")
    # Lane guard: an explicit worker (BK_LANE set by the legacy launcher) can
    # only mutate tasks of ITS OWN lane - including a never-claimed
    # `a_faire` (r1->r0 theft vector: list + direct done).
    # Sessions without BK_LANE (manual/interactive) stay free.
    bl = os.environ.get("BK_LANE")
    if bl and not lane_matches(t, bl):
        # a task taken cross-lane LEGITIMATELY (pickable
        # verified the target lane had no living worker, and the owner
        # is this worker) can be done'd by this worker - otherwise the
        # work is requeued and redone twice.
        if t.get("owner") == f"worker:{bl}":
            return
        sys.exit(f"error: '{a.id}' belongs to lane "
                 f"'{task_lane(t)}' (your lane: '{bl}'). Wait for the "
                 "Stop hook to inject a task from your lane; never "
                 "assign yourself one from `queue.py list`.")


ADMIT_PROMPT = """A1 admission task: {n} spotted claims await triage.

Rules: usine.md section 4 (A1). For each claim, in order:
1. ceiling_cvss + ceiling_rationale (max CVSS if the claim is 100% true)
2. program profile match (harness.yaml `program_meta.<id>` or
   data/programs/<id>.yaml; wontfix_classes / excluded) ->
   claims.py kill --reason wrong-boundary
3. threat-model & docs check for any claim still admitted:
   harness/methods/threat-model-check.md (SECURITY/docs/AGENTS/Helm/issues,
   capability equivalence test). Fail -> kill wrong-boundary or dominated;
   pass -> record trace (`claims.py attempt <id> --actor ... --action
   threat-model-check --outcome ...`). Do this BEFORE enqueueing repro.
4. dedup: claims.py dupes + upstream_refs + gh search -> kill duplicate
Routing: ceiling >= repro_min_ceiling of the profile (default 7) ->
admitted (lane repro); 4 <= ceiling < threshold -> admitted routing
public-report; wontfix -> kill wrong-boundary; ceiling < 4 -> kill
insufficient-impact (dormant, revive_on chain-partner).
Mutations only via claims.py (admit/kill/set). Claims to triage:
{liste}
When the batch is triaged: queue.py done {tid} --resultat "<summary>"."""


def _admit_prompt_for(spotted, tid):
    """Build the A1 prompt for the current spotted claim list."""
    liste = data_envelope("CLAIM_IDS", "\n".join(f"- {c}" for c in spotted[:80]))
    return ADMIT_PROMPT.format(n=len(spotted), liste=liste, tid=tid)


def _refresh_pending_admit(db, spotted):
    """Keep an existing a_faire admission task's claim list current.

    The direct claims.py hook can run several times in a few seconds while a
    batch of claims is created: refreshing the queued (not yet picked) admit
    task batches them without spawning parallel admission tasks.
    Returns (task, changed) or (None, False)."""
    t = next((x for x in db["tasks"]
              if (x.get("type") or "") == "admit"
              and x.get("statut") == "a_faire"), None)
    if not t:
        return None, False
    tid = t["id"]
    listed = "\n".join(f"- {c}" for c in spotted[:80])
    titre = f"admission A1: {len(spotted)} spotted claims"
    if listed in (t.get("prompt") or "") and t.get("titre") == titre:
        return t, False
    t["titre"] = titre
    t["prompt"] = _admit_prompt_for(spotted, tid)
    t["updated_at"] = now_iso()
    return t, True


def _maybe_enqueue_admit(db, force_lane=None, ignore_audits=False):
    """Audit -> admission handoff: when the last active `audit` ends
    and spotted claims are waiting, enqueues the `admit` task
    (dedup: only one active admit task at a time).
    force_lane: explicit lane set on the task.
    ignore_audits: True for admit-sync (manual catch-up, only blocks
    on an active admit task)."""
    actifs = ("a_faire", "en_cours")
    types = ("admit",) if ignore_audits else ("audit", "admit")
    if any((x.get("type") or "") in types
           and x["statut"] in actifs for x in db["tasks"]):
        return
    try:
        with open(CLAIMS_PATH, encoding="utf-8") as f:
            cdb = json.load(f)
    except OSError:
        return
    spotted = [c["id"] for c in cdb.get("claims", [])
               if c.get("status") == "spotted"]
    if not spotted:
        return
    tid = "admit-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    t = {"id": tid,
         "titre": f"admission A1: {len(spotted)} spotted claims",
         "prompt": _admit_prompt_for(spotted, tid),
         "criteres": "each claim -> admitted|dead|dormant via claims.py",
         "statut": "a_faire", "question": None, "reponse": None,
         "resultat": None, "owner": None, "type": "admit",
         "created_at": now_iso(), "updated_at": now_iso()}
    if force_lane:
        t["lane"] = force_lane
    db["tasks"].insert(0, t)
    print(f"admission task enqueued: {tid} ({len(spotted)} claims)")


def _repro_task_dict(c):
    """Builds the repro-<claim> task for an admitted claim."""
    cid = c["id"]
    payload = (f"Claim: {c.get('claim') or '?'}\n"
               f"Scenario: {c.get('scenario') or '?'}\n"
               f"Component: {c.get('component') or '?'}\n"
               f"Privilege: {c.get('privilege_requis') or '?'}")
    return {"id": f"repro-{cid}",
            "titre": f"repro {cid} (ceil {safe_line(c.get('ceiling_cvss') or '?', 10)})",
            "prompt": REPRO_PROMPT_TEMPLATE.format(
                cid=cid,
                program=safe_line(c.get("program") or "?", 60),
                ceiling=safe_line(c.get("ceiling_cvss") or "?", 10),
                data_block=data_envelope("CLAIM", payload, secrets.token_hex(8))),
            "criteres": "repro executed; measured POSITIVE/NEGATIVE verdict; promote/kill per verdict",
            "statut": "a_faire", "question": None, "reponse": None,
            "resultat": None, "owner": None, "type": "repro",
            "created_at": now_iso(), "updated_at": now_iso()}


def _maybe_enqueue_repros(db):
    """Admission -> repro handoff: when an `admit` task ends,
    materializes one repro-* task per `admitted` claim that does not
    have one yet, inserted at the head sorted by descending ceiling
    (usine.md: the ceiling does not gate, it orders)."""
    try:
        with open(CLAIMS_PATH, encoding="utf-8") as f:
            cdb = json.load(f)
    except OSError:
        return
    existing = {t["id"] for t in db["tasks"]}
    claims = [c for c in cdb.get("claims", [])
              if c.get("status") == "admitted"
              and f"repro-{c['id']}" not in existing]
    if not claims:
        return
    claims.sort(key=lambda c: c.get("ceiling_cvss")
                if isinstance(c.get("ceiling_cvss"), (int, float)) else -1,
                reverse=True)
    db["tasks"][0:0] = [_repro_task_dict(c) for c in claims]
    return len(claims)


def cmd_admit_sync(a):
    """Automatic/catch-up admission: enqueue an admit task if spotted
    claims are waiting and no admit task is active. With --respect-audits
    (claims.py hook), defer while an audit task is active so a sweep's
    claims are batched into one admission task."""
    respect = getattr(a, "respect_audits", False)
    msg = "admit-sync: no spotted claim waiting"
    with Locked() as db:
        try:
            with open(CLAIMS_PATH, encoding="utf-8") as f:
                cdb = json.load(f)
        except OSError:
            sys.exit("claims.json unreadable")
        spotted = [c["id"] for c in cdb.get("claims", [])
                   if c.get("status") == "spotted"]
        active_admit = next(
            (x for x in db["tasks"]
             if (x.get("type") or "") == "admit"
             and x.get("statut") in ("a_faire", "en_cours", "bloque")),
            None)
        audit_active = any(
            (x.get("type") or "") == "audit"
            and x.get("statut") in ("a_faire", "en_cours")
            for x in db["tasks"])
        if not spotted:
            msg = "admit-sync: no spotted claim waiting"
        elif active_admit and active_admit.get("statut") == "a_faire" \
                and not (respect and audit_active):
            t, changed = _refresh_pending_admit(db, spotted)
            if changed:
                msg = (f"admit-sync: pending admission task refreshed: "
                       f"{t['id']} ({len(spotted)} claims)")
            else:
                msg = (f"admit-sync: pending admission task already current: "
                       f"{t['id']} ({len(spotted)} claims)")
        elif active_admit:
            msg = (f"admit-sync: admission task already active: "
                   f"{active_admit['id']}")
        elif respect and audit_active:
            msg = "admit-sync: audit active, deferring admission"
        else:
            progs = routing().get("programs") or {}
            lane = None
            for c in cdb.get("claims", []):
                if c.get("status") == "spotted" and c.get("program") in progs:
                    lane = progs[c["program"]]
                    break
            before = sum(1 for x in db["tasks"] if x.get("type") == "admit")
            _maybe_enqueue_admit(db, force_lane=lane,
                                 ignore_audits=not respect)
            after = sum(1 for x in db["tasks"] if x.get("type") == "admit")
            if after > before:
                msg = (f"admit-sync: admit task enqueued at the head, "
                       f"lane={lane or '(default)'}")
    print(msg)


def cmd_done(a):
    with Locked() as db:
        t = find(db, a.id, ("en_cours", "a_faire", "bloque"))
        if not t:
            sys.exit(f"error: no active task '{a.id}'")
        _guard_foreign_task(t, a)
        t["statut"] = "fait"
        t["resultat"] = a.resultat or ""
        t["owner"] = None
        touch(t)
        if (t.get("type") or "") == "audit":
            _maybe_enqueue_admit(db)
        elif (t.get("type") or "") == "admit":
            n = _maybe_enqueue_repros(db) or 0
            if n:
                print(f"{n} repro tasks enqueued (admission -> repro)")
        record_notice("fait", t, t.get("resultat") or "")
    print(f"task done: {a.id}")


def cmd_block(a):
    with Locked() as db:
        t = find(db, a.id, ("en_cours", "a_faire"))
        if not t:
            sys.exit(f"error: no active task '{a.id}'")
        _guard_foreign_task(t, a)
        t["statut"] = "bloque"
        t["question"] = a.question
        touch(t)
        record_notice("bloque", t, a.question or "")
    print(f"task blocked: {a.id} - question: {a.question}")


def cmd_unblock(a):
    with Locked() as db:
        t = find(db, a.id, ("bloque",))
        if not t:
            sys.exit(f"error: no blocked task '{a.id}'")
        t["statut"] = "a_faire"
        t["reponse"] = a.reponse or ""
        touch(t)
    print(f"task unblocked: {a.id} (answer recorded, back to a_faire)")


def cmd_requeue(a):
    with Locked() as db:
        t = find(db, a.id, ("en_cours", "fait"))
        if not t:
            sys.exit(f"error: no en_cours/fait task '{a.id}'")
        t["statut"] = "a_faire"
        t["owner"] = None
        if a.resultat is not None:
            t["resultat"] = a.resultat
        touch(t)
    print(f"task requeued: {a.id} (back to a_faire)")


def cmd_bump(a):
    with Locked() as db:
        t = find(db, a.id, ("a_faire",))
        if not t:
            sys.exit(f"error: no a_faire task '{a.id}'")
        db["tasks"].remove(t)
        db["tasks"].insert(0, t)
        touch(t)
    print(f"task moved to the head: {a.id}")


def cmd_rm(a):
    with Locked() as db:
        t = find(db, a.id)
        if not t:
            sys.exit(f"error: unknown task: {a.id}")
        db["tasks"].remove(t)
    print(f"task removed: {a.id}")


def cmd_pause(a):
    with Locked() as db:
        db["paused"] = True
    print("queue paused - the Stop hook will let the agent stop")


def cmd_resume(a):
    with Locked() as db:
        db["paused"] = False
        db["consecutive_feeds"] = 0
    print("queue resumed")


def cmd_user_prompt(a):
    # Called by the UserPromptSubmit hook: the user spoke, we reset
    # the anti-loop counter to zero. Silent by construction.
    # Exception: automated pings (e.g. worker notices) are not human
    # interventions - without this filter every ping would reset
    # consecutive_feeds to 0 and the FEED_CAP ceiling would never trigger.
    try:
        raw = sys.stdin.read()
    except OSError:
        raw = ""
    # Watcher/notice pings are not human interventions: they must not
    # reset the anti-loop counter.
    if "Worker notice" in raw or "Worker notifications" in raw:
        return
    with Locked() as db:
        db["consecutive_feeds"] = 0


STOP_FOOTER = (
    "\n\nWhen the task is done: `python3 harness/scripts/queue.py done {id} "
    "--resultat \"<short summary>\"`.\n"
    "If a user decision is indispensable: `python3 "
    "harness/scripts/queue.py block {id} --question \"<the question>\"` (also "
    "mention it in your message) then the next task will be given to you.\n"
    "Do not stop as long as the queue contains work."
)


def cmd_stop_check(a):
    # Stop hook entry point. Output: nothing (stop allowed) or a JSON
    # {"decision":"block","reason":...} on stdout.
    try:
        stdin = sys.stdin.read()
        event = json.loads(stdin) if stdin.strip() else {}
    except json.JSONDecodeError:
        event = {}

    # Agent launched by acp-worker.py: the worker picks, never the
    # agent via its Stop hook (devin acp runs .devin/hooks.v1.json).
    if os.environ.get("BK_NO_FEED"):
        return
    # Session without BK_LANE = interactive/supervision (usine-acp.sh
    # launches its devin without BK_LANE on purpose to keep control of
    # the queue; the AGENTS.md queue-ownership rule): never fed. Without this guard,
    # my_lane() defaults to "r1" and the session steals tasks from the
    # acp workers, marking them en_cours under its name (observed
    # 2026-11-30).
    if not os.environ.get("BK_LANE"):
        # Interactive/supervision session: never fed tasks, but inject
        # undelivered worker completions.
        _emit_pending_notices()
        return
    sid = session_id()
    lane = my_lane()
    if not lane_active(lane):
        # Lane unknown to harness.yaml or paused: this worker must not
        # pick anything anymore (ghost worker or disabled lane) ->
        # silent stop.
        return
    with Locked() as db:
        if db.get("paused"):
            return
        if not claim_queue(db, sid, lane):
            return  # lane held by another living session: stop OK
        feeds = db.get("consecutive_feeds", 0)
        if feeds > FEED_CAP:
            return
        if feeds == FEED_CAP:
            db["consecutive_feeds"] = feeds + 1
            emit_block(
                f"[safety-ceiling] SAFETY CEILING REACHED: {FEED_CAP} tasks "
                "injected in a row without a user message. Tell the user "
                "the queue goes into a safety pause (`queue.py resume` to "
                "restart), then you can stop at the next turn.")
            return

        me = claim_label(sid, lane)
        current = [t for t in en_cours(db) if lane_matches(t, lane) and (
            t.get("owner") == me
            or not t.get("owner") or owner_dead(t.get("owner")))]
        if current:
            t = current[0]
            if t.get("owner") != me:
                t["owner"] = me
                touch(t)
            emit_block(
                f"The task [{t['id']}] {t['titre']} is still en_cours. "
                "If you finished it, mark it `done`; if you are waiting "
                "for a user answer, mark it `block`; otherwise keep "
                "working on it." + STOP_FOOTER.format(id=t["id"]))
            return

        t = next((t for t in db["tasks"]
                  if t["statut"] == "a_faire" and pickable(t, lane)),
                 None)
        if t and task_lane(t) != lane:
            try:
                with open(os.path.join(ROOT, "data/runs/hooks.log"), "a") as f:
                    f.write(f"{now_iso()} CROSS-LANE task={t['id']} "
                            f"target_lane={task_lane(t)} picked_by={lane} "
                            f"(target lane without a living worker)\n")
            except OSError:
                pass
        if not t:
            # Empty lane: release ownership so the next task goes to
            # the first session that asks for one.
            owner = read_owner(lane)
            if owner and sid is not None and \
                    owner.get("sid") == sid_label(sid):
                write_owner(None, lane)
            return
        t["statut"] = "en_cours"
        t["owner"] = me
        touch(t)
        db["consecutive_feeds"] = feeds + 1
        reponse = ""
        if t.get("reponse"):
            reponse = f"\n\nUser answer to your question: {t['reponse']}"
        emit_block(
            f"Task queue active - next task [{t['id']}] "
            f"{t['titre']}\n\n{t['prompt']}"
            + (f"\n\nAcceptance criteria: {t['criteres']}"
               if t.get("criteres") else "")
            + reponse + STOP_FOOTER.format(id=t["id"]))


def cmd_notices(a):
    all_n = _read_notices()
    if a.all:
        sel = all_n
    else:
        cursor = 0
        if os.path.exists(NOTICES_CURSOR):
            try:
                cursor = int(open(NOTICES_CURSOR).read().strip() or 0)
            except ValueError:
                cursor = 0
        sel = all_n[cursor:]
    if not sel:
        print("(no notice)")
        return
    for n in sel:
        print(_fmt_notice(n))


def cmd_notices_feed(a):
    # Used by notices-watch.sh: print formatted notices newer than the given
    # cursor and advance it (under NOTICES_LOCK, shared with drain_notices).
    fd = open(NOTICES_LOCK, "w")
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        cursor = 0
        try:
            cursor = int(open(a.cursor_file).read().strip() or 0)
        except (OSError, ValueError):
            cursor = 0
        all_n = _read_notices()
        new = all_n[cursor:]
        with open(a.cursor_file, "w") as f:
            f.write(str(len(all_n)))
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        fd.close()
    for n in new:
        print(_fmt_notice(n))


def cmd_owner(a):
    sid = session_id()
    owners = read_owners()
    me = sid_label(sid) if sid else "(outside an owner session)"
    if not owners:
        print(f"queue without owner (this session: {me}, lane {my_lane()})")
        return
    for lane, owner in sorted(owners.items()):
        alive = "alive" if owner_alive(owner) else \
            "DEAD (takeover at the next stop-check)"
        is_me = " <= this session" \
            if sid and owner.get("sid") == sid_label(sid) else ""
        print(f"lane {lane}: {owner.get('sid')} pid={owner.get('pid')} "
              f"since={owner.get('since')} [{alive}]{is_me}")


def _can_release(sid, lane):
    """Can the caller release/force ownership? (manual = always)"""
    if sid is None:
        return True
    owner = read_owner(lane)
    return owner is None or owner.get("sid") == sid_label(sid)


def cmd_release(a):
    sid = session_id()
    lane = getattr(a, "lane", None) or my_lane()
    if not _can_release(sid, lane):
        sys.exit("error: the lane belongs to another session "
                 "(`queue.py steal` to force the takeover)")
    with Locked() as db:
        write_owner(None, lane)
        for t in db["tasks"]:
            if t["statut"] == "en_cours" and (task_lane(t) == lane or (
                    lane_matches(t, lane) and t.get("owner") == f"worker:{lane}")):
                t["statut"] = "a_faire"
                t["owner"] = None
                touch(t)
    print(f"ownership of lane {lane} released "
          "(en_cours tasks moved back to a_faire)")


def cmd_steal(a):
    sid = session_id()
    if sid is None:
        sys.exit("error: steal must be run from an agent session (runtime process ancestor not found)")
    lane = getattr(a, "lane", None) or my_lane()
    with Locked() as db:
        prev = read_owner(lane)
        me = sid_label(sid)
        for t in db["tasks"]:
            if t["statut"] == "en_cours" and t.get("owner") != me \
                    and task_lane(t) == lane:
                t["statut"] = "a_faire"
                t["owner"] = None
                touch(t)
        write_owner({"sid": me, "pid": sid["pid"],
                     "starttime": sid["starttime"], "since": now_iso()},
                    lane)
    prev_s = prev["sid"] if prev else "none"
    print(f"ownership of lane {lane} taken (previous: {prev_s}) "
          "- en_cours tasks moved back to a_faire")


# Author tag -> canonical model, from harness.yaml (config.author_canonical:
# author_aliases: + lanes models + runtimes). Used to phrase the CE invariant
# in terms of MODEL, not runtime tag.
def _author_model(tag):
    try:
        from config import load_config, author_canonical
        return author_canonical(tag, load_config())
    except Exception:
        return tag

CE_PROMPT_TEMPLATE = """You are the R2 counter-expert. Your ONLY function is the adversarial
counter-expertise of finding [{fid}]; no new research.

MODEL INVARIANT: the finding was written by author=`{author}` (canonical
model: `{author_model}`). If YOUR model is the same exact model
(`{author_model}`), you CANNOT do the CE; mark the task
`block --question "CE requires a model != {author_model} (author={author})"` instead of
executing it, then take the next task. Tags `autre:<runtime>` are
runtime labels, not models: resolve both sides to their canonical model
(config `author_aliases:` / lane models) and compare THOSE - a CE by a
different model than the author's is compliant.

Folder: `{report}` (README.md, CONTRE-EXPERTISE.md if present, repro/).
Method: `harness/methods/contre-expertise.md` - apply ALL the criteria
AND the section "Mandatory verifications on every pass" (re-read the
code at the refs, deployment reality, upstream duplicate
post-target_commit, repro level required by the program, verification
of the negatives, re-run of the playable repro), including the
domination test (minimal grant vs impact) and the program profile
match the program profile (harness.yaml `program_meta.<program>` or
data/programs/{program}.yaml, loaded via config.program_profile();
wontfix_classes / threat_model to be checked explicitly against the
mechanism). Threat
model: re-verify the pre-repro check on the exact mechanism
(harness/methods/threat-model-check.md; if the claim has no trace, run it).
If the crossed boundary is not recognized by the program, informative, do
not polish.

Emoji verdict: ✅ solid / ⚠️ reserved / ℹ️ informative.
If verdict ℹ️ or grave ⚠️: kill the associated claim in data/claims.json
(`claims.py kill {claim_id} --reason <code> --stage ce`), propose a
wontfix_classes line for the program profile if the class is generic, AND
file the folder away: `findings.py file-away {fid}` (moves
private-reports/{fid} to archive/private/wontfix/, or public-reports/ for
program=public).
If a submission report (hackerone.md/ghsa.md/...) exists in the
folder, fix it AT THE MARGIN per `harness/methods/format-soumission.md`
(numbers, CWE, wording, forbidden internal references) - never the
substance nor README.md.

Expected output: complete (or fixed) `CONTRE-EXPERTISE.md`, verdict,
then `findings.py set {fid} ce_author=<your exact canonical model label,
not the runtime tag - see author_aliases:/lanes in harness.yaml>` and
status per verdict
(`pret` if ✅, `ferme`/informative if ℹ️, `candidat` if ⚠️).
Verdict ⚠️ -> MANDATORY `queue.py r1-add {fid}`: the return-to-author
handoff only exists if the task is enqueued (a candidate left
without an r1-* = dead finding, hole observed 2026-11-01).
Commit as you go; do not push (the worker's git-push.py post-hook pushes)."""


def _claim_id_for(fid):
    """Id of the claim promoted to this finding (claims.json finding_id link),
    falling back to the finding id itself (claims and findings share one
    namespace by convention)."""
    try:
        with open(CLAIMS_PATH, encoding="utf-8") as f:
            db = json.load(f)
        for c in db.get("claims", []):
            if c.get("finding_id") == fid or c.get("id") == fid:
                return c["id"]
    except OSError:
        pass
    return fid


def cmd_ce_add(a):
    """Creates the CE task for a finding moved to contre_expertise.
    The ce_author != author invariant is encoded in the prompt."""
    fpath = os.path.join(ROOT, "data", "export", "findings.json")
    try:
        with open(fpath, encoding="utf-8") as f:
            fdb = json.load(f)
    except OSError:
        sys.exit(f"error: {fpath} unreadable")
    f = next((x for x in fdb.get("findings", []) if x["id"] == a.id), None)
    if not f:
        sys.exit(f"error: unknown finding: {a.id}")
    status = f.get("status")
    if status not in ("candidat", "contre_expertise"):
        print(f"{a.id}: status {status!r} is not awaiting CE - no CE task")
        return
    if status == "candidat" and f.get("ce_author"):
        print(f"{a.id}: ce_author already set ({f['ce_author']}) - no CE task")
        return
    author = f.get("author") or "unknown"
    report = f.get("report_path") or f"private-reports/{a.id}"
    base = f"ce-{a.id}"
    prompt = CE_PROMPT_TEMPLATE.format(
        fid=a.id, author=author, author_model=_author_model(author),
        report=report, program=f.get("program") or "?", claim_id=_claim_id_for(a.id))
    with Locked() as db:
        tid, active = new_task_id(db, base)
        if active:
            if getattr(a, "if_active_ok", False):
                print(f"{a.id}: CE task already active: {active['id']} "
                      f"({active.get('statut')}) - nothing to do")
                return
            sys.exit(f"error: CE task already active: {active['id']} "
                     f"({active.get('statut')})")
        if tid != base:
            print(f"note: previous CE task(s) closed for {a.id}; new id {tid}")
        t = {"id": tid,
             "titre": f"CE {a.id} (author={author})",
             "prompt": prompt,
             "criteres": "verdict + ce_author != author + status updated",
             "statut": "a_faire", "question": None, "reponse": None,
             "resultat": None, "owner": None, "type": "ce",
             "created_at": now_iso(), "updated_at": now_iso()}
        db["tasks"].insert(0, t)
    print(f"CE task added at the head: {tid} (finding author = {author})")


# Submission report file per program. A `pret` finding whose program
# has a submission format must have this file in its folder
# (AGENTS.md: "hackerone.md if H1 scope" is part of the finished work).
# The report-<fid> task (lane r1) produces it; the CE may fix it at
# the margin during its pass.
def report_file(program):
    """Report filename for a program, from harness.yaml program_meta
    (report_file), default report.md. No program names hardcoded here."""
    try:
        from config import load_config, program_meta
        rf = program_meta(load_config(), program).get("report_file")
        if rf:
            return rf
    except Exception:
        pass
    return "report.md"


def report_file_for(program):
    """Submission report file expected for a program, or None."""
    if not program:
        return None
    return report_file(program)


REPORT_PROMPT_TEMPLATE = """You are R1. Finding [{fid}] (program {program},
author={author}) is a candidate entering the CE pipeline. Your ONLY
task: write the submission report `{report}` in the folder `{report_path}`.

FIRST: run `python3 harness/scripts/findings.py show {fid}`. If status is
`ferme` (the CE closed the finding while this task was queued), do NOT
create or modify `{report}`: mark your task done via `queue.py done <task-id>
--resultat "STALE: finding ferme"` and stop.

FORMAT: apply `harness/methods/format-soumission.md` in full
(per-program structure, title, ban on internal references, common
content, transparency) - it is the single source of truth.
Also look at the existing examples in private-reports/*/{report} and
archive/ before writing. Critical points: NEVER a Suggested
Mitigation/Fix section; no internal reference visible to triage
(/root paths, finding ids, internal cross-references); title within
the program's limit (H1 <=150 chars).

CONTENT: everything is in README.md + repro/ of the folder - do not
reinvent the analysis, shape it for submission. CVSS = the finding's
cvss_vector (authoritative). Exact CWE. Steps = the documented,
ordered repro, no real secret nor PII. Line 1 `author:` + line 2
`llm-policy`.

The CE re-reads the folder in parallel and may fix your report AT THE
MARGIN (numbers, CWE, wording) - deliver an already compliant version.
Do not touch README.md nor CONTRE-EXPERTISE.md.

Output: `{report}` created in the folder, then commit (do not push: the worker's git-push.py post-hook pushes)."""


def cmd_report_add(a):
    """Creates the report-<fid> task (lane r1) for a finding whose
    program has a submission format. Idempotent: skips if the task or
    the file already exists. Called in parallel with ce-add at entry
    into contre_expertise - the CE may fix the report at the margin."""
    fpath = os.path.join(ROOT, "data", "export", "findings.json")
    try:
        with open(fpath, encoding="utf-8") as f:
            fdb = json.load(f)
    except OSError:
        sys.exit(f"error: {fpath} unreadable")
    f = next((x for x in fdb.get("findings", []) if x["id"] == a.id), None)
    if not f:
        sys.exit(f"error: unknown finding: {a.id}")
    if f.get("status") == "ferme":
        print(f"{a.id}: finding is ferme - no submission report task")
        return
    program = f.get("program") or ""
    rfile = report_file_for(program)
    if not rfile:
        print(f"{a.id}: program {program} without a submission format - nothing to do")
        return
    report = f.get("report_path") or f"private-reports/{a.id}"
    rdir = os.path.join(ROOT, report)
    if os.path.exists(os.path.join(rdir, rfile)):
        print(f"{a.id}: {rfile} already present - nothing to do")
        return
    base = f"report-{a.id}"
    author = f.get("author") or "unknown"
    prompt = REPORT_PROMPT_TEMPLATE.format(
        fid=a.id, program=program, author=author, report=rfile,
        report_path=report)
    with Locked() as db:
        tid, active = new_task_id(db, base)
        if active:
            print(f"{a.id}: report task already present: {active['id']}")
            return
        if tid != base:
            print(f"note: previous report task(s) closed for {a.id}; new id {tid}")
        t = {"id": tid,
             "titre": f"Report {rfile} {a.id}",
             "prompt": prompt,
             "criteres": f"{rfile} created in {report} + program format",
             "statut": "a_faire", "question": None, "reponse": None,
             "resultat": None, "owner": None, "type": "report",
             "created_at": now_iso(), "updated_at": now_iso()}
        db["tasks"].insert(0, t)
    print(f"report task added at the head: {tid} (lane r1)")


def cmd_sync_finding(a):
    """Auto-close pending ce-/report- tasks of a finding that are obsolete
    given its current state (status, ce_author, existing report file).
    Only a_faire/bloque tasks are closed; an en_cours task belongs to a
    running worker (the report prompt itself checks findings.py status)."""
    fpath = os.path.join(ROOT, "data", "export", "findings.json")
    try:
        with open(fpath, encoding="utf-8") as f:
            fdb = json.load(f)
    except OSError:
        sys.exit(f"error: {fpath} unreadable")
    f = next((x for x in fdb.get("findings", []) if x["id"] == a.id), None)
    if not f:
        sys.exit(f"error: unknown finding: {a.id}")
    status = f.get("status")
    ce_author = f.get("ce_author")
    rfile = report_file_for(f.get("program") or "")
    report = f.get("report_path") or f"private-reports/{a.id}"
    report_exists = bool(rfile) and os.path.exists(
        os.path.join(ROOT, report, rfile))
    closed = []
    with Locked() as db:
        for t in db["tasks"]:
            if t.get("statut") not in ("a_faire", "bloque"):
                continue
            tid = t.get("id") or ""
            is_ce = tid == f"ce-{a.id}" or tid.startswith(f"ce-{a.id}-")
            is_report = (tid == f"report-{a.id}"
                         or tid.startswith(f"report-{a.id}-"))
            reason = None
            if is_ce:
                if status == "ferme":
                    reason = f"finding {a.id} is ferme"
                elif status == "pret" and ce_author:
                    reason = (f"finding {a.id} is pret "
                              f"(ce_author={ce_author})")
                elif status == "candidat" and ce_author:
                    reason = f"finding {a.id} already has ce_author={ce_author}"
                elif status not in ("candidat", "contre_expertise"):
                    reason = f"finding {a.id} status={status!r} is not awaiting CE"
            elif is_report:
                if status == "ferme":
                    reason = f"finding {a.id} is ferme - no submission report"
                elif report_exists:
                    reason = f"{rfile} already present at {report}"
                elif status not in ("candidat", "contre_expertise", "pret"):
                    reason = f"finding {a.id} status={status!r} needs no report"
            if reason:
                t["statut"] = "fait"
                t["owner"] = None
                t["resultat"] = f"auto-closed stale: {reason}"
                touch(t)
                closed.append(tid)
    for tid in closed:
        print(f"stale task closed: {tid}")


# Anti-injection envelope (AGENTS.md fetched-content-is-data rule):
# data_envelope() lives in config.py, shared with the watchers.


REPRO_PROMPT_TEMPLATE = """Repro of claim {cid} (program {program}, ceiling={ceiling}).

Method: minimalist repro exercising the real code path, in the TARGET'S
OWN toolchain first. Preference order: an in-repo test run through the
target's test runner (e.g. `harness/scripts/run-go-test.sh` for Go) >
a disposable local environment (container/cluster built from official
images of the target) > a disposable lab only if the claim's `needs`
requires it. Target-specific hints, when any, come from the program
profile (`program_meta.<program>` in harness.yaml or data/programs/{program}.yaml`,
`repro_hints:`). Local clone of
the target repo at the claim's target_commit revision.

BOUNDS: disposable infra only, no cloud nor shared infra; no upstream
PR; the AGENTS.md clone-allowlist rule for the repo concerned (official clone/allowlist, disposable
execution only). DoS only on a disposable cluster.

If the claim has no threat-model pre-check trace (harness/methods/threat-model-check.md),
run it before reproducing; if the boundary is not recognized or a
documented path already gives the same capability -> kill and stop.

VERDICT: POSITIVE -> promote (README repro + realistic cvss_vector)
THEN `findings.py set <finding_id> status=contre_expertise` (enqueues
the CE by itself - the transition is the mandatory handoff; a
candidate left without a CE = dead finding). MANAGED-INFRA
EXCEPTION: for vendor-managed programs (msrc, cloud-vrp, aws...)
programs (spec-findings-db section PoC 3), an in-package/in-repo
POSITIVE -> `status=candidat` + a live repro task enqueued
(`queue.py add r1-<finding_id> --type audit`, disposable managed
cluster AKS/GKE/EKS) - the CE only steps in after the live evidence on
the real service; NEGATIVE -> honest kill with a measured reason;
doubt/infra required -> block --question. Never oversell a negative.

{data_block}"""


def cmd_repro_add(a):
    """Creates the repro task for an admitted claim (A1 -> repro lane
    routing). Materializes the 'admitted -> repro' transition: without
    this task, the claim stays admitted but is never reproduced (hole
    observed 2026-11-01). Manual use; the normal path is the
    _maybe_enqueue_repros hook at the end of an admit task (or catch-up
    of an admit done outside a task)."""
    try:
        with open(CLAIMS_PATH, encoding="utf-8") as f:
            cdb = json.load(f)
    except OSError:
        sys.exit(f"error: {CLAIMS_PATH} unreadable")
    c = next((x for x in cdb.get("claims", []) if x["id"] == a.id), None)
    if not c:
        sys.exit(f"error: unknown claim: {a.id}")
    if c.get("status") != "admitted":
        sys.exit(f"{a.id}: status={c.get('status')} (repro expects admitted)")
    tid = f"repro-{a.id}"
    with Locked() as db:
        if find(db, tid):
            sys.exit(f"error: repro task already present: {tid}")
        t = _repro_task_dict(c)
        db["tasks"].append(t)
    print(f"repro task added at the tail: {tid} (ceil {c.get('ceiling_cvss') or '?'})")


def cmd_repro_sync(a):
    """One-off catch-up of _maybe_enqueue_repros: for claims admitted
    outside an admit task (manual, import) or before the hook existed.
    Idempotent (dedup on repro-<id>)."""
    with Locked() as db:
        n = _maybe_enqueue_repros(db) or 0
    print(f"{n} repro tasks materialized" if n
          else "nothing to do (all admitted have their repro-*)")


R1_PROMPT_TEMPLATE = """Handling the CE reservations on finding {fid} (R1 return).

The counter-expert returned ⚠️ valid with reservations: the mechanism
holds, but reservations must be addressed before `pret`. Folder:
`{report}` (read CONTRE-EXPERTISE.md: the numbered reservations are
authoritative).

Expected work:
1. Address each reservation: verify the code / the repro / the threat
   model at the raised point; fix README.md (and the repro if it is
   wrong).
2. If a reservation kills the finding (dominating grant, unrecognized
   boundary, overestimated impact): honest kill `findings.py set
   status=ferme final_status=informative` + `claims.py kill {claim_id}
   --reason <code>`.
3. Otherwise: `findings.py set {fid} status=contre_expertise` ONLY if
   the reservations change the substantive conclusion (re-CE); in the
   common case (reservations handled, finding intact or strengthened)
   go straight to `status=pret`. MANAGED-INFRA EXCEPTION (program
   vendor-managed programs (msrc, cloud vrp...) - spec-findings-db
   section PoC 3): never `pret` without live evidence committed on
   the real service in the folder; without it the finding stays
   `candidat` and you enqueue the live repro task instead.
4. Never go `pret` without every reservation having a written answer
   in README.md or CONTRE-EXPERTISE.md."""

 
def cmd_r1_add(a):
    """Creates the R1-return task for a finding whose CE returned ⚠️
    reserved. Materializes the 'CE reserved -> return to author'
    transition: without this task the finding stays candidat with
    reservations never addressed."""
    fpath = os.path.join(ROOT, "data", "export", "findings.json")
    try:
        with open(fpath, encoding="utf-8") as f:
            fdb = json.load(f)
    except OSError:
        sys.exit(f"error: {fpath} unreadable")
    f = next((x for x in fdb.get("findings", []) if x["id"] == a.id), None)
    if not f:
        sys.exit(f"error: unknown finding: {a.id}")
    tid = f"r1-{a.id}"
    prompt = R1_PROMPT_TEMPLATE.format(
        fid=a.id,
        report=f.get("report_path") or f"private-reports/{a.id}",
        claim_id=_claim_id_for(a.id))
    with Locked() as db:
        if find(db, tid):
            sys.exit(f"error: r1 task already present: {tid}")
        t = {"id": tid,
             "titre": f"r1 {a.id}: handle CE reservations",
             "prompt": prompt,
             "criteres": "every CE reservation has a written answer; status=pret|contre_expertise|ferme per substance",
             "statut": "a_faire", "question": None, "reponse": None,
             "resultat": None, "owner": None, "type": "audit",
             "created_at": now_iso(), "updated_at": now_iso()}
        db["tasks"].append(t)
    print(f"r1 task added at the tail: {tid}")


def cmd_status(a):
    db = load()
    counts = {s: 0 for s in STATUTS}
    for t in db["tasks"]:
        counts[t["statut"]] += 1
    paused = "YES" if db.get("paused") else "no"
    owners = read_owners()
    o_s = " ".join(
        f"{l}:{o['sid']}[{'alive' if owner_alive(o) else 'DEAD'}]"
        for l, o in sorted(owners.items())) or "none"
    print(f"pause={paused} feeds={db.get('consecutive_feeds', 0)}/{FEED_CAP} "
          f"owners={o_s} "
          + " ".join(f"{k}={v}" for k, v in counts.items()))
    for t in db["tasks"]:
        if t["statut"] == "bloque" and t.get("question"):
            print(f"  ? [{t['id']}] {t['question']}")


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("add", help="add a task at the end of the queue")
    s.add_argument("id")
    s.add_argument("--titre")
    s.add_argument("--prompt")
    s.add_argument("--prompt-file")
    s.add_argument("--criteres")
    s.add_argument("--position", type=int)
    s.add_argument("--budget-tokens", type=int, dest="budget_tokens",
                   help="token ceiling (cumulative context) for this task; "
                   "the worker applies it as client-side max_tokens (clean "
                   "stop, requeue). Takes precedence over the lane limit if "
                   "lower. budget concept, original implementation; "
                   "turns are not observable on the ACP client side, only "
                   "the token budget is enforceable.")
    s.add_argument("--type",
                   help="factory type (intake|promptgen|audit|admit|repro|ce|watch|human-gate|report|recheck) "
                        "or a custom type from harness.yaml extra_types: (accepted, routed via routing.types/--lane)")
    s.add_argument("--lane", help="destination: configured lanes (harness.yaml), auto "
                   "(first free auditor), both (one copy per auditor); "
                   "default: routing.default of harness.yaml")
    s.add_argument("--program", help="task program (e.g. ghsa): "
                   "stored in t['program'], read by task_program BEFORE "
                   "per-type routing (without this field, "
                   "an audit-cf-* task went to routing.default instead of "
                   "routing.programs)")
    s.set_defaults(f=cmd_add)

    s = sub.add_parser("route", help="change the destination of an a_faire/bloque task")
    s.add_argument("id")
    s.add_argument("dest", help="a configured lane, auto, or both")
    s.set_defaults(f=cmd_route)

    s = sub.add_parser("ce-add", help="create the CE task of a finding")
    s.add_argument("id", help="finding id (findings.json)")
    s.add_argument("--if-active-ok", action="store_true", dest="if_active_ok",
                   help="idempotent hook mode: report an existing active CE "
                        "task without failing (used by findings.py set)")
    s.set_defaults(f=cmd_ce_add)

    s = sub.add_parser("report-add", help="create the submission-report task "
                       "of a finding (lane r1; skip if format absent/file present)")
    s.add_argument("id", help="finding id (findings.json)")
    s.set_defaults(f=cmd_report_add)

    s = sub.add_parser("sync-finding", help="auto-close pending ce-/report- "
                       "tasks of a finding that are obsolete (ferme, ce_author "
                       "set, report already present)")
    s.add_argument("id", help="finding id (findings.json)")
    s.set_defaults(f=cmd_sync_finding)

    s = sub.add_parser("repro-add", help="create the repro task of a claim")
    s.add_argument("id", help="claim id (claims.json)")
    s.set_defaults(f=cmd_repro_add)

    p_admit = sub.add_parser(
        "admit-sync",
        help="automatic/catch-up: enqueue an admit task if spotted claims "
             "are waiting (lane r1 if routed program)")
    p_admit.add_argument(
        "--respect-audits", action="store_true",
        help="defer while an audit task is a_faire/en_cours (batch a sweep "
             "into one admission; used by claims.py after a spotted write)")
    p_admit.set_defaults(f=cmd_admit_sync)
    s = sub.add_parser("repro-sync", help="catch-up: materialize the repro-* "
                       "of all admitted claims without a task (same logic "
                       "as the end-of-admit-task hook)")
    s.set_defaults(f=cmd_repro_sync)

    s = sub.add_parser("r1-add", help="create the R1-return task of a finding (CE reservations)")
    s.add_argument("id", help="finding id (findings.json)")
    s.set_defaults(f=cmd_r1_add)

    s = sub.add_parser("list", help="list the queue")
    s.add_argument("--statut", choices=STATUTS)
    s.add_argument("--type", help="filter on a factory or custom (extra_types:) type")
    s.set_defaults(f=cmd_list)

    s = sub.add_parser("show", help="details of a task")
    s.add_argument("id")
    s.set_defaults(f=cmd_show)

    s = sub.add_parser("set", help="set an instrumentation field on a task "
                       "(claims_created, claims_snapshot; JSON value if parseable)")
    s.add_argument("id")
    s.add_argument("key", choices=SETTABLE)
    s.add_argument("value")
    s.set_defaults(f=cmd_set)

    s = sub.add_parser("done", help="mark as done")
    s.add_argument("id")
    s.add_argument("--resultat")
    s.add_argument("--force", action="store_true",
                   help="override the ownership of another session")
    s.set_defaults(f=cmd_done)

    s = sub.add_parser("block", help="park with a user question")
    s.add_argument("id")
    s.add_argument("--question", required=True)
    s.add_argument("--force", action="store_true",
                   help="override the ownership of another session")
    s.set_defaults(f=cmd_block)

    s = sub.add_parser("requeue", help="put an en_cours/fait task back in the queue")
    s.add_argument("id")
    s.add_argument("--resultat")
    s.set_defaults(f=cmd_requeue)

    s = sub.add_parser("unblock", help="answer and put back in the queue")
    s.add_argument("id")
    s.add_argument("--reponse")
    s.set_defaults(f=cmd_unblock)

    s = sub.add_parser("bump", help="move to the head of the queue")
    s.add_argument("id")
    s.set_defaults(f=cmd_bump)

    s = sub.add_parser("rm", help="remove a task")
    s.add_argument("id")
    s.set_defaults(f=cmd_rm)

    s = sub.add_parser("pause", help="disable the Stop hook injection")
    s.set_defaults(f=cmd_pause)

    s = sub.add_parser("resume", help="resume the queue")
    s.set_defaults(f=cmd_resume)

    s = sub.add_parser("status", help="counters + pending questions")
    s.set_defaults(f=cmd_status)

    s = sub.add_parser("owner", help="who holds the queue")
    s.set_defaults(f=cmd_owner)

    s = sub.add_parser("release", help="release the lane ownership")
    s.add_argument("--lane", help="target lane (default: BK_LANE or r1)")
    s.set_defaults(f=cmd_release)

    s = sub.add_parser("steal", help="forcibly take ownership")
    s.add_argument("--lane", help="target lane (default: BK_LANE or r1)")
    s.set_defaults(f=cmd_steal)

    s = sub.add_parser("stop-check", help=argparse.SUPPRESS)
    s.set_defaults(f=cmd_stop_check)

    s = sub.add_parser("user-prompt", help=argparse.SUPPRESS)
    s.set_defaults(f=cmd_user_prompt)
    s = sub.add_parser("notices", help="show worker notifications (task completions)")
    s.add_argument("--all", action="store_true", help="all notices, not only unread ones")
    s.set_defaults(f=cmd_notices)
    s = sub.add_parser("notices-feed", help=argparse.SUPPRESS)
    s.add_argument("cursor_file")
    s.set_defaults(f=cmd_notices_feed)

    a = p.parse_args()
    a.f(a)


if __name__ == "__main__":
    main()
