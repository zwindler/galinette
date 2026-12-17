#!/usr/bin/env python3
"""git-push.py - post-task hook: push the agents' commits from outside the
sandbox (sandboxed lanes have no push credentials).

Enable it in harness.yaml: `post_hooks: [git-push.py]`. acp-worker.py runs it
after every task, outside the sandbox, with the operator's credentials.

Guard: the push is refused when the commits ahead of the upstream touch a
path outside the sandbox writable dirs (`sandbox.repo_rw` / per-lane
`lanes.<l>.sandbox.repo_rw`, default data/, notes/, private-reports/,
public-reports/, archive/, scratch/). The sandbox
mounts harness/, harness.yaml, AGENTS.md read-only, but .git is writable so
agents can commit: git plumbing can still forge a commit changing harness/
without touching the worktree. Such a commit stays local, refused here,
and is reported in data/runs/acp/hooks.log for the operator to inspect.

Second guard: an instance holds undisclosed findings, so the push is refused
unless the remote is a private GitHub repo (checked with `gh api`), or the
operator vouched for it with `git config galinette.trustRemote true`.

Usage: git-push.py [--dry-run]
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from config import load_config, push_allowed, repo_root  # noqa: E402

ROOT = repo_root()
DEFAULT_RW = ["data", "notes", "private-reports", "public-reports", "archive", "scratch"]


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)


def lane_sandbox(cfg, lane):
    glob = cfg.get("sandbox") or {}
    sb = dict({"kind": glob} if isinstance(glob, str) else glob)
    lane_sb = ((cfg.get("lanes") or {}).get(lane) or {}).get("sandbox")
    if isinstance(lane_sb, str):
        lane_sb = {"kind": lane_sb}
    if isinstance(lane_sb, dict):
        sb.update(lane_sb)
    return sb


def allowed_dirs(cfg):
    """Union of the effective repo_rw of every lane (a lane sandbox can
    override the global repo_rw; git-push runs after all lanes)."""
    lanes = list((cfg.get("lanes") or {}).keys())
    dirs = set()
    for lane in (lanes or [None]):
        sb = lane_sandbox(cfg, lane)
        rw = sb.get("repo_rw") if isinstance(sb, dict) else None
        dirs.update(str(d).strip("/") for d in (DEFAULT_RW if rw is None else rw))
    return sorted(dirs)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--dry-run", action="store_true", help="check only, no push")
    a = ap.parse_args()

    up = git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
    if up.returncode != 0:
        print("git-push: current branch has no upstream, nothing pushed")
        return 0
    upstream = up.stdout.strip()
    ahead = git("rev-list", "--count", f"{upstream}..HEAD").stdout.strip()
    if ahead in ("", "0"):
        return 0
    # every path changed by any commit ahead, merges included (-m: a merge
    # would otherwise hide its changes), plus the net tree diff
    log = git("log", "-m", "--format=", "--name-only", "--no-renames", f"{upstream}..HEAD")
    net = git("diff", "--name-only", "--no-renames", upstream, "HEAD")
    if log.returncode != 0 or net.returncode != 0:
        print(f"git-push: cannot list changed paths: {(log.stderr + net.stderr).strip()[:200]}",
              file=sys.stderr)
        return 1
    paths = sorted({p for p in (log.stdout + net.stdout).splitlines() if p.strip()})
    allowed = allowed_dirs(load_config())
    outside = [p for p in paths if not any(p == d or p.startswith(d + "/") for d in allowed)]
    if outside:
        print(f"git-push: REFUSED, {ahead} commit(s) ahead of {upstream} touch paths outside "
              f"{', '.join(d + '/' for d in allowed)}: {', '.join(outside[:20])}"
              + (" ..." if len(outside) > 20 else "")
              + ". Inspect with `git log -p " + upstream + "..HEAD` before pushing by hand.")
        return 2
    branch = git("symbolic-ref", "--short", "HEAD").stdout.strip()
    remote = git("config", f"branch.{branch}.remote").stdout.strip() or "origin"
    ok, why = push_allowed(ROOT, remote)
    if not ok:
        print(f"git-push: REFUSED, {why}")
        return 2
    if a.dry_run:
        print(f"git-push: would push {ahead} commit(s) to {upstream} ({why})")
        return 0
    r = git("push")
    if r.returncode != 0:
        print(f"git-push: push failed: {r.stderr.strip()[:300]}", file=sys.stderr)
        return 1
    print(f"git-push: {ahead} commit(s) pushed to {upstream}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
