# Extending galinette

Galinette ships a minimal core; everything specific to your operation (extra
scripts, task types, runtimes, programs, watchers) is meant to be layered on
top WITHOUT modifying the tracked harness files. This page collects the
extension points. Rule of thumb: **tracked files stay generic, your specifics
live in gitignored or consumer-local places.**

## 1. Personal scripts: `harness/scripts/local/`

Put any personal script in `harness/scripts/local/` (gitignored). CI only
compiles `harness/scripts/*.py` (top level) and only scrubs **tracked** files,
so local scripts never break the gates. Call them by path:

```bash
python3 harness/scripts/local/my-scan.py --target org/repo
```

`post_hooks` (see below) resolve hook names in `harness/scripts/` first, then
`harness/scripts/local/`, so a personal hook never needs to touch the tracked
tree.

## 2. Custom task types

Factory types are fixed (`intake`, `audit`, `admit`, `repro`, `ce`, `watch`,
`report`, `recheck`, ...). Add your own in `harness.yaml`:

```yaml
extra_types: [my-scan]
routing:
  types: {my-scan: r1}   # optional lane for the custom type
```

Then `queue.py add job-1 --type my-scan --prompt "..."` works (unknown types
are accepted with a warning if not declared/routed). `queue.py list --type
my-scan` filters on them. Tasks of custom types follow the same lifecycle
(a_faire -> en_cours -> fait/bloque) and the same worker notices.

## 3. Custom runtimes

Any ACP-compatible CLI works. Register it in `harness.yaml`:

```yaml
runtimes:
  mycli:
    cmd: [mycli, acp]        # resolved on PATH when bare
    model: ""               # default model for lanes using this runtime
    model_flag: true         # pass --model <model> on the CLI
    key_env: MY_API_KEY     # env var holding the API key, if any
    mode: auto-approve
```

An unknown runtime name falls back to a binary of the same name on PATH. Use
`usine-acp.sh check` to probe: it spawns the runtime, does a real
initialize + session/new, prints the resolved model, and on mismatch lists
the models the runtime accepts. `check` also validates the interactive
window 0 command: the interactive session is a TUI, not the ACP server, so
set `interactive.cmd` (e.g. `[opencode]` while `runtimes.opencode.cmd` is
`[opencode, acp]`). `--model` is only appended when the runtime has
`model_flag: true`.

Using the built-in `opencode` adapter: authenticate once (`opencode auth login`),
list configured accounts with `opencode auth list` and exact provider/model IDs
with `opencode models`, then enable the commented `opencode` runtime/lane/
interactive snippets in `harness/config.example.yaml` (`cmd: [opencode, acp]`,
`model_flag: false`, `interactive.cmd: [opencode]`).

## 4. Custom programs (disclosure channels)

```yaml
programs:
  ghsa: "GitHub Security Advisory"
  internal: "Internal ticket"
program_prefixes: {app: internal}   # finding-id prefix -> program heuristic
program_default: ghsa
program_meta:
  ghsa:
    label: "GitHub Security Advisory"
    report_file: ghsa.md          # expected report file in private-reports/<id>/
    sections: [Summary, Steps to reproduce, Impact]   # required by report-lint
```

`findings.py add <id> --program <key>` validates against `programs:`;
`report-lint.py <id>` enforces the program's `sections` and `report_file`.
Program profiles under `data/programs/<id>.yaml` use the mapping form shown
in `data/programs/ghsa.yaml` and `data/programs/hackerone.example.yaml`;
validate both them and `program_meta` with `python3 harness/scripts/programs.py validate`.

### Configure a target audit

1. Copy and adapt a program profile in `data/programs/<program-id>.yaml`, then
   run `python3 harness/scripts/programs.py validate`.
2. Add the program, its metadata and the local target clone to `harness.yaml`
   (full template and intake prompt: [first-audit.md](../harness/methods/first-audit.md)):

```yaml
programs:
  h1-example: "HackerOne example"
sources:
  repos:
    "org/repo": "/abs/path/to/org-repo"
program_meta:
  h1-example:
    report_file: hackerone.md
    sections: [Affected Component, Weakness, CVSS v3.1 - HackerOne UI, Title, Description, Impact]
    title_limit: 150
    cwe_check: true
    zip_required: true
```

3. Copy the intake prompt from `harness/methods/first-audit.md` into a file and
   enqueue it on the `r0` lane (pipeline contract: [usine.md](../harness/methods/usine.md)):

```bash
python3 harness/scripts/queue.py add intake-org-repo \
  --type intake --program h1-example --lane r0 \
  --titre "Intake org/repo" --prompt-file /tmp/intake-prompt.md
```

`intake` produces spotted claims, coverage records and `audit-*` tasks;
admission and repro tasks are enqueued by `queue.py` as the pipeline advances.

## 5. Lanes, fallbacks, notices, disk relief

- Lanes: `paused`, `window`, `mode`, `time_limit`, `max_tokens`, and
  `fallback: [{runtime: ..., model: ...}]` chains tried when the main runtime
  is missing or its quota is exhausted.
- `worker_notices:` filters which worker completions are surfaced to the
  interactive session (`lanes:`, `types:`, `max_shown:`).
- `disk_relief:` controls automatic ENOSPC relief in workers
  (`go_clean_cache`, `runs_max_age_days`; `docker_prune` defaults to OFF).
- `authors:` / `author_aliases:` map runtime model tags to canonical author
  labels; keep the `ce` lane on a different author than the audit lanes
  (`ce_author != author` invariant, enforced in CE prompts and warned about by
  `usine-acp.sh check`).

## 6. Watchers and cron jobs

Galinette ships ready-made watchers (config in `harness.yaml` under
`watchers:`, clone resolution under `sources:`; docs in
`harness/methods/watch-*.md`): `watch-ghsa.py` (new GitHub advisories on your
repos -> postmortem / dormant-claim requalification tasks), `watch-k8s-cve.py`
(official kubernetes CVE feed -> postmortem tasks only), `watch-chains.py`
(chainability analysis of all claims -> candidate chains + verify tasks),
`reaudit.py` (delta re-audit of a moved target), `task-stats.py` (run
statistics), `live-verdict-sync.py` (applies `LIVE-VERDICT.md` verdicts from live
repros). Run them from cron, e.g.:

```cron
41 5 * * * cd /path/to/repo && python3 harness/scripts/watch-ghsa.py >> /tmp/watch-ghsa.log 2>&1
47 5 * * * cd /path/to/repo && python3 harness/scripts/watch-chains.py >> /tmp/watch-chains.log 2>&1
```

Or write your own watcher as a personal script (section 1) that enqueues `watch` tasks:

```bash
# crontab -e
*/30 * * * * cd /path/to/repo && python3 harness/scripts/local/my-watcher.py
```

```python
# harness/scripts/local/my-watcher.py
subprocess.run(["python3", "harness/scripts/queue.py", "add", f"watch-{slug}",
                "--type", "watch", "--prompt", "..."], cwd=ROOT, check=True)
```

The worker picks the task up like any other; results land in the queue/kanban.

## 7. Privacy and the CI gates

- Secrets/credentials never go in the repo: use env vars or a token file
  (`*token*.json`, `.env`, `*.key`, ... are gitignored) and reference them via
  `key_env:` / `ACP_TOKEN_FILE`.
- The pre-publish scrub (`.github/workflows/ci.yml`) scans secrets on the whole
  tree + history, and internal-id patterns only on tracked harness sources
  (consumer state under `data/`, `private-reports/`, ... is excluded). A
  private working instance therefore passes CI as-is, and `local/` scripts
  are never scanned.
- `harness.yaml` and `AGENTS.md` are gitignored; force-add them only if you
  really want to share them (`git add -f harness.yaml AGENTS.md`).

## 8. End-to-end mini example

```yaml
# harness.yaml
extra_types: [port-scan]
routing: {types: {port-scan: r1}}
post_hooks: [my-hook.py]     # resolved in harness/scripts/local/
```
```bash
mkdir -p harness/scripts/local
cat > harness/scripts/local/port-scan.py <<'EOF'
#!/usr/bin/env python3
# personal sweep: enqueue one watch task per target
import subprocess, sys
ROOT = sys.argv[1] if len(sys.argv) > 1 else "."
for slug in ["org/repo"]:
    subprocess.run(["python3", "harness/scripts/queue.py", "add", f"ps-{slug.replace('/', '-')}",
                    "--type", "port-scan", "--prompt", f"scan {slug}"], cwd=ROOT, check=True)
EOF
python3 harness/scripts/local/port-scan.py .
python3 harness/scripts/queue.py status
```

## 9. External disposable e2e runner (optional pattern)

When a worker needs a real Kubernetes cluster (kind/k3s, controllers, webhooks), do **not** unmask
`/run/docker.sock` or `/run/containerd/containerd.sock` in the worker sandbox: Docker socket access
is root-equivalent on the host and defeats `bwrap`. Delegate cluster e2e to a separate disposable
runner instead (a VM or unprivileged LXD container with Docker + kind + kubectl, no host mounts and
no host secrets). Give sandboxed lanes only a dedicated SSH key/config for that runner, mounted
read-only through `ro_paths`, and wrap `ssh -F <dedicated-config> <runner> "$@"` in a gitignored
helper under `harness/scripts/local/`. Run one cluster per task with memory/CPU limits, a short
TTL and mandatory cleanup (`kind delete cluster`), and recreate the runner rather than giving it
credentials to anything else. In an unprivileged nested LXD container, kind needs a kubelet feature
gate (`KubeletInUserNamespace=true` in the kind config) because kubelet cannot access `/dev/kmsg`
or `/proc/self/oom_score_adj`. A pre-provisioned throwaway cluster with a scoped kubeconfig is a
lighter alternative when the e2e does not need cluster-scoped installs (CRDs/RBAC).
