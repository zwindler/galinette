# SPEC - autonomous audit harness

Contract of the harness: everything that is **agnostic** (neither repo-specific nor
dependent on the audited code). This folder is the single source of truth: it can
be copied as-is into another context, or synchronized via `git subtree`.

The consuming repo provides: `harness.yaml` (config), `data/` (queue.json,
claims.json, export/findings.json, generated views), the findings reports, and
its own agent rules file (`AGENTS.md` or equivalent, starting point:
`AGENTS.example.md`) which points here and adds local rules (scope, disclosure,
stop conditions).

## Layout

```
<repo>/
  harness.yaml            # repo config (copy of harness/config.example.yaml)
  harness/
    SPEC.md               # this file
    AGENTS.example.md     # rules template for the consumer
    config.example.yaml   # template config (read-only fallback when harness.yaml is absent)
    scripts/              # CLI tooling (queue.py, findings.py, claims.py, acp-worker.py, ...)
      config.py           # loader; ROOT = parent of harness/
      local/              # gitignored personal scripts
    methods/              # work protocols (queue, usine, contre-expertise, repro, watchers...)
      local/              # gitignored personal protocols
    tests/                # unit tests for the harness scripts
  data/
    queue.json            # task queue (never edited by hand)
    claims.json           # claims store (never edited by hand)
    export/findings.json  # findings source of truth (never edited by hand)
    export/               # generated views (kanban.html)
  private-reports/  public-reports/   # audit products (consumer convention)
  notes/                                # audit notes/plans (consumer convention)
```

Strong convention: the scripts find the repo root via
`Path(__file__).parents[2]` (`harness/scripts/x.py` -> root). Any
`data/`, `notes/`, `*-reports/` path is relative to the root: the consumer
reuses the same layout or adapts it.

## Config (`harness.yaml`)

If `harness.yaml` is absent, `config.py` falls back to reading
`harness/config.example.yaml` read-only, so the scripts run on a fresh clone.
Copy it to `harness.yaml` to configure your own instance. Main keys (full
reference in `config.example.yaml`, extension points in `docs/EXTENDING.md`):

- `programs`: map id -> label of disclosure channels (bounty, GHSA, internal
  ticket...). `findings.py` validates `finding.program` against these keys.
- `program_prefixes` / `program_default`: finding-id prefix heuristic for
  import/backfill and fallback program.
- `program_meta`: per-program metadata consumed by `queue.py`, `report-lint.py`
  and `kanban.py` (report file, required sections, lint flags, prefixes, orgs,
  threat model profile).
- `lanes` / `interactive` / `runtimes`: factory workers, TUI window and ACP
  runtime commands/models.
- `routing`, `worker_notices`, `post_hooks`, `disk_relief`: task dispatch,
  notices shown to the interactive session, hook commands, ENOSPC relief.
- `authors` / `author_aliases`: canonical author labels (CE invariant
  `ce_author != author`).
- `sources` / `watchers`: repos/feeds and cron-driven watchers.

## Task queue (`queue.py`)

`data/queue.json` shared between sessions. Semantics:

- `add --titre --prompt --criteres`: a task carries its full context +
  acceptance criteria + bounds ("if in doubt about X -> block"). A vague
  task makes the agent guess. Task types, positions and budgets: see
  `queue.py add --help`.
- `block <id> --question`: parks it waiting for the user; the agent takes
  the next task instead of stopping. `unblock` answer -> `a_faire`.
- `done <id> --resultat`; `bump` priority; global `pause`/`resume`.
- Anti-loop guard: 100 tasks injected in a row without a user message, then
  the queue cuts off (reset on every prompt or `resume`).

## Autonomous loop (runtime seam)

The harness expects from the agent runtime an **end-of-turn hook**: when the
agent ends a turn without a user message, run `queue.py stop-check`; if
the command prints an `a_faire` task, the agent chains it; otherwise it
stops. Symmetric: `queue.py user-prompt` on user submission
(reset of the anti-loop counter).

The Stop hook is implemented by `acp-worker.py` itself (stdin/stdout), so no
runtime-specific hook file is needed. With another runtime: re-implement this
single point (~30 lines), or use the shell equivalent:

```sh
# minimal loop without hooks: extract the task from the JSON envelope
while out=$(python3 harness/scripts/queue.py stop-check) && [ -n "$out" ]; do
  task=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("reason",""))')
  [ -n "$task" ] && echo "$task"   # next task for the agent to execute
done
```

## Worker sandbox

`acp-worker.py` can run each lane's runtime inside bubblewrap
(`sandbox: {kind: bwrap}` globally or per lane, see config.example.yaml). The
worker (queue, hooks, requeue) stays outside; the agent and every command it
runs are inside:

- `$HOME`, `/tmp`, `/run/user/<uid>` are empty tmpfs: no ssh keys, kubeconfig,
  gh/cloud credentials, ssh-agent, tmux server or systemd --user bus.
- docker/podman/containerd sockets are masked (socket access = host root).
- environment = allowlist (locale, PATH, TERM, runtime `key_env`,
  `sandbox.env`), git identity passed as `GIT_AUTHOR_*`/`GIT_COMMITTER_*`.
- repo read-only except `sandbox.repo_rw`; `.git` writable (commits) but
  `.git/config`, `.git/hooks`, `.git/info` and `data/runs/` read-only.
- fail closed: no `bwrap`, unknown kind or a build error blocks the task,
  never an unsandboxed run.

Agents commit but do not push: enabling `post_hooks: [git-push.py]` (default is
`[]` in `config.example.yaml` for local-only instances) pushes from the
worker side and refuses any commit touching a path outside `repo_rw` (git
plumbing can forge such a commit without writing the worktree).
On Ubuntu >= 23.10, unprivileged user namespaces are restricted by AppArmor:
use the distribution `bubblewrap` package (it ships the allowing profile),
else bwrap fails with `setting up uid map: Permission denied`.
`usine-acp.sh check` runs a probe inside each sandbox (visible secrets,
writable harness/git config, secret-like env names) and warns when sandboxed
and unsandboxed lanes are mixed. Limits: the network is shared by default
(the runtime needs its API; abstract unix sockets and localhost services stay
reachable), kernel-level isolation only (no seccomp profile).

The target's own code (tests, builds) gets a stricter, nested sandbox:
`run-go-test.sh` fetches modules with network (`go list`, no target code
runs), then runs `go test -overlay` under bwrap without network, with an
empty environment (no API key), `$HOME` hidden and a read-only filesystem
except the Go build cache (`GALINETTE_GO_SANDBOX=auto|require|off`). Inside
a sandboxed lane this is a nested bwrap: it needs user namespaces WITH
capabilities (the distribution `bubblewrap` package and its AppArmor profile
on Ubuntu). When nested bwrap cannot be built: `require` stops with an error,
never an unconfined run; `auto` detects the outer lane sandbox
(`GALINETTE_SANDBOXED=1`) and runs there with a cleared environment and empty
HOME (the outer sandbox hides host credentials, but network is shared);
`off` is an explicit operator choice. Write the dotnet/jvm equivalents the
same way.

Pinned config: a worker fingerprints `harness/`, `.githooks/`, `AGENTS.md`
and the keys of harness.yaml that decide what it executes (`runtimes`,
`post_hooks`, `sandbox`, `disk_relief`, its lane entry except `paused`,
`model`, `time_limit`, `max_tokens`, `fallback`) at start, and stops
(exit 4) before the next task when any of them changed: review the change,
then `usine-acp.sh up`. The hot keys stay re-read before every task.

## Disclosure guards

galinette is the engine; an instance (queue, claims, findings, reports)
lives in a private repo. Guards against an accidental disclosure:

- `git config galinette.role instance` (default) or `engine`, set by the
  operator on each clone; read by the `pre-push` hook (`.githooks/`).
- instance: the remote must be a private GitHub repo (`gh api`), or vouched
  for with `git config galinette.trustRemote true`; `git-push.py` and
  `usine-acp.sh check` apply the same rule. A repo flipped to public stops
  every push.
- engine: added lines and commit messages are scanned for secrets and for
  the operator's private patterns, and the pushed tree must hold the empty
  consumer skeleton (`check-skeleton.py`). CI runs the same checks.
- private patterns (program names, target ids) are never tracked: listing
  what to hide in a public file discloses it. They live in `.scrub-patterns`
  (gitignored, one ERE per line, `# ` comments) and in the CI secret
  `SCRUB_PATTERNS` (`scrub-patterns.sh private`).
- `report-lint.py` (pre-commit, `--changed`; or `--public` for all) fails
  on a `public-reports/<id>` folder whose finding is not `program: public`.
- Not covered: what the LLM providers retain from the prompts (choose the
  runtimes allowed to see undisclosed findings accordingly), and egress of a
  sandboxed agent (shared network): filter outbound traffic at the VM level
  if needed.

## Lane supervision

`usine-acp.sh up` also starts a detached lane watchdog (`usine-acp.sh
watch`, pidfile `.git/lane-watch.pid`, log `.git/lane-watch.log`; stopped by
`usine-acp.sh down` without lane arguments). Every `LANE_WATCH_INTERVAL`
seconds (default 15), it reconciles the configured lanes:

- a lane is healthy when its `acp-worker.py --lane <lane>` process is alive
  for this repo and its tmux window exists (paused lanes stay present and
  sleep);
- a missing window or dead worker is recreated/respawned in place (`tmux
  new-window`/`respawn-window`) with the normal worker command; a worker
  alive without its window is terminated so the task is requeued and the
  lane is recreated;
- restarts use exponential backoff (5 s -> 300 s) and stop after `5`
  consecutive restarts (`LANE_WATCH_MAX_RESTARTS`); the state resets after
  `300` s healthy (`LANE_WATCH_STABLE_SECONDS`) and an alert is appended to
  `.git/LANE-ALERTE`. `up` clears the alert and restarts the watchdog;
- intentional stops are respected: `drain [lane]` and `down <lane>` create
  `data/runs/acp/.stopped-<lane>`, which makes the watchdog skip the lane;
  `up` clears the marker. `down` without arguments stops the watchdog and
  all lanes. `status` reports watchdog state and stop/drain markers and, for
  each lane, the active task's elapsed time + last line of
  `data/runs/acp/<task>-a<attempt>/activity.log`; idle workers poll the queue
  every `ACP_IDLE_SLEEP` seconds (default 60);
- if the tmux session or interactive window disappeared, the watchdog
  recreates it with the configured interactive command and restarts notices.

## ACP runtime contract

`acp-worker.py` drives one worker per lane by spawning an **ACP-speaking
CLI** (Agent Client Protocol: JSON-RPC over stdio) and sending
`initialize` / `session/new` / `session/prompt`. The runtime is fully
config-driven (`runtimes:` in harness.yaml, see config.example.yaml):

- `cmd`: argv of the CLI. Built-in defaults: `vibe` and `devin`. Any other
  name resolves to a binary of that name in PATH (or `runtimes.<name>.cmd`).
- `mode`: approval mode handed to the runtime (`auto-approve`, `bypass`...).
- `model` / `model_flag`: default model; when `model_flag` is true the
  worker appends `--model <model>` to `cmd`.
- Interactive session (window 0) is a TUI, not an ACP server: set
  `interactive.cmd` when the runtime `cmd` starts an ACP server (e.g.
  `[opencode]` vs `[opencode, acp]`). `usine-acp.sh check` rejects an ACP
  server command and verifies the interactive binary.
- `key_env`: API-key env var the worker fills from `$ACP_TOKEN_FILE` if unset.
- The Stop hook contract above is implemented by the worker itself
  (stdin/stdout), so any ACP runtime works without repo-specific hooks.
- Lanes support `paused`, `window`, `mode`, `time_limit`, `max_tokens`, and
  `fallback` runtime chains. See `harness/methods/usine.md`.

Besides ACP, the harness also works with **plain API calls**: see
`harness/scripts/api-call.py` - single-shot calls to any OpenAI-compatible API, useful for
models exposed only through a plain API, without tool calls.

## Claims (`claims.py`)

`data/claims.json` is the dedup store of hypotheses (never edited by hand;
full spec in `harness/methods/spec-claims-db.md`). Lifecycle:
`spotted -> admitted -> promoted` (linked to a finding), or `kill` to `dead`
(non-revocable reason) or `dormant` (revocable reason with `revive_on`
trigger). Commands include `list`, `show`, `add`, `set`, `admit`, `kill`,
`revive`, `promote`, `attempt`, `coverage-add`, `coverage`, `dupes`, `cvss`,
`stats`, `validate`.

## Findings (`findings.py`)

Source of truth: `data/export/findings.json`. Rules:

- Never edit by hand: everything goes through the CLI (`add`, `set`, `rm`,
  `submit`, `export`). The CLI validates every write (unknown field, invalid
  enum, CVSS recomputed from `cvss_vector`, FK submissions).
- State machine: `candidat -> contre_expertise -> pret -> envoye -> triage ->
  fixe|ferme|hold`. `final_status` values:
  `accepted/duplicate/wontfix/informative/spam/withdrawn/fixed/bounty`.
- `repro_kind`: `code` (unit test) or `e2e`.
- Export: `findings.py export` rewrites findings.json; `kanban.py` (chained by
  the consuming repo's pre-commit hook) regenerates data/export/kanban.html.
  Those are the only generated views.

## Report discipline

Per finding, a folder `private-reports/<id>/` (or `public-reports/`):

- `README.md`: summary, mechanism, conditions, impact, key files, repro.
- `CONTRE-EXPERTISE.md`: mandatory before `pret`. Includes the
  domination test (does the minimal grant already cover the impact?) and the
  emoji verdict: ✅ solid / ⚠️ reserved / ℹ️ informative.
- Publication draft: `ghsa.md`, `issue.md`, `hackerone.md` or internal
  ticket format depending on the channel. First line: `llm-policy` tag.
  Transparency note at the end of the document (exact format: repo
  contract, e.g. `methods/format-soumission.md`).
- `repro/`: playable test. Prefer unit tests in the audited project's
  language (`run-go-test.sh` for Go; write the dotnet/jvm equivalent
  as needed).

`report-lint.py <id>` checks a draft before submission (signature characters,
internal references, program sections, CVSS vector).

## Re-audit (delta)

`harness/scripts/reaudit.py` + task type `reaudit`: re-test an already-covered
target on the coverage->HEAD delta only. Protocol and baseline resolution:
`harness/methods/reaudit.md`.

## Repro

`harness/scripts/run-go-test.sh <pkg-upstream> <test-file> <TestName>`:
copies the test into the upstream package, `go test -run`, cleans up.
Reusable principle: the repro lives in the audit repo, runs in the target
code, leaves no upstream trace.

## Watchers, stats and feedback

- `watch-ghsa.py`, `watch-k8s-cve.py`, `watch-chains.py`: cron-driven watchers
  (docs: `harness/methods/watch-*.md`, config: `sources:`/`watchers:`).
- `live-verdict-sync.py`: sync live-repro verdicts into findings/claims
  (`harness/methods/live-verdict.md`).
- `task-stats.py`, `usage-stats.py`: activity/usage reports
  (`harness/methods/task-stats.md`, `usage-stats.md`).
- `feedback.py`: append-only harness friction log; the user resolves entries.

## Ground rules (recommended, the consuming repo can harden)

- Commit as you go; when `post_hooks: [git-push.py]` is enabled, pushing is the
  worker's job, sandboxed agents have no push credentials. Local-only instances
  can leave `post_hooks: []`.
- No public PR/disclosure for a private report before approval.
- No real secrets in the reports.
- Destructive/DoS tests only on throwaway infra with a timeout.
- Produced files: no em-dash, en-dash, ellipsis, arrow, <=, >=, multiplication
  sign; accents ok.

## Applicability by context (OSS bounty vs closed-source)

The shipped `methods/` playbooks were built on audits of public open-source
projects with disclosure programs (bug bounty, GHSA). In a closed-source
internal context:

| Document | OSS | Closed-source |
|---|---|---|
| `contre-expertise.md` | yes | yes, except: criterion 1 (program scope) -> business scope; criterion 6 (non-public duplicates) -> internal tickets; `threat-model-check.md` docs/threat model -> internal spec |
| `backlog-triage.md` | yes | partial: the score formula (risque_doublon, risque_wontfix, disc_*) is bounty-calibrated; internally, prioritize by direct exploitability impact |
| `spec-findings-db.md`, `spec-kanban-json.md` | yes | yes (the schema is generic; `program`, `submission`, `bounty` reconfigure via `harness.yaml` - e.g. `program: internal-<app>`) |
| `repro-playbook.md`, `queue.md`, `usine.md` | yes | yes, as-is |

The threat model also changes in nature: in closed-source, business-logic
bugs (cross-tenant, rule bypass) dominate over the public infra
boundaries.
