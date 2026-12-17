# galinette

Bug hunting factory focused on OSS vulns: a minimal, runtime-agnostic harness that turns raw audit
leads into deduplicated, reproduced, report-ready findings.

<img width="2048" height="1006" alt="galinette_logo" src="https://github.com/user-attachments/assets/dd5db866-2c8f-4b32-934d-be7c989141dd" />

- **Minimal**: only what runs the factory: a low-tech system for queueing tasks between lanes (tmux, hooks)
- **Runtime-agnostic**: core runs on ACP (any ACP-compatible runtime: vibe, devin, opencode...).
  One-off model calls go through plain API scripts. No vendor lock-in beyond the standards
  (ACP + OpenAI-compatible API).
- **Guarded, not safe by construction**: never submits reports by itself, ships guards against
  obvious disclosure/secret leaks, and can sandbox workers. But an autonomous agentic bug-hunting
  factory is dangerous by design: read [Security risks](#security-risks-read-this-first) before running it.

## Security risks: read this first

**Running an autonomous agentic bug-hunting factory is dangerous by design.** Galinette gives LLM
agents shell/tool access, auto-approves their actions and loops them over untrusted code, web
content and private findings; its safeguards reduce accidents but are not a security boundary. Run
it only on a **dedicated, disposable VM** with isolated egress and no production credentials, and
assume the host can be compromised by a prompt-injected or misbehaving agent.

Before enabling any lane, read [docs/SAFEGUARDS.md](docs/SAFEGUARDS.md): threat model, implemented
safeguards, exact limits and residual-risk register (queue/ACP RCE, sandbox/network gaps, secrets
and provider exposure, best-effort disclosure guards, supply chain, and operator responsibility).

## Quickstart

Clone it:

```bash
git clone <this repo> && cd galinette
```

Copy the templates and configure the local hooks:

```bash
cp harness/config.example.yaml harness.yaml
cp harness/AGENTS.example.md AGENTS.md
git config core.hooksPath .githooks
git config galinette.role instance   # or `engine` on a clone of galinette itself
```

`harness.yaml` configures programs, lanes, runtimes and models. The example defines paused `r0`/`r1`/`ce` lanes and keeps `post_hooks: []` for local-only use; adapt it (inline comments cover `opencode`, push hooks and target profiles) and unpause the lanes you need. `AGENTS.md` holds the basic rules.

Install the ACP runtime(s) for those lanes, provide their API key, then validate and start:

```bash
python3 harness/scripts/migrate.py --dry-run
harness/scripts/usine-acp.sh check
harness/scripts/usine-acp.sh up
```

`up` starts the tmux session and a lane watchdog (see `harness/SPEC.md` for supervision details). Window 0 is the interactive agent; the other windows are the lane workers:

<img width="1166" height="822" alt="tmux" src="https://github.com/user-attachments/assets/084834e5-9aff-47c2-9e05-62459005c7e7" />

Check status or queue a task manually:

```bash
harness/scripts/usine-acp.sh status
python3 harness/scripts/queue.py add audit-x --titre "Audit X" --prompt "..." --lane r1
```

Tasks are picked up within the 60s idle poll and `status` shows active progress (details and startup troubleshooting in [FAQ.md](FAQ.md)). For target setup, intake prompts and custom runtimes, see [docs/EXTENDING.md](docs/EXTENDING.md) and [harness/methods/first-audit.md](harness/methods/first-audit.md).

## Requirements

Requires: Linux (the worker supervision reads `/proc`), python3 (+ pyyaml), tmux, and an
ACP-compatible runtime CLI for the lanes you enable. One-off model calls
work with any OpenAI-compatible endpoint via `harness/scripts/api-call.py` (env API keys).

Local checks: run `harness/scripts/ci-local.sh` on a private working instance. The raw
CI scrubs in `.github/workflows/ci.yml` target the publishable tree and will flag
legitimate consumer evidence (paths, canaries, provider names) on a live instance;
`ci-local.sh` runs the same functional smoke plus instance-mode scrubs.

## Layout

```
harness/
  SPEC.md contract of the harness (queue/claims/findings/reporting)
  AGENTS.example.md rules template -> copy to AGENTS.md (gitignored)
  config.example.yaml template config -> copy to harness.yaml (gitignored)
  scripts/ queue.py, acp-worker.py, usine-acp.sh, findings.py, claims.py,
                        kanban.py, report-lint.py, feedback.py, config.py, programs.py, migrate.py,...
  methods/ best-of playbooks (queue, usine, contre-expertise, repro, soumission...)
  tests/ unit tests for the harness scripts
data/ state (queue.json, claims.json, export/findings.json, harness-feedback.json),
                        each with a "version" field managed by scripts/migrate.py;
      programs/ target profiles (data/programs/<id>.yaml; examples ghsa.yaml,
                        hackerone.example.yaml)
.github/workflows/ pre-publish scrub + smoke test
```

`harness.yaml` and `AGENTS.md` are gitignored (consumer-local). If you want to
share or commit your config/rules (e.g. as a test deliverable), force-add them:
`git add -f harness.yaml AGENTS.md`.

## Extending with personal scripts

- Put personal scripts in `harness/scripts/local/` (gitignored): CI compiles and
  scrubs only tracked top-level files, so local scripts never break the gates.
  Call them by path, e.g. `python3 harness/scripts/local/my-scan.py`.
- Enqueue custom task types with `queue.py add <id> --type my-type ...`: declare
  them in `harness.yaml` (`extra_types: [my-type]`) and route them via
  `routing.types` (or `--lane`). Unknown types are accepted with a warning.

## Concepts in 60 seconds

- **queue** (`data/queue.json`, CLI `queue.py`): the shared task file. One owner session consumes it.
- **claims** (`data/claims.json`, CLI `claims.py`): dedup store of hypotheses (spotted -> admitted ->
  promoted/dead/dormant).
- **findings** (`data/export/findings.json`, CLI `findings.py set`): the source of truth for reports;
  `data/export/kanban.html` is the only generated view (regenerated on commit by the git hook).
- **report-lint.py**: checks report drafts and attached repro zips before submission (no internal refs, agent/runtime names, signature characters, required sections, CWE, CVSS vector).
- **feedback.py**: lessons-learned log (see docs/LESSONS-LEARNED.md for the distilled best-of).

## Docs

- `harness/SPEC.md` + `harness/methods/` : the playbooks (including the shipped watchers: `watch-ghsa.md`, `watch-k8s-cve.md`, `watch-chains.md`, `reaudit.md`, `task-stats.md`, `usage-stats.md`, `live-verdict.md`).
- `docs/EXTENDING.md` : how to layer your own scripts, task types, runtimes, programs and watchers on top without touching the tracked core.
- `docs/SAFEGUARDS.md` : what the harness actually enforces (sandbox, disclosure guards, prompt-injection envelopes, ...), their limits, and the residual-risk register.
- `docs/LESSONS-LEARNED.md` : distilled, anonymized lessons from running this factory at scale.
- `docs/MODELS.md` : field notes on tested models (audit/CE quality, cost, token consumption profile).
- `FAQ.md` : expectations, honest comparison with similar tools (Strix, Artex), and more.

## License

MPL-2.0 (see LICENSE).

TL;DR: You only have to publish your modifications if you **distribute** galinette **outside** your org (internal modifications can be kept private). Reports you produce with it are yours (obviously); but please keep them private until responsible disclosure 😅.
