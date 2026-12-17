# LESSONS-LEARNED (distilled, anonymized)

Best-of of the feedback log accumulated while running this factory at scale. Anonymized: no
program names, no target repos, no finding ids.

## Reports and submission

- Write submission drafts in the target program's format from the start (sections, CWE dropdown):
  retrofitting costs rework and can force a CWE change mid-form.
- Submission files must be self-contained: no internal paths (absolute home paths, repo name,
  `private-reports/`, harness paths, internal finding ids), no references to internal docs.
  Attach real files (zip of `repro/`), not references.
- ASCII only in published drafts: no em-dash, no ellipsis, no curly quotes/apostrophes, no arrows.
  LLMs reintroduce them constantly; lint before submitting.
- GHSA-style private reports on GitHub cannot take file attachments: the report must be fully
  self-contained with the PoC inline.
- Public CVE/GHSA already disclosed = never submit (too late); do a post-mortem only.
- A report can be closed Informative even with a perfect repro if the behavior is documented as
  permitted by the program (check SECURITY.md / docs / threat model BEFORE reproducing). When in
  doubt, run the threat-model pre-check (contre-expertise.md) before investing in repro.
- Duplicate verdicts are neutral for reputation; Informative costs. When a report comes back
  duplicate, record the original report id as the dedup reference for that mechanism.
- DoS findings need proof of impact beyond the targeted sandbox/connection, else they are
  SelfDoS/wontfix.

## Sweeps and audits (LLM behavior)

- Big "audit everything" tasks get rushed by the LLM after a while: split sweeps into small
  single-target tasks (1 target = 1 task) with a strict "everything read + coverage" criterion.
- Small, targeted tasks beat big batches both in coverage and in wall-clock reliability.
- Frontier models reduce the need for sweep scaffolding, but not for process: queue, dedup,
  verdict tracking, report lint, reproducible PoC packaging remain valuable.

## Queue / concurrency / state

- One owner session consumes the queue; foreign sessions must exit silently (owner death ->
  takeover, in-progress tasks back to pending).
- All mutating writes to data/*.json go through flock + tmp/replace (atomic); never edit in place.
- Mark tasks done in the queue BEFORE the final commit, else the generated kanban is stale at commit.
- Routing config (per-program lanes) must also apply to tasks enqueued programmatically
  (`add`), not only to routed ones; tasks without a lane are never picked up.
- Claims created outside an `admit` task need a post-hook that enqueues their repro/CE task.
- Keep the "in test" kanban section filtered on active tasks, else it fills with done work.
- Clean `data/tmp*.tmp` leftovers; gitignore them.
- Disk: never commit `data/runs/` (multi-GB logs); a watchdog + .gitignore prevent ENOSPC.

## Findings / claims lifecycle

- Claims admitted directly by an audit task still need their repro/CE/report chain enqueued.
- "Waiting for infra/env" buckets mix truly blocked claims with config-dependent ones that can be
  mounted locally: split them, the latter are not blockers.
- Dormant claims with high ceilings deserve deepdive tasks; track which dormant claims have a task.
- Keep platform report ids next to the finding to detect id collisions.

## Cost and model selection

- Do not put premium models (e.g. GLM 5.4) on CE/audit lanes without checking the effective
  metered billing first. A brief GLM 5.4 CE run cost $17.39 billed (28.9% of quota) for 116
  requests against a $4.35 API-equivalent: OpenCode Go metered it at roughly 4x the API price.
- Keep the primary audit lane on DeepSeek V4.1 Flash 1214 (best quality/price ratio); use a
  cheaper non-DeepSeek model such as GLM 5.3 Flash (or GLM 5.3 non-flash) for CE, where strictness
  is traded against cost. In the same brief period: DeepSeek V4.1 Flash 1214 handled 5,815
  requests, GLM 5.3 Flash 39 and GPT-6 Luna 81; total $27.69 billed, 46.0% of quota.
- Consumption is overwhelmingly cached reads (92.23% cached read, 7.33% fresh input, 0.43% output,
  0.01% reasoning, ~0% cache write on our 3,020-record usage base), so optimize for read/cache
  quota and subscription limits, not output-token price. Provider quotas are often shared across
  models of one subscription: configure fallbacks on another provider/free model.

## Process

- The operator submits reports manually; the agent never submits. Prepared = documented +
  counter-expertised + ready.
- Never recap in chat what is already tracked in the kanban/notifications.
- Author traceability: every file written for publication carries `author:` line 1 and
  `llm-policy:` line 2 headers.
