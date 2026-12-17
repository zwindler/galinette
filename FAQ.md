# FAQ

## Will this repo make me rich?

No. Everything that could be found easily without a frontier model was already reported during
the first half of 2026. Bug bounty is not a lottery ticket: the remaining surface requires deep
work, and the payout is rarely proportional to the effort.

## Will this tool let me find real vulnerabilities in OSS software?

Yes, that is the point. Maintainers are overwhelmed: many real bugs are known to maintainers but
not fixed yet, and many more sit in code nobody has audited recently. A disciplined process
(read everything, dedup, reproduce, counter-check) still finds them.

## Will this tool prevent me from posting AI slop, Informative verdicts, or duplicates?

No. This harness is the product of several months of trial and error, and even with the best
will and the best harness, non-frontier LLMs still make mistakes (duplicates of months-old
reports, Informative on documented behavior, repros that prove nothing). The human owns the
report and must judge before submitting, otherwise they will look like a clown on the program's
tracker. And even then, you will sometimes disagree with maintainers. That is life.

## How does this compare to Strix and Artex?

Honest comparison:

- **Strix** (usestrix/strix) is an autonomous *black-box* pentest agent for web/API surfaces
  (IDOR, injection, XSS, SSRF, authz). It does not read Go source in depth, so it is out of scope
  for pure code findings. Where it shines is *dynamic validation*: we use it as a complement, handing
  it static hypotheses (a route without authz, a dubious token scope) and letting it fire dozens of
  request variants on a disposable local target while the static analysis continues. Its findings
  are leads, not reports: they go through the same dedup, counter-expertise and rewriting as
  everything else.
- **Artex** is a comparable agentic OSS-hunting approach; we borrowed its "discovery gate" idea
  and reimplemented an original fingerprint-based dedup on top of it.
- **Galinette** is the opposite end: a *white-box* code-audit factory. Its value is not the model,
  it is the process around it: task queue, claim dedup, verdict tracking, kanban, report lint,
  reproducible PoC packaging, schema-versioned state. A frontier model in a plain chat has none of
  that memory or discipline.

In short: Strix = dynamic/black-box complement, galinette = static/white-box factory with process,
Artex = related agentic approach whose dedup concept we reused. They are complementary, not
competing.

## What model do I need?

Any ACP-compatible runtime works for the lanes. In practice, non-frontier models find mostly
duplicates on mature targets; a frontier model gets more out of the audit tasks, but the process
layer (queue/claims/verdicts/lint) is valuable with any model.

## Is it really runtime-agnostic?

The core contract is ACP plus a plain OpenAI-compatible API for one-off calls. Today the built-in
runtime adapters are vibe, devin and opencode; adding another runtime means adding one entry in the
`runtimes:` config section. We have run the factory with these and test with at least two runtimes
before claiming compatibility.

## Do I have to publish my findings?

No. The harness never submits anything by itself: reports are submitted manually by you, and stay
in `private-reports/` until you decide to disclose. Galinette is a tool; disclosure is your call.

## What does it cost?

The harness itself is free (MPL-2.0). You pay for the model tokens of your ACP runtime and for any
disposable infra you use for live repros.

## Can I keep my instance private?

Yes. Clone it, keep `harness.yaml` and your `data/` local (both are gitignored patterns), and only
sync the upstream harness. The data schemas are versioned (`version` field + `migrate.py`) so your
private instance survives harness upgrades.

## Why is my first task still `a_faire` and then takes ~20 minutes?

Idle workers poll every 60 seconds (`ACP_IDLE_SLEEP`, default 60), so a freshly queued task can wait up to a minute before pickup; check `data/runs/acp/worker-<lane>.log` or wait and run `usine-acp.sh status` again. `usine-acp.sh status` reports the active task's elapsed time and last activity, and the raw stream is in `data/runs/acp/<task>-a<attempt>/activity.log` (`acp.jsonl`, `prompt.txt`, `export.json` alongside). A broad first `intake` can legitimately take ~20 minutes; that is not a hang.

## Why does `usine-acp.sh check` refuse to push?

The example config now defaults to `post_hooks: []` for local-only work. If you enable `post_hooks: [git-push.py]`, `check` requires a private GitHub remote (or a remote you verified and trusted with `git config galinette.trustRemote true`). For a local-only workspace or a non-GitHub remote, keep `post_hooks: []` or adapt `git-push.py`.

## Why did `findings.py add --status candidat` not enqueue a CE task?

`candidat` means the dossier (README, final repro, submission draft) is still incomplete; `add --status candidat` records the package without starting CE. When the dossier is ready, transition with `findings.py set <id> status=contre_expertise`: that transition automatically enqueues both `ce-<id>` and `report-<id>` (idempotent if a CE task is already active). Add CEs manually with `queue.py ce-add <id>` if you need to bypass the hook.

## What if a maintainer disagrees with my report?

Happens. Answer with evidence (repro, code path, prior art), not with insistence. A duplicate or
Informative verdict is neutral or cheap; a bad-faith argument costs reputation. The feedback log
(`feedback.py`, see docs/LESSONS-LEARNED.md) exists precisely to accumulate these lessons.

## Why is it called "galinette"?

Reference to the Les Inconnus sketch with the good hunter vs the bad hunter: "c'est la galinette
cendree!" A bug-hunting factory is a bit like a hunt, and you don't want to come back home
"Brocouille", like we say in the Bouchonnois.
