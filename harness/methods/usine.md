# SPEC - findings factory (claims -> findings pipeline)

> Scope note: minimal distro - only files present in this repo exist; consumer-specific scripts and playbooks live in `local/`.

Status: **ADOPTED (v1 underway)**.
Basis: [`spec-claims-db.md`](spec-claims-db.md) (store),
[`spec-findings-db.md`](spec-findings-db.md),
[`queue.md`](queue.md); parallel-audit protocol: consumer-local playbook.

## 1. Goal and diagnosis

Reduce manual intervention on the two real bottlenecks:
(a) claim-by-claim triage (matching finding x threat model x project
history, done by hand today) and (b) steering the steps
(launching an agent to handle the CE lane, etc.).

Calibration data (findings.json):
acceptance rate ~4% on medium (4-6.9), ~15% on high (7-8.9),
~50% on crit; mediums die at ~68% on threat model
(informative + wontfix), highs at ~48% on duplicate. Consequences:

- the admission filter must be **before** repro, not after;
- medium and high have two different diseases -> two different
  checks (profile/threat-model for the ceiling, dedup for high);
- claim production is not the bottleneck; the factory's goal is
  **P(accepted) x severity per cost**, not throughput.

## 2. Architecture

```
software queue (human) -> [T0 target intake]
   surface mapping + program profile + known coverage
   -> audit tasks (promptgen, estimated zone ceiling)
        |
        v
[generation] workers -> claims (spotted)
        |
        v
[A1 admission] ceiling_cvss + profile match (wontfix classes) + threat-model check + dedup
        |-- kill (dead|dormant, reason + revive_on)
        |-- public-report/upstream-issue routing if ceiling < threshold
        v
      admitted
        |
        v
[A2 validation + repro] (auto if code/e2e repro possible; needs[] otherwise)
        v
      findings.py add (promoted) -> private-reports folder
        |
        v
[A3 counter-expertise] model != author (auto assignment)
        |-- negative CE -> coded kill reason -> feeds profiles
        v
      pret -> [HUMAN GATE] -> submit-bounty | public-report | archive
        |
        v
[watch] upstream monitoring (`watch-ghsa.py`, `watch-k8s-cve.py`) -> requalification
  tasks upstream-cve; claim chaining (`watch-chains.py`) -> chain
  candidates; other revive_on triggers: manual/opportunistic revival
```

## 3. Program profiles (`data/programs/<id>.yaml`)

The artifact that makes "threat model x history" matching automatable.
Edited by hand (org file, not generated data) but validated against the
schema; keep it flat and minimal (the shipped example profiles are the reference).

```yaml
id: ghsa-argocd # or the harness.yaml program id if it exists
label: GHSA argo-cd
repos: [argoproj/argo-cd]
threat_model:
  recognized: # boundaries the project treats as security
    - "compromise of another project's secrets (Application boundaries)"
    - "repo-server RCE via manifest/user-controlled field"
  excluded: # boundaries explicitly out of scope (SECURITY.md, verdicts)
    - "DoS by a user already cluster admin"
    - "compromise of the underlying cluster"
  notes: "..."
wontfix_classes: # learning by class: one line = one lesson
  - id: unmanaged-adoption
    match: "adoption/write on an existing unmanaged resource"
    verdict: wontfix
    evidence: ["<issue url>", "<local finding_id>"]
conventions:
  config_non_defaut: "quasi-systematic informative"
  prerequis_ok: "any non-admin role is enough"
  disclosure: "private GHSA then public advisory; llm-policy: disclosure-required"
priors: # derived field (see spec), never edited by hand
  acceptance_rate_high: 0.15
```

Rules:
- A `wontfix_classes` line only enters with an `evidence` (maintainer
  verdict, issue, or closed local finding). No unsourced intuition.
- `priors` is derived from findings.json/claims.json, never
  edited; everything else is editorial.
- One profile per bounty program; targets outside a program can
  have a "project" profile (`repos` then serves target->profile matching).

## 4. Step A1: admission (the most profitable change)

For each `spotted` claim, in order:

1. **Ceiling**: if the claim is 100% true, the plausible max CVSS
   (preconditions, reach, grant domination). `ceiling_cvss` +
   `ceiling_rationale` mandatory for `admit`.
2. **Profile match**: does the claim look like a `wontfix_classes`
   or an `excluded` of the target profile? -> `kill --reason wrong-boundary`
   (or fill in `matched_class` + human gate if uncertain).
3. **Threat-model & docs check** (before repro): apply
   `harness/methods/threat-model-check.md` (SECURITY/docs/AGENTS/Helm/issues,
   capability equivalence test). Fail -> `kill --reason wrong-boundary`
   (not recognized / documented) or `dominated` (documented path already
   gives the same capability). Trace it in the claim's `attempts` log
   (`claims.py attempt ... --action threat-model-check --outcome ...`).
4. **Dedup**: `claims.py dupes` + findings `upstream_refs` + tracker/CVE
   search. Certain duplicate -> `kill --reason duplicate`.

Output routing:

| Ceiling / match | Action |
|---|---|
| certain wontfix/excluded match | `kill wrong-boundary` |
| threat-model check failed (not recognized / documented) | `kill wrong-boundary` |
| documented path already gives same capability | `kill dominated` |
| certain duplicate | `kill duplicate` |
| possible dup | reinforced manual dedup BEFORE repro |
| ceiling < 4 | `kill insufficient-impact` (dormant, `revive_on: [chain-partner]`) |
| otherwise (admitted, no kill) | `admitted` -> **materialize**: `queue.py repro-add <claim>` |

**Chain-partner at admission**: dormants carrying
`revive_on=chain-partner` - they are waiting for a complementary primitive.
At the admission of a claim (or of a fresh finding), query the dormants of
the same component/target (`claims.py list --revive chain-partner` + filter) and
judge whether the newcomer completes a chain. If yes, revive the dormant
BEFORE going on - a complete chain is often worth more than its legs.
Pre-computed candidates: `harness/scripts/watch-chains.py` classifies all
claims by primitive and outputs the plausible chains (Chains tab of the
kanban) - cf. `harness/methods/watch-chains.md`.

**kill/dormant taxonomy**: `dead` is
reserved for the **not-real** - false positive (not a bug), absence of
boundary, capability dominated by a documented path, class duplicate. Any
**confirmed** primitive (reachable sink + demonstrated attacker control)
never dies for a ceiling reason: low or uncertain -> `dormant`
with `revive_on` (`upstream-cve`, `new-primitive`, `chain-partner`).
Measured justification: 357 informative findings were killed before
submission versus 11 submitted - the submission gate already protects
the signal, the brutal kill only protected compute; and dormancy costs
zero compute (no repro, no CE, invisible in the active kanban) and preserves
the finding for the triggers that requalify (a neighboring CVE, a
published engine primitive, a chain partner).

**Post-revive invest gate (lesson, wave 0/15)**: dormancy
costs zero, but a revive followed by a repro costs a full
cycle. The revive wave
(10 re-audits, 5 deep revives) showed that "mechanism alive at HEAD" does
NOT predict submittability (0/15): all the killers (upstream spec =
specified behavior, policy exclusion, already-triaged class, default-off
flag) were visible before the repro.
Before investing in a repro on a revived claim: threat-model check
(`harness/methods/threat-model-check.md`, same as the AGENTS.md pre-check rule) + program policy scan + class dedup, otherwise the
dormant stays dormant. Expensive triggers (`default-change`,
`chain-partner`, `new-primitive`): revive on a concrete event
only. Details: spec-claims-db.md, Revive gate section.

**Assumed out-of-reach (exploit-dev)**: no frontier model - memory/extreme
weaponization is not our discipline, and consciously missing it is
accepted. But: confirmed primitive + proven reachability = never a kill
by default of tooling. Two honest exits,
arbitrated by a triage-risk review (consumer-local playbook): (a) report at the proven level with
explicit "depth not weaponized" framing if P(triaged) is sufficient -
the programs assess depth themselves (proof: a public CVE
reported by joaxcar exactly on this structure); (b) dormant if
P(triaged) is too low. The only forbidden exit: archiving by
analysis error (mis-evaluated ceiling, cf. CE rule 7).

**Every admitted claim is entitled to its repro.** The ceiling only
carries ordering (queueing by decreasing ceiling), never the existence
of the task: it is a quick pre-repro estimate, and real value
is not readable in the mechanical CVSS (a 5.9 readonly->reboot can
be worth more than a mechanical 8). The severity/interest filter lives at
CE, after measurement - cf. verdicts and the obsolete `repro_min_ceiling` for
gating (now only documents priority). A measured negative
repro is an honest result and beats an admitted claim never
tested.

The ceiling is a quick estimate (5-10 min), not a definitive score;
it can be revised at promotion (`ceiling` vs the finding's `cvss`).

## 5. Autonomy table (v1)

| Transition | Decider |
|---|---|
| claim -> admitted (A1) | agent auto |
| admitted -> code/unit-test repro | agent auto |
| repro on throwaway lab (Talos/kind) | agent auto if `needs` satisfied |
| any test on a non-throwaway / real target | **human** |
| kill of a claim | agent auto (coded reason mandatory) |
| findings `pret` -> bounty submission | **human** |
| findings -> public-report | auto draft, human sending |
| archive | agent auto + log (reversible via revive) |
| update of a profile's `wontfix_classes` | agent proposes, **human** validates the first time; then auto for the same class |

Every `kill` and every `revive` writes an `attempts` entry (trace of
who/when/why) - the learning loop lives in this log.

## 6. Queue and task-types

`queue.py` gains an optional `type` field (`intake|promptgen|audit|
admit|repro|ce|watch|human-gate`), retro-compatible. v1 conventions:

- `admit`: batch of spotted claims to triage (prompt = A1 rules + target
  profile + list of the claims). Enqueued AUTOMATICALLY by `queue.py done`
  when the last active `audit` ends and `spotted` claims are
  waiting (hook `_maybe_enqueue_admit`, dedup: one active admit
  task max). Same principle as the ce-add hook: the R1 -> A1 handoff no
  longer depends on a third party. **Automatic follow-up**: at the end of an
  `admit` task, `queue.py done` materializes one `repro-<claim>` task per
  `admitted` claim without an existing task, inserted at the head by
  decreasing ceiling (hook `_maybe_enqueue_repros`, dedup on `repro-<id>`);
  `queue.py repro-sync` backfills admits done outside a task. The chaining
  audit -> admit -> repro -> CE is thus fully automatic.
- `ce`: a finding `contre_expertise` in waiting; the `ce-*` task is
  posed automatically on the transition to `contre_expertise`
  (`findings.py set <id> status=contre_expertise`, dedup via ce-add,
  idempotent if a CE task is already active), enforcing `ce_author != author`
  (the prompt carries the invariant). `findings.py add --status candidat` does
  not enqueue CE/report tasks while the dossier is incomplete.
- `report-<fid>` is enqueued alongside `ce-<fid>` on the same transition and may run in parallel
  with it on its lane: the report draft is written BEFORE the CE verdict by
  design (the package must be complete for review), and if the CE closes
  the finding the draft is kept in the folder as evidence of the kill.
  This concurrency is intentional, not a race.
- **Mandatory handoff**: on every finished finding, the agent
  who did the work transitions the finding - it is not up to
  the orchestrator to discover it afterwards:
  - positive repro/doc -> `findings.py set <id> status=contre_expertise`
    (enqueues the CE by itself);
  - measured negative, absent surface, duplicate -> ALSO
    `status=contre_expertise` with the explicit negative verdict: the CE
    verifies the negative (right path, right version, all the routes)
    BEFORE closure - a false negative throws away a real finding. It is
    the CE that poses `status=ferme` + `final_status` and files the folder;
    exception: claims (without folder) -> direct kill allowed, UNLESS
    the primitive is confirmed (sink + demonstrated attacker control):
    even "obviously low", a kill of a confirmed primitive requires the
    adversarial pass (CE) before closure;
  - external blocker -> `blocked_on` (+`hold` if structural
    dependency) or `queue.py block --question`;
  - CE verdict ⚠️ (reserved) -> `status=candidat` + `queue.py r1-add <id>`
    (the return-to-author handoff exists only if the r1-* task is
    enqueued; a candidat left without r1 = dead finding). The r1 task addresses each reservation item by item then
    poses `status=pret` (or re-CE / closes on the merits) **and reconciles
    the `reserve` field**: it must contain only what remains
    open - `reserve=""` if everything is handled (the resolutions live
    in repro/README). Without this reconciliation, a `pret`
    finding displays already-lifted reservations (observed).
    Full cycle: see "Lifecycle of the `reserve` field" in
    contre-expertise.md.
- `watch`: upstream_refs monitoring + requalification of `upstream-cve`
  dormants (enqueued by `watch-ghsa.py`) + kubernetes core
  CVE post-mortems (enqueued by `watch-k8s-cve.py`);
  never submit). No automatic recurrence
  mechanism beyond that: the other triggers
  (`new-reach`, `new-primitive`, `default-change`...) require judgment
  and remain manual/opportunistic revival (state).
- `human-gate`: everything waiting for a green light; visible in
  `queue.py status` without blocking the rest.

### 6ter. R0 - generation planner

Role: turn a **human directive** into audit tasks. R0 has its
**dedicated lane `r0`** (TYPE_LANE: `intake`/`promptgen` -> `r0`, default
model `<id>` - the exact subscription/model lives in
`harness.yaml` `lanes:`); it consumes
`intake`/`promptgen` tasks (repo/component, exhaustive|targeted
mode, blind|contextual) and writes the `audit` tasks that go to **lane
r1**. Role separation: R0 plans, R1
executes the audits, R2 does counter-expertise (CE). Model choice per lane
lives in `harness.yaml`.
**R0 never audits
by itself**: it maps, splits, enqueues.
**Destination**: if the human directive designates an auditor
(a specific lane or `both`), R0 reports it on every `audit` task it
enqueues (`queue.py add... --lane <lane>|both`). Without precision, it
poses nothing: `routing.default` of harness.yaml applies (cf. 6bis).

Rollout of a directive:

1. **Mapping**: list the non-test/non-doc surface of the scope
   (attack surface first), cross-reference `claims.py coverage` -
   an already-swept zone is not re-swept except on a revive trigger.
2. **Split**: `audit` prompts per zone (one lot = a coherent
   package of files), each with: full or blind context
   (requested mode), bounds, deliverable (`claims.py add` per lead +
   `coverage-add` of the zone), estimated zone ceiling.
3. **Blind**: prompt without codebase context (R3 protocol), tag
   `audit_run=r0-blind-<date>`; contextual: refs + conventions.
4. **Outputs**: N `audit` tasks in the queue + coverage entry per zone.

Anti-noise bounds: `claims.py dupes` before any mass import;
max ~20 claims/sweep; admission remains the filter (volume accepted,
but no dup and no already-covered zone).

**Org redirect = human gate.** If the directive's target repo
redirects (301) to another org than the rule 5 allowlist's
(e.g. an archived repo redirecting to its successor org):
the redirect is the legitimate canonical successor in 99% of cases,
but the allowlist is literal by org - `block --question` for
a human green light, do not decide alone that "redirect = authorization".

The existing anti-loop guard (FEED_CAP tasks per prompt, queue.py) remains; v1 addition:
max 3 attempts per claim (`attempts` len) before `block` to the human.

### 6bis. Lanes and parallel workers (v1.5, implemented)

> Lanes run under `usine-acp.sh` + `acp-worker.py` (ACP runtimes, tmux
> session `usine-<repo-basename>`, config re-read from `harness.yaml` on every task).

`queue.py` routes tasks by **lane** (`TYPE_LANE`): `ce` -> lane
"ce", everything else -> lane "r1". A session picks its lane via the env
`BK_LANE` (default `r1`); ownership is **per lane** in
`.git/queue-owner.json` (auto migration from the old flat format).

- Launch: `harness/scripts/usine-acp.sh up` (one ACP worker per lane,
  models/subscriptions re-read from `harness.yaml` on every task;
  auto-starts the `lane-watch` daemon) - the `ce_author != author`
  invariant is satisfied by construction (distinct lanes/models per role).
- Lane supervision: `usine-acp.sh up` starts `usine-acp.sh watch`
  (pidfile `.git/lane-watch.pid`, log `.git/lane-watch.log`): it recreates
  missing tmux windows/workers and respawns dead workers with exponential
  backoff, alerting `.git/LANE-ALERTE` after repeated failures. `drain
  <lane>` / `down <lane>` write `data/runs/acp/.stopped-<lane>` so a
  deliberate stop is not undone; `up` clears it. `down` without arguments
  stops the watchdog and all lanes. See `harness/SPEC.md` "Lane
  supervision".
- `stop-check` injects only MY lane's tasks; a foreign
  `en_cours` does not block; takeover requeues only the orphans
  of the lane; `owner`/`status` display all the lanes;
  `release`/`steal` accept `--lane`.
- `ce-add` inserts at the head with `type=ce`: the finding goes directly
  to R2 as soon as it passes `contre_expertise`.
- **Destination of pool tasks**: the auditor lanes of `routing.pool`
  (default `[r1]`) are equivalent and complementary. A task carries an
  optional `lane` destination: a configured lane, `auto` (the first free
  auditor of the pool takes it) or `both` (a copy `<id>-<lane>` per
  additional auditor of the pool).
  `queue.py add... --lane <dest>` at creation, `queue.py route <id>
  <dest>` afterwards (a_faire or bloque only). Without destination:
  `routing.default` of harness.yaml (`auto`), pool `routing.pool`.
  A worker claims with the owner `worker:<lane>`: an `auto`
  en_cours task is only taken back by its worker, or by another one if its
  lane owner is dead. The models and runtimes of each lane
  live in `lanes:` of harness.yaml (ACP factory, `usine-acp.sh`).

## 7. Metrics

Track your own: verdicts per program (triaged/resolved vs duplicate/informative),
findings per audit hour, repro POSITIVE rate. Calibrate on YOUR history; the
kanban stats tab shows findings/submissions per program and worker token usage.

## 9. Invariants added to the existing rules

- `findings.json` and `claims.json`: never edited by hand.
- `ce_author != author`: imposed by the construction of `ce` tasks,
  checked by `findings.py validate` (existing).
- A negative CE verdict is never re-posted as-is: `kill` +
  coded `death_reason`; the return to the queue exists only as a `revive`
  with a trigger, not as an automatic re-queue.
- Imports carry `source=import` + `source_file`; `legacy_verdict`
  is a hint, never a truth.
- **Security surfaces immutable to auto-learning**: the scope rules, the admission
  gates, the anti-injection rules (the AGENTS.md fetched-content-is-data rule), the
  `ce_author != author` invariant and the rule 5 allowlists are never
  modified by an automated audit/CE/lesson task; any evolution of
  these surfaces goes through a human decision in an interactive session.
