# SPEC - claims store (`data/claims.json` + `claims.py`)

Status: **ADOPTED (v1 underway)**; decision.
Companion: [`usine.md`](usine.md) (pipeline above this store),
[`spec-findings-db.md`](spec-findings-db.md) (findings store, unchanged).

## 1. Problems to solve

1. **Non-promoted claims are lost.** Candidates judged non-vuln
   (or unverified) live as prose in `notes/audit-plans/**/leads.md`,
   `notes/audit-plans/*/raw/*.md`, `notes/audit-reports/*.md` and the
   `archive/` folders. Some were badly judged; nothing is
   queryable or replayable.
2. **A claim's death is conditional but treated as final.**
   A claim killed for `unreachable` or `needs-infra` can become live
   when a reach is found in the same component, when a
   credential arrives, or when an upstream default changes. Today
   this resurrection depends on human memory.
3. **Dedup is not systematic.** The same bug is re-found by
   several audits (many `duplicate` verdicts in findings.json, including
   ~48% of decided highs). Dedup must be able to match before the
   repro, not after submission.
4. **The funnel is not measurable.** No counting of claims generated ->
   admitted -> promoted -> accepted; impossible to know which technique,
   which model or which target yields returns.
5. **Audit coverage is not queryable.** You cannot
   ask "has this component been swept at this commit?"; some zones
   are re-audited at the same commit (waste) or never re-visited
   after a big diff. **Solved upstream**: `reaudit.py`
   (`targets`/`status`/`diff`) crosses coverage + claims + findings on
   the baseline->HEAD diff; protocol in `reaudit.md`.

## Non-goals

- **No replacement of `findings.json`.** A promoted claim becomes a
  finding (`finding_id` FK); the `private-reports/<id>/` folder +
  README/CE remain the narrative reference. claims.json indexes the life
  *before* and *after* promotion; findings.json remains the source of
  truth of submittable folders.
- No server, no concurrency, no UI. Same model as
  findings: a single writer + CLI agents in series, committed diffable JSON.
- No history rewriting: the import creates claims with
  `source=import` and an unconfirmed `legacy_verdict`; it does not pretend
  to reconstruct the truth, it preserves the trace.

## Storage choice (DECIDED)

**JSON only: `data/claims.json`** (committed, diffable). Same
reasoning as `spec-findings-db.md` §Storage: at our scale
(~10^3 claims), Python over a JSON list is enough; git gives version +
diff + backup. Every write goes through `harness/scripts/claims.py`
(field whitelist, enums, FK, atomic tmp+rename write). Never
edited by hand.

## State machine

```
spotted --(admission: ceiling + profile + dedup)--> admitted --(repro)--> promoted
   | | |
   +-- kill(reason) ----+--> dead (final, subject to explicit revive)
                        +--> dormant (revocable condition, carries revive_on)
dormant --(trigger matches a revive_on)--> spotted

(`repro` also appears as a transient status set via free-form `set`, used by
admit guards; it is not a separate stage of the machine.)
```

- `spotted`: raw claim (agent or import). No filtering applied.
- `admitted`: survived admission (sufficient ceiling, no matched
  wontfix class, no known duplicate). Ready for validation/repro.
- `promoted`: linked to a finding (`finding_id` mandatory, FK validated
  against `findings.json`).
- `dead`: non-revocable reason (`false-positive`, `wrong-boundary`,
  `dominated`, `duplicate`, `mitigated`, `upstream-fixed`, `abandoned`).
- `dormant`: revocable reason (`unreachable`, `needs-primitive`,
  `needs-infra`, `config-dependent`, `insufficient-impact`) + at least
  one `revive_on`. Rule: `kill` derives `dead`/`dormant` from the reason,
  you do not choose the status by hand.

`insufficient-impact` is dormant and not dead: a claim alone with low
impact can enter a chain; `revive_on: [chain-partner]`.

## Death reasons (`death_reason`)

| Reason | Derived status | Meaning | Typical revive |
|---|---|---|---|
| `false-positive` | dead | the described mechanism does not exist | - |
| `wrong-boundary` | dead | boundary not recognized by the program | `threat-model-change` |
| `dominated` | dead | minimal grant already covers the impact | - |
| `duplicate` | dead | known upstream/issue/CVE | - |
| `mitigated` | dead | an applied defense blocks it | - |
| `upstream-fixed` | dead | fixed in the audited commit | - |
| `abandoned` | dead | voluntary stop of investigation | `new-technique` |
| `unreachable` | dormant | no known attacker path | `new-reach`, `upstream-cve` |
| `needs-primitive` | dormant | exploitation blocked on a primitive | `new-primitive`, `new-technique` |
| `needs-infra` | dormant | repro requires absent env/credential | `infra-available` |
| `config-dependent` | dormant | requires non-default/unrealistic config | `default-change` |
| `insufficient-impact` | dormant | impact alone too low | `chain-partner` |

`death_stage`: `admission | validation | repro | ce | maintainer | import`.

## Wake-up triggers (`revive_on`)

`new-reach`: a reach (endpoint, input primitive, call path)
is found in the same component. `new-primitive`: a missing exploitation
primitive appears (technique, oracle, gadget).
`default-change`: an upstream default changes (the watch feed detects a
diff on the relevant config/option). `infra-available`: the credential
or env listed in `needs` becomes available. `chain-partner`: another
claim of the same component is promoted (chaining to re-evaluate).
`threat-model-change`: the program recognizes a new boundary.
`new-technique`: a new corpus technique/sheet applies.
`upstream-cve`: a CVE touches the same component (variant analysis ->
  the dormants of the neighborhood deserve re-reading).

The usage rule: `claims.py list --revive <trigger> --target R` is the
query served when the event occurs; `revive` puts the claim back to `spotted`
and logs in `attempts` (the wake-up is not a promotion).

### Revive gate: lesson from the wave (0/15)

The -> revive wave (10 re-audits, 5 deep
revives) produced **zero
submittable finding**. Post-mortem: the implicit criterion of most
revives was "mechanism alive at HEAD" (the deepdive confirms the
code); it is a **bad predictor of submittability**: of the 5
revives taken all the way to repro+CE, every killer was visible BEFORE
the repro (upstream spec awaiting SUCCESS = specified behavior,
program policy exclusion, class already triaged on H1, default-off
experimental flag). Cost: millions of tokens per repro+CE cycle,
zero signal cost (everything closed at home, nothing submitted).

Rules that follow:

- The revive (back to `spotted`) stays cheap; it is the **repro
  investment** that must be gated. Before any repro on a revived claim:
  threat-model check (`harness/methods/threat-model-check.md`) + program policy scan +
  class dedup (H1 feed/triage) MANDATORY, traced in the folder.
  A "mechanism confirmed at HEAD" without these three checks does not
  justify a repro.
- Expensive triggers (`default-change`, `chain-partner`, `new-primitive`):
  revive only on a **concrete** event (flag actually flipped in a
  release note, partner admitted to repro, primitive actually
  published), not on code re-reading alone.
- `upstream-cve` trigger: keep as-is (code reading only,
  clean kills, e.g. a claim upstream-fixed).
- Reference: git log (CE duplicate, wontfix/informative,
  negative config-dependent, informative cases).

### Revive/kill evaluation on a merged track

When the question asked of a dormant is **bounded** (reachability of a
field, missing primitive, config-dependence verifiable by code
reading, chain of ~10 files), the evaluation can be done in **a single
context** (audit -> admission -> kill/revive, claims.json written at
each step) rather than in separate tasks: a mono-repo audit often
concludes "upstream only" wrongly when the chain crosses
several cloned repos; the single context keeps the 3 within reach.
Reference: `<id>` (, precise
`unreachable` kill where `needs-primitive` was expected). Reserve it
for binary questions with a short chain; the DB remains the source of
truth, the context is only working memory.

## Exploitation scale (`exploit_state`)

Answer to the problem "we see the vulnerable code but cannot get to
the end of the exploitation": the progress state is stored, not lost.

| State | Meaning |
|---|---|
| `spotted` | suspicious code identified, no attacker flow traced |
| `controlled-input` | attacker input traced to the code |
| `primitive-reached` | the sink is reached with control |
| `mitigations-mapped` | defenses on the path inventoried |
| `blocked` | blocked; `blocked_on` says where (sanitizer, missing oracle...) |
| `exploited` | repro complete |

A worker resumes a `blocked` claim with `blocked_on` filled instead
of starting from zero. Every attempt is appended to `attempts`
(`{date, actor, action, outcome}`), never overwritten.

## Schema (reference)

`claims.json` = `{"version", "claims": [...], "coverage": [...]}`.
The living schema = `CLAIM_FIELDS`/`COVERAGE_FIELDS` in
`harness/scripts/claims.py`. Summary of the claim fields:

- identity: `id` (slug), `titre`, `target_repo` (`org/repo`),
  `target_commit` (pinned SHA), `component` (`path:symbol`),
  `classe` (anti-pattern tag), `program` (optional, FK harness.yaml;
  a claim can precede the program choice)
- substance: `claim` (the hypothesis), `scenario`, `reach` (enum
  `remote-unauth|remote-auth|local|internal|unknown`),
  `privilege_requis`, `configuration_necessaire`, `impact`
- ceiling: `ceiling_cvss` (0-10, computed at admission: best case
  if the claim is 100% true), `ceiling_rationale`
- exploitation: `exploit_state`, `blocked_on`
- death: `death_reason`, `death_stage`, `death_detail`,
  `matched_class` (profile wontfix class matched at admission),
  `legacy_verdict` (imported verdict, unconfirmed hint)
- life: `status`, `revive_on` (list), `duplicates_of` (claim id),
  `finding_id` (FK findings)
- traceability: `source` (`agent|import|manual`), `source_file`,
  `audit_run`, `author` (model), `prompt_id`, `run_id`,
  `attempts` (list of dicts), `created_at`, `updated_at`

Coverage record: `id`, `target_repo`, `target_commit`, `scope`
(zone/paths), `technique` (`sweep|hypothesis|transversal|targeted`),
`result` (`clean|leads|partial`), `source_file`, `date`, `author`.
Serves to answer "already covered at this commit?" before generating a sweep.
**Sweep manifest (discovery gate, adapted to code-sweeps)**: a `result=clean` requires `files_swept` (int, non-test/doc
files swept), `sweep_manifest` (globs/paths perimeter),
`hypotheses_tested` (int, 0 if blind sweep) and `non_tested` (excluded
zones + reason, or 'none'); `coverage-add` refuses the clean without
these fields. The wordlist metric (>= 50 entries) is web-centric,
the code-sweep equivalent is this manifest.

## Dedup

Candidate key: `(target_repo, normalized component, classe)` where
`component` carries the file path without the symbol when the class is
generic. `claims.py dupes` lists the groups sharing the key;
`duplicates_of` points to the reference claim instead of deleting
(two close claims may differ on the reach). Admission dedup
also compares `finding_id`/`component` against `findings.json`.

**Deterministic fingerprint**: field
`fingerprint` = sha256(target + class + normalized component, line refs
stripped), stored at `add`/`set` and recomputed on the fly for
historical claims. `dupes` displays an extra `[fingerprint]` pass for
exact twins. Advisory signal: the match goes to the agent's
judgment, never a forced collision.

**Lexical dedup (mandatory before any `promote`)**: the structural
key misses when the claim and the finding name the component
differently (precedent: an "egress reader" claim vs
`<id>` - same TimeCheck surface under os:reader,
same fix GHSA-vpfm-35qx-jhvw, duplicate not seen until the CE). Before
promoting or admitting a claim, grep `findings.json` on the name of the
sink/service/function (TimeCheck, event_sink, ApplyConfiguration,
BlockDeviceWipe...) in `component`, `verdict`, `titre` AND
`upstream_refs.url`. A live or fixed finding covering the same
primitive or the same fix = twin: promote towards it, or kill
`duplicate`/`dominated`, never a new finding. The GHSAs/CVEs of the
findings live in `upstream_refs` (table), not in the free verdict -
check both.

## CLI (`harness/scripts/claims.py`)

```bash
claims.py list [--status S[,S]] [--target R] [--classe C] [--revive T] [--program P]
claims.py show <id>
claims.py add <id> --target org/repo [k=v...]
claims.py set <id> k=v [k=v...] # k= or k=null deletes the field
claims.py admit <id> --ceiling N [--rationale txt] # spotted -> admitted
claims.py kill <id> --reason R [--stage S] [--detail txt] # -> dead|dormant auto
claims.py revive <id> --trigger T --why txt # dormant|dead -> spotted
claims.py promote <id> --finding <fid> # -> promoted, FK validated
claims.py attempt <id> --actor A --action txt --outcome txt
claims.py coverage-add <id> [k=v...] / claims.py coverage [--target R]
claims.py dupes [--target R] # suspicious groups by dedup key
claims.py stats # funnel + dead/dormant distribution
claims.py validate
```

Usage rules:

- Never edit `data/claims.json` by hand; everything goes through the CLI.
- `kill` requires `--reason`; `dormant` requires at least one `revive_on`
  (warning if absent: a dormant without a trigger is a badly named dead).
- `promote` requires `--finding` existing in `findings.json`.
- `admit` requires `ceiling_cvss` filled in: it is the ceiling, not the final
  score; it drives routing (cf. `usine.md` §admission).
- An imported claim keeps `legacy_verdict` as-is; it is not a
  truth, re-triage may recode `death_reason` (log in `attempts`).
- Coverage records are append-only: a new pass at the same
  commit creates a record, it never modifies an old one.
