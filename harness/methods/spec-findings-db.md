# SPEC - findings database (JSON + CLI, replacing the YAML tables)

Status: **ADOPTED (phase 1 implemented)**: JSON only, no SQLite (see §Storage).
Context: the YAML tables (`findings_conditions.yaml` 308 lines of
data, `etat-global.yaml` 975 lines, `findings-golang.yaml`,
`submissions.yaml`, `backlog-idees.yaml`) hit their limit:
state duplication in 4-6 places per finding, no structured
lifecycle, disclosure tracking improvised in prose, error-prone editing.

## 1. Problems to solve

1. **Duplication**: a finding lives in 4-6 places (report
   `private-reports/<id>/`, `findings_conditions.yaml`, views per
   program, backlog, kanban, STATE-RESUME). Every state
   change = 4-6 manual edits + 2 scripts.
2. **No lifecycle**: the states are free prose
   ("validated + PoC live (Writer:...)"). Nothing is queryable.
3. **Disclosure pipeline not modeled**: waves, sendings, triage
   replies, upstream monitoring (CL/PR/issue to merge) live in
   prose.
4. **Composite score not computed**: the v2 formula
   (`3*CVSS - 1.5*doublon - 3.5*wontfix - 2*decouvrabilite`,
   decouvrabilite = (profondeur+substrat+setup+classe)/4) was
   re-evaluated by hand in every verdict.
5. **PoC outside the repo**: the Go tests live in the clones
   (`/path/to/...`), not versioned with the finding.
6. **One big YAML per use**: `findings_conditions.yaml` (308
   rows), `etat-global.yaml` (975 lines), hand editing = errors
   (long dashes, quotes, forgotten fields).

## Non-goals

- No server, no concurrency, no web UI. A single user
  + a CLI agent in series.
- No migration of existing `private-reports/` reports: the README/
  CONTRE-EXPERTISE remain the narrative reference; the DB indexes, it
  does not replace the reports.

## Storage choice (DECIDED)

**JSON only, no SQLite.** Reasoning: at our scale (253
findings, a single writer, no concurrency), the SQL query
engine brings nothing (Python over a JSON list does everything in milliseconds)
; and the initial plan "DB + JSON snapshot to rebuild" made the
DB redundant (the JSON would already be the source of truth, the DB a cache to
synchronize = the very duplication we want to kill). The committed JSON has no
storage problem: it lives in git, versioned, diffable,
backed up by the push.

**Source of truth: `data/export/findings.json`** (committed, diffable,
readable on GitHub). Every write goes through `harness/scripts/findings.py`
(schema validation + atomic tmp+rename write). Only generated view:
`data/export/kanban.html` (pre-commit hook). The historical YAML/MD views
were deleted on (no live consumer).

If a need for ad-hoc SQL appears: load the JSON into an in-memory
SQLite (`findings.py sql "SELECT..."`); no file to manage.

## Schema (implemented in harness/scripts/findings.py, FINDING_FIELDS)

The JSON is a single object: `{"version", "programs", "findings",
"techniques", "submissions", "upstream_refs", "audits"}`. The schema is
applied by the CLI (whitelisted fields, types, enums, bounds, FK
finding_id); any violation blocks the write and lists ALL the
errors (not just the first one).

### Records (field reference)

The living schema is `FINDING_FIELDS` in `harness/scripts/findings.py`
(whitelist + types). Summary:

- **finding**: id (slug = private-reports/ folder), titre, program
  (bounty-a | bounty-b | ghsa | public |...), audit,
  component; status (candidat | contre_expertise |
  pret | envoye | triage | fixe | ferme | hold), final_status
  (accepted | duplicate | wontfix | informative | spam | withdrawn |
  fixed | bounty), is_novel, repro_kind (code | e2e), poc_path;
  cvss, cvss_vector (CVSS 3.1, consumed by the score), cvss4, cvss4_vector
  (CVSS 4.0: stored + validated, not yet consumed by the score);
  author, ce_author (CE invariant: must differ), blocked_on, gives, needs,
  product, tier; score components: risque_doublon, risque_wontfix,
  disc_profondeur, disc_substrat, disc_setup, disc_classe (0-2),
  score_override, wave; submitted, submitted_at,
  final_detail, bounty; free text: description,
  configuration_necessaire, privilege_requis, impact, etat_atteint,
  verdict, chainage, reserve, report_path, version_env; created_at,
  updated_at; family: family, family_role (primary | instance).
  Pipeline semantics (since):

  | status | Meaning | Exit gate |
  |---|---|---|
  | `candidat` | hypothesis raised (any LLM) | mechanism verified (Go/e2e repro or solid static analysis) + README + draft (`ghsa.md`/`hackerone.md`/`msrc.md`) + **repro at the level required by the program** -> `contre_expertise`; `findings.py add --status candidat` creates no CE/report tasks |
  | `contre_expertise` | complete package **with final repro**, **waiting for external adversarial review** (DeepSeek) | external review done, corrections verified in code and applied -> `pret` |
  | `pret` | external review passed, ready to submit | `envoye` as soon as the user submits |
  | `hold` | parked waiting for an external condition (slot, availability, dependency) | condition lifted -> back to the status it came from |
  | `envoye`/`triage`/`fixe`/`ferme` | after submission (derived from the submissions) | |

  `confirme`/`rapport`/`draft` were removed : zero findings
  carried them, the funnel short-circuited them - `contre_expertise`
  absorbs the old `confirme` exit (complete package required BEFORE the review).

  **Post-submission floor**: any finding with `submitted=true` (or
  a recorded submission) has already left; its status is derived from
  the submission (`envoye`, `triage`, `fixe`...) and NEVER goes back,
  whatever the state of the local package. Do not flatten: `envoye` !=
  `triage` (in progress on the program side) != `fixe`. Before any `set status`,
  check `submitted`/`final_status` via `findings.py show` and
  prefer `findings.py submit` (updates the submission AND derives the
  status) over `set`.

  **`submission.status` convention**: `derive_from_submissions` matches
  the keywords anywhere in the text (`triage`, `accepte`,
  `wontfix`...). The status must therefore start with the pipeline state
  (`envoye -...`, `accepte -...`, `ferme -...`) and contain
  `triage`/`triaged` ONLY if the program actually triages (H1 "Triage",
  GHSA accepted-embargo). Traps actually encountered: "Triage (GHSA
  draft open)" = advisory state label, not a pipeline state -> `envoye`
  (a past PMTUD case); "waiting for triage" = waiting FOR triage,
  nothing received -> `envoye` (two past cases).

  Key rule: the counter-expertise justifying `pret` is **external**
  (another LLM with code access, currently DeepSeek). The self-written
  `CONTRE-EXPERTISE.md` by the report's author is not enough - that is the
  anchoring bias measured on the argo/ESO session (4/5 external reviews
  produced material corrections, including 2 CVSS). Detailed protocol:
  `harness/methods/contre-expertise.md` (external gate section).

  **Families** (`family` + `family_role`, added): several
  findings can be instances of the same bug class that the
  program asks to report in ONE single bundle report (a known program convention: "bundle those
  instances and submit as one report"; same for systemic families). `family_role=primary` = the finding whose
  report carries the bundle (the only submittable one);
  `family_role=instance` = covered by the primary's report, never
  submitted alone. Effects:
  `queue` moves the instances of "Prets a envoyer" to a dedicated
  group, `rank`/`list` annotate them `fam=<slug>:<role>`, `submit`
  warns, `validate` requires exactly 1 primary per (program, family) and
  flags active families without a primary. The kanban displays
  only one card per family (the primary, with its instances
  as a badge); an instance without a displayed primary stays visible. The
  status stays `pret` for instances (their analysis is done;
  only the report is shared).
- **technique**: id, titre, component, description, gives, needs.
- **submission**: finding_id, program, reference (#<report-id>, email
  , GHSA-xxxx), submitted_at, status, final_status, notes.
- **upstream_ref**: finding_id, kind (issue | pr | cl | cve | ghsa),
  url, relation (doublon | fix_pending | fix_merged | precedent |
  surveille), status (open | merged | closed | wontfix), notes.
  Replaces the "doublon #80902", "CL 816160 pending", "PR net#264"
  scattered in the verdicts; `findings.py watch` is the view.
- **audit** (backlog lead): id, program, title, repo_path, commit_ref,
  scope, not_audited (explicitly not audited remainder), status,
  next_step, priority.

## Generated views (replace the hand-edited tables)

| Generated view | Content |
|---|---|
| `data/export/kanban.html` | findings dashboard, statuses, scores, submissions - only kept view |

Cleanup : the derived YAML/MD views (`findings_conditions.yaml`,
`findings-golang.yaml`, `submissions.yaml`, `data/synthese/`, `INDEX.md`,
`SYNTHESE.md`) were deleted - no live consumer (neither agent nor
script), they cost 5 generators at pre-commit. The JSON DB remains the
only source; the kanban is the only view.

## CLI (`harness/scripts/findings.py`)

```bash
findings.py add <id> --program ghsa --cvss 5.3 --repro code
findings.py set <id> status=contre_expertise cvss=5.3
findings.py score <id> # shows the calculation details
findings.py rank --program ghsa # sort by composite score
findings.py rank --status contre_expertise --limit 3 # top of a lane
findings.py rank --status contre_expertise,candidat --limit 10
findings.py queue # "what to do next" per state
findings.py watch # unresolved upstream monitoring
findings.py coverage # coverage of the techniques corpus
findings.py export # validate + save (no longer returns views)
```

**Selection within a lane**: `rank` accepts `--status` (comma-separated
list) and `--limit N` in addition to `--program` (now
optional). It is the reference command to answer "what are the
N highest scores of lane X"; do not rewrite an ad-hoc Python
script (cf. [`backlog-triage.md`](backlog-triage.md) §Usage).

## PoC strategy

Two levels:
1. **In-repo PoC** (new default): `private-reports/<id>/poc/` with
   go.mod + test. Versioned with the finding, reproducible after
   losing the clone. For Go libs: dedicated module with `replace`
   pointing to the local clone + pinned version.
2. **In-package PoC** (when internal access is needed, e.g. `p.afe`):
   kept in the clone, BUT a copy of the file + repro command
   committed in the report (`repro/poc_test.go` + `repro/README.md`).
   Rule: a finding without a committed PoC does not enter `contre_expertise`.

3. **Repro level before `contre_expertise`**: the CE reviews the FINAL
   package; a "repro to redo" round-trip defeats its purpose.
   Choose the level according to the program BEFORE promoting:
   - **Program with reward on real infra** (GCP VRP, MSRC/Azure, AWS,
     any program where the bounty is judged on managed infra): mandatory live
     repro on the real service (GKE, AKS, EKS...). An
     in-package test on fake/fake-GCE is not enough; it remains a hint of
     `candidat`, not a final repro. Type case: cloud-provider-gcp ->
     repro on a real GKE cluster before sending to CE.
   - **HackerOne Kubernetes**: repro on a real cluster required; kind
     counts (it runs the real component), a throwable kubeadm
     (Hetzner) if the bug touches kubelet/runtime/cloud IAM.
   - **GHSA / project route** (cri-o, argo-cd, openbao, talos, ESO...):
     code repro sufficient IF it exercises the real path (real binary,
     real transport, real handler; not a mock of the bug). Still to be judged
     per finding: high impact or environment-dependent mechanism
     (scheduler, cloud, LUKS/TPM hardware) -> real-cluster repro
     recommended before CE; when in doubt, stay in `candidat` and
     note "live repro required" in the README.

## Usage rules (to be respected by the LLM and the human)

- **Never** edit `data/export/findings.json` by hand.
- Every mutation: `findings.py add/set/rm`; the kanban regenerates at
  commit (pre-commit hook -> `kanban.py`).
- The CLI validates on every write: unknown field, invalid enum, bound
  0-2, broken FK -> refusal with the complete list of errors.
