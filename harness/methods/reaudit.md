# Re-audit delta (already-covered target, code has moved)

Status: **ADOPTED (v1)**.
Companions: [`spec-claims-db.md`](spec-claims-db.md) (coverage = the answer
to "already covered at this commit?"), [`usine.md`](usine.md) (the planner
lane splits tasks), [`queue.md`](queue.md) (task mechanics).

## 1. Problem

A program already audited ships a new release (or you want a fresh pass):
re-running the full sweep wastes the existing coverage and re-finds the
same things; doing nothing misses the new code and lets `pret` findings
rot on an obsolete base. The delta is the right scope: **what changed since
the last coverage** + **revalidation of what we already know on what
moved**.

## 2. Tool: `harness/scripts/reaudit.py`

```bash
reaudit.py targets                      # inventory: coverage, claims, clone per target
reaudit.py status  --target org/repo    # baseline vs clone HEAD, claims by status
reaudit.py locate  --target org/repo    # resolved clone path
reaudit.py diff    --target org/repo [--from SHA] [--to SHA] [--clone P]
                   [--fetch] [--max-files N] [--out PATH]
```

`diff` writes `data/audits/<target>/delta-<date>.md` (+ `.files.txt` full
listing, + `.json` structured) with the sections:

- **Baseline and coverage** (commits per audit date, the chosen baseline
  marked).
- **Raw delta** (most touched directories, added files = never-audited code,
  security-flavored files).
- **Affected findings** (status / cvss / program / touched files).
- **Affected claims** (grouped by status).
- **Dormant claims touched - revive evaluation hints** (see below).
- **Zones with no prior knowledge** (changed files matching no
  claim/finding/coverage, clustered by directory).
- **Suggested plan** for the planner lane.

### Baseline resolution

Baseline = the coverage row with the freshest audit date, resolved to a
commit in the clone (chosen automatically). Resolving one coverage row:
direct `target_commit` SHA; a symbolic ref (`master`, tag) resolved via the
date of its **`source_file`** (first commit of the audit plan/report in
this repo = conservative bound), falling back to the row's `date`;
unresolvable rows are excluded with a warning. Priority: `--from` >
`audit_baselines[target].commit` > resolved coverage > `audit_baselines
[target].date` > error. `audit_baselines` is read from the top level of
`harness.yaml`, or nested under `sources:` / `watchers:`.

### Arrival

`origin/HEAD` of the clone by default (freshest upstream ref after a
fetch; local `HEAD` if no remote), `--to <ref>` for anything else.
`--fetch` runs `git fetch --all` first (opt-in: fetch is slow on big
repos).

### Join

Every changed file is joined with `claims.json` (`component` -> path
tokens) and `findings.json` (`component`), by '/'-aligned path-segment
spans. Claims with a `target_repo` different from the target are excluded
(generic paths would collide across repos); claims without `target_repo`
are included but marked `?`. Coverage `scope` tokens also count as matches.

### Clone resolution (config-driven)

```yaml
sources:
  root: "/dir holding the audit clones"   # scan base for auto-discovery
  repos: {"org/repo": "/abs/clone/path"}   # explicit map, wins over the scan
```

Without a `sources.repos` entry, clones are auto-discovered by scanning
`.git` directories under `sources.root` (default: the parent of this
repo, depth 2) and matching the normalized origin URL to `org/repo`. The
legacy top-level `audit_repos:` map is still honored as a fallback. Use an
explicit entry when the upstream org was renamed (alias) or the clone
lives outside the scanned directories. `--clone <path>` overrides
everything for one run.

### Dormant claims touched = revive evaluation, never auto-revive

When the join surfaces `dormant` claims whose component changed in the
delta, the report does not just list them: it classifies the change into
candidate triggers - an entrypoint/route/dispatch file modified is a
`new-reach` candidate, a config/constants file a `default-change`
candidate, a fix-like commit in the delta an `upstream-cve` candidate. If
one applies, the human/agent decides:
`claims.py revive <id> --trigger <t> --why '<commit/diff ref>'`.
Otherwise the dormant claim keeps sleeping, silently. **The tool never
mutates claims.json**: hints are report-only.

## 3. Protocol

1. **Prepare**: `reaudit.py status --target <repo>` - check the clone is
   sane and how far HEAD is ahead of the baseline. Fetch if needed
   (`diff --fetch` or a manual `git fetch`).
2. **Diff**: `reaudit.py diff --target <repo>` (or `--to origin/HEAD` if
   the clone was not fast-forwarded). The report is the deliverable.
3. **Plan (planner lane)**: consume the report -> `audit` tasks for the new
   zones (added files + directories without prior knowledge), `repro` /
   `recheck` tasks for touched open findings, revive review for touched
   dormant claims (candidates above).
4. **Execute**: the hard rules below.
5. **Close**: `coverage-add` at the NEW commit for every zone actually
   re-swept; update `version_env`/`reserve` of revalidated findings;
   findings whose bug got fixed upstream -> appropriate `findings.py set`
   status + `claims.py kill --reason upstream-fixed` for twin claims.

## 4. Hard rules

- **The delta is the scope.** Never re-sweep an unchanged covered zone
  "to double-check". Exception: a massive diff (> ~40% of files or an
  announced upstream refactor) -> human decision, not a planner-lane
  exception.
- **Touched open finding = mandatory revalidation** before submission or
  program reply: the code moved, the draft may be stale (silent upstream
  fix, moved sink, changed required role). Statuses concerned: `candidat`,
  `contre_expertise`, `pret`, `envoye`, `triage`, `fixe`, `hold`.
- **Touched dormant claims**: evaluate `revive` only if the diff adds what
  was missing (`new-reach`, `new-primitive`, `default-change`,
  `upstream-cve`) - the file having changed is not enough.
- **`coverage-add` = append-only at the new SHA**: never a new row on a
  floating ref (`master`/tag) when a SHA is available (resolve it with
  `git rev-parse` in the clone). A zone not re-swept gains no row.
- **Multiple baselines**: coverage rows resolve into commit groups (by
  audit date); the report lists each group and flags those strictly older
  than the baseline = zones with their own delta (`diff <zone-commit>..
  <arrival>`). For a more conservative view, rerun with `--from <older
  commit>` or lower the baseline in `audit_baselines`.
- **Matching = hint, not proof**: path spans can match a neighboring file
  or a generic path. The report prioritizes reading; it never concludes
  without opening the file.

## 5. Use cases

- Post-release upstream on a bounty target: `diff` -> targeted pass
  instead of a full sweep.
- Before submitting a `pret` finding: check the audited code has not
  changed since (the draft is dated at the audited commit).
- Finding `envoye`/`triage`: the diff can show the upstream fix landing
  before the vendor patch -> triage argument.
- Dormant `unreachable` claim: a diff adding a reach in the same component
  is the `new-reach` trigger.
