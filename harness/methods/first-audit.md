# First audit on a brand-new program (template)

Copy this into your first `queue.py add` prompt (type `intake` or `audit`):

```
Intake for program <program-id> (channel: <h1|ghsa|vendor|public>).
Target: <org/repo> (official clone only), audited at commit <sha>.
Scope: read the program's policy page first (scope, wontfix classes,
severity matrix) and record it in data/programs/<program-id>.yaml
(threat_model, wontfix_classes, repos, repro hints).
Then sweep the attack surface package by package and enqueue one
`audit-<area>` task per package with: entry points, trust boundaries,
and the 3 most promising hypotheses per package as claims
(`claims.py add <id> --target <org/repo> --component...`).
Do NOT repro yet: intake produces claims + coverage, nothing else.
```

Minimal program profile to create first (`data/programs/<id>.yaml`):

```yaml
id: <id>
label: <human label>
repos: ["org/repo"]
threat_model:
  recognized: # boundaries the project treats as security
    - "<one line per recognized boundary>"
  excluded: # explicitly out of scope (policy, maintainers, advisories)
    - "<one line per exclusion>"
  notes: "<optional context, links>"
wontfix_classes:
  - id: <class-id>
    match: "<condition or pattern that matches the class>"
    verdict: wontfix # or informative / duplicate
    evidence: ["<maintainer verdict, issue or advisory URL>"]
repro_hints: [] # target-specific repro tooling hints
h1_weakness_dropdown: [] # only for HackerOne: CWE-xx values accepted by the form
# note: report_file / sections / zip_required / cwe_check / title_limit belong
# to program_meta.<id> in harness.yaml (HackerOne example in
# data/programs/hackerone.example.yaml and the commented block in
# harness/config.example.yaml). Run `python3 harness/scripts/programs.py validate`
# after editing profiles.
```

HackerOne programs use `report_file: hackerone.md` and the checked headings
`[Affected Component, Weakness, CVSS v3.1 - HackerOne UI, Title, Description, Impact]`
(see `harness/methods/format-soumission.md`; `data/programs/hackerone.example.yaml`
is a copyable starting point).

## Single-lane setups

With only one auditor lane (`routing.pool: [r1]`), route the CE tasks there too:

```yaml
routing:
  default: auto
  pool: [r1]
  types: {ce: r1}   # ce-* tasks are auto-enqueued on findings.py set status=contre_expertise
```

Otherwise the `ce-*` task is picked cross-lane by r1 and self-blocks on the
model != author invariant. `intake` and `promptgen` tasks route to `r0`, and
`ce` tasks to `ce` by default: define those lanes in `lanes:`, or override them
explicitly through `routing.types`.
