# Backlog triage - human prioritization aid

> Applicability: **OSS bounty** (the score formula is calibrated on the dedup/wontfix risk of a public program). In closed-source, cf. SPEC.md §Applicability.

The composite score is a decision-support heuristic for the **human** who
decides which finding to submit or set aside. The factory never submits
reports on its own: agents may compute scores and render rankings to make the
backlog readable, but the final choice (and the trade-off between signal,
effort and disclosure) belongs to the human. The score does not replace the
CE verdict.

## Formula (v2)

```
score = 3 x CVSS - 1.5 x risque_doublon - 3.5 x risque_wontfix - 2 x discoverability
       (-100 if risque_doublon = 3 OR risque_wontfix = 3)
       (authoritative implementation: score_composite in findings.py)
```

- **CVSS**: realistic CVSS 3.1 score (0-10).
- **risque_doublon**: 0 (low), 1 (medium), 2 (high) - public upstream trace (`gh search`, CVE feed) - **3 (quasi-certain: the class already came back duplicate on the same repo; -100 penalty, buries the finding)**.
- **risque_wontfix**: 0 (low), 1 (medium), 2 (high), **3 (quasi-certain: direct maintainer precedent on the same class; -100 penalty, buries the finding)**.
- **discoverability**: 0-2 - probability that *another LLM auditor* has already posted the same finding. See below.

## Discoverability (inter-auditor duplicate risk)

Bounty platforms are saturated with massive LLM audits: the dominant risk is
no longer "upstream already fixed it" but "someone else has raked the same
surface with the same method". With unlimited submissions, what stays
expensive is **signal**. A Duplicate remains preferable to an
Informative/N.A.: the duplicate is neutral (real bug already known to the
program) while the informative hurts reputation. The result to avoid
absolutely remains **Informative/N.A.** So we estimate the finding's
visibility to the crowd:

```
discoverability = (depth + substrate + setup + class) / 4 [0-2]
```

| Signal | 0 | 1 | 2 |
|---|---|---|---|
| **depth** | cross-component chain >=2 hops (you must know both ends) | 2 intra-component steps | local bug, 1 function |
| **substrate** | feature <2 releases old or gated | 1-3 year old code | old, heavily-read stable code |
| **setup** | non-default or obscure grant/config | tooling grant (status, binding...) | pure `edit` / default |
| **class** | unprecedented primitive | variant of a known class | pure member of a known class (nil-deref, OOM-replicas, unbounded loop, secrets-in-logs) |

Expected consequences: panics/OOM in heavily-read controllers and unbounded
loops under pure `edit` lose points (very likely already posted by the
crowd); chains crossing two features, unprecedented primitives and recent
substrates climb. Corollary: an e2e-confirmed finding is a better candidate
than its severity alone suggests - the full chain is rarely in the
competitor's report.

## Usage (human review)

1. Assess `risque_doublon` via `gh search` issues/PRs + CVE feed.
2. Assess `risque_wontfix` via the [threat-model / docs check](threat-model-check.md) and prior maintainer verdicts.
3. Sort by decreasing score to order the human's review.
4. Negative or near-zero scores -> candidates to set aside or archive; the
   human makes the call.

The score orders the backlog, it is not an automatic gate: the human may
always pick a lower-scored finding (fresh primitive, strategic target, etc.).

## Selection within a lane (CLI)

To present the backlog in score order, use `findings.py rank` (never an
ad-hoc Python script):

```bash
python3 harness/scripts/findings.py rank --status contre_expertise --limit 3
python3 harness/scripts/findings.py rank --status contre_expertise,candidat --limit 10
python3 harness/scripts/findings.py rank --program ghsa
```

- `--status` takes a comma-separated list (valid statuses:
  `candidat, contre_expertise, pret, envoye, triage, fixe, ferme, hold`).
- `--program` is optional; `--limit N` bounds the displayed top.
- **Trap**: `score_composite` treats missing components
  (`risque_doublon`, `risque_wontfix`, `disc_*`) as 0, so a finding
  not yet triaged can show an inflated score (no penalty). Check
  with `findings.py score <id>` before relying on the rank; at equal
  score, prefer the finding whose components are filled in.

## Revive lesson (wave ->)

10 re-audits + 5 deep revivals, 0 submittable finding. Signal intact
(everything closed at home, nothing submitted), but high compute (~7M tokens
per repro+CE cycle). Post-mortem: "mechanism alive at HEAD"
does not predict submittability; all the killers (upstream spec =
specified behavior, policy exclusion, already-triaged class, default-off
flag) were visible before the repro. Consequence for triage:
a revived claim only goes to repro after threat-model check +
policy scan + class dedup written in the folder (cf. spec-claims-db.md
"Revive gate"); expensive triggers (`default-change`, `chain-partner`,
`new-primitive`) = concrete event only (flag actually flipped
in a release, partner admitted to repro). `upstream-cve` stays
as-is: code reading only, clean kills.
