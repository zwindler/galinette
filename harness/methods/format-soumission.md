# Submission report format

Single source of truth for writing submission drafts
(`hackerone.md`, `ghsa.md`, `msrc.md`, `aws.md`, `cloud-vrp.md`, `issue.md`).
AGENTS.md only carries the pointer; `report` tasks apply this
file. Live examples to look at before writing:
`private-reports/*/<file>` and `archive/`.

## Expected file per program

The report file per program is NOT hardcoded: it comes from
`program_meta.<program>.report_file` in harness.yaml (default
`report.md`). Common conventions: `hackerone.md` for HackerOne-style
programs, `ghsa.md` for GitHub advisories, `issue.md` for public
upstream reports.

## Content common to every report

- Line 1 `author:`, line 2 `llm-policy` (the AGENTS.md author-header / llm-policy rules).
- Everything is in the folder's `README.md` + `repro/` - do not reinvent
  the analysis, put it in submission shape. Move the content of the
  sections, do not rewrite it.
- CVSS = the finding's `cvss_vector` (authoritative). Exact CWE.
- Steps = the documented repro, ordered; no real secret or PII.
- `## Title` section: submission title, component + bug + impact
  (<=200 characters; H1: <=150, see below).
- `## Source` section: repo/asset URL + precise path or component -
  it is the answer to the portal field "which URL or repository".
- **Never a Suggested Mitigation/Fix section** - mitigation is
  left to the vendor.
- No off-portal sections ("Report description", "Bug location"...):
  their content merges into the mapped sections (description for
  mechanism+code location, steps for the live proof).
- Attribution/transparency line at the end of the file: **optional**,
  added only by the user when they deem it necessary
  (decision). Agents never add it automatically
  and never remark on it during pre-submission reviews.
- Forbidden LLM signature characters (the AGENTS.md characters rule):
  priority here, these files go to a third party.

## Content visible to triage = no internal references

The report goes to a third party without access to the repo. Forbidden in the
submission file (and in any attached file): absolute machine paths,
the consuming repo's name, `private-reports/`, `harness/`, internal finding IDs
(`k8s-*`, `k8sapi-*`...), references to internal
`CONTRE-EXPERTISE.md`/`README.md`. Attached evidence = **real
files**: zip `repro/` as `<finding-id>-repro.zip` at the root of the
folder and reference it by file name in Supporting Material; the Steps
commands must be executable by the triager (copy the `*_test.go`/script
into the upstream checkout's package at the audited commit, run `go test`/`python3`
on it - no `run-go-test.sh`, no internal absolute paths). The
internal READMEs keep their paths; it is the copies destined for the
report that must be clean. Dedup: cite only public artifacts
(upstream issues/PRs/CVEs/GHSAs).

## `hackerone.md` structure (user format,)

Imposed order: **component -> CWE -> CVSS (H1 buttons) -> Title ->
Description -> Impact**. Concretely: `Affected Component`/`Asset` +
`Component Version`, then `Weakness (CWE)`, then
`CVSS v3.1 - HackerOne UI`/`Severity`, then `Title`, `Description`
(Summary, Preconditions, Steps, Relationship/dedup, Supporting
Material/References), `Impact`.

**Title <= 150 characters** (rule added): the H1 form's title
field silently truncates beyond that - a 171-char title gets
cut mid-word. Aim for ~110-145 chars while keeping component + mechanism
+ impact.

For `report-lint.py`, list the checked headings in `program_meta.<program>.sections`
(the HackerOne example is `[Affected Component, Weakness, CVSS v3.1 - HackerOne UI,
Title, Description, Impact]`), with `report_file: hackerone.md`, `title_limit: 150`,
`cwe_check: true` and `zip_required: true`. See
`data/programs/hackerone.example.yaml` for the paired program profile.

## Agent-name lint scope

`report-lint.py` builds its agent-name detector (`AGENT_PATTERN`) from every
canonical label in `harness.yaml`: `authors:`, each `lanes.<lane>.model`, each
`runtimes:<name>` key, config defaults (`operator`, `unknown`, `legacy`) and a
built-in vendor list (`devin`, `vibe`, `glm`, `swe`, `deepseek`, `kimi`,
`claude`, `gpt`, `opus`, `gemini`, `qwen`, `mistral`). Runtime keys are included
on purpose; do not name internal runtimes/models in reports or repro-zip
comments. A match inside a path or URL segment (adjacent `/` or `\`, such as
`/tmp/opencode/sk`) is ignored as a path, and every FAIL message names the
label source (e.g. `source: runtimes.opencode`).

## cloud-vrp format (`cloud-vrp.md`)

- `The problem` = Vulnerability Description / Attack Preconditions /
  Reproduction Steps-POC (target + output).
- `Impact analysis` starts with "Who can exploit it" + post-exploitation
  impact in one sentence.

## Program anti-LLM policies

Follow the policy published by the target program (or recorded in the
consuming repo's local rules). The `llm-policy` tag remains mandatory on every
submission draft; see `AGENTS.md` / the consumer's local conventions for how a
specific program's policy is applied.

## Role of the CE on the report

The CE re-reads the folder in parallel and may correct the report **at the
margin** (figures, CWE, wording, compliance with this file). The
writer delivers an already-compliant version; the CE touches neither
`README.md` nor `CONTRE-EXPERTISE.md`.
