# watch-ghsa - diff published advisories vs the local corpus

`harness/scripts/watch-ghsa.py` lists, for every repo in `watchers.ghsa_repos`
(harness.yaml), the GHSA security advisories published on that repo (the repo's
`security/advisories` page - the `affects=` API filter misses unindexed
advisories) and classifies each new one against the local corpus:

- **SUBMITTED**: the GHSA id already appears in the findings `submissions` -> nothing to do.
- **CORPUS**: a local finding with the same id prefix shares significant words with the advisory summary -> check manually whether it is an internal duplicate that was never submitted.
- **MISS**: nothing in the corpus -> **potential false negative** -> the script enqueues a `postmortem-<ghsa>` task (type `watch`).

This is the only harness mechanism that detects **false negatives** (bugs an
audit missed): a public advisory on an audited repo that we never found.

A new advisory that matches a **dormant claim with `revive_on=upstream-cve`**
(same finding-id prefix, or a `target_repo` equal to the advisory's repo) also
enqueues a `watch-<ghsa>` requalification task: an agent reads the advisory and
judges whether the published primitive requalifies the claim (same mechanism,
same component, or a shared engine primitive that raises the ceiling - a claim
killed for a low ceiling can become critical when a neighboring CVE proves the
primitive), then revives it by hand with
`claims.py revive <id> --trigger upstream-cve --why ...`. **No automatic revive.**

Golden rule for both task types: a public CVE/GHSA is **never submitted** (too
late). Watch tasks never create findings or submissions - they are process-only.

## Configuration

```yaml
# harness.yaml
watchers:
  ghsa_repos: ["org/repo", ...]     # repos to watch (required)
sources:                            # optional, enriches task prompts
  root: "/path/to/audit-clones"     # clones discovered via `git remote get-url origin`
  repos: {"org/repo": "clone-dir"}  # explicit org/repo -> clone mapping
```

Finding-id prefixes are derived from the repo slug (`org/argo-cd` -> `argo-cd`,
`argocd`), so keep finding ids prefixed with the repo slug when you add a repo.

## Usage

```bash
python3 harness/scripts/watch-ghsa.py                 # delta since last run
python3 harness/scripts/watch-ghsa.py --all           # re-evaluate everything (no enqueue)
python3 harness/scripts/watch-ghsa.py --repo argo-cd  # a single project
python3 harness/scripts/watch-ghsa.py --dry-run       # no enqueue, no state write
python3 harness/scripts/watch-ghsa.py --no-enqueue    # classify only, still writes state
```

State: `data/watch-ghsa-state.json` (seen advisory ids per repo + a metadata
cache). The unauthenticated GitHub API is capped at ~60 req/h, so advisory
metadata (summary, severity, date, CVE) is fetched once and cached in the state
file; only missing entries are fetched on later runs.

## Handling a MISS

The enqueued postmortem task asks: was the vulnerable component inside a
sweep's scope, was it read, was there a dormant claim on it - and if partially
seen, why did we not go all the way? It must end with a concrete process action
(widen the next sweep, add a wontfix class, fix a routing). Write the postmortem
in the area's notes file and, if the pattern generalizes, a rule in the audit
protocol method. If the bug was ours and is still unfixed/unpublished, pick it
back up as a finding.

## Cadence

Daily cron (see [EXTENDING.md](../../README.md) section 6):

```
17 5 * * * cd /path/to/repo && python3 harness/scripts/watch-ghsa.py >> /tmp/watch-ghsa.log 2>&1
```

plus ad-hoc after each audit session on a watched repo.

## Limits

- Only advisories published **on the watched repo** (repo-owned GHSA) are seen;
  advisories that merely *affect* the repo surface through the global advisory
  database, not this script.
- Kubernetes core has its own channel (official CVE feed), consumed by
  [watch-k8s-cve.md](watch-k8s-cve.md); other forges (e.g. a self-hosted
  instance's own security releases) are out of scope for this script - a known
  gap, an extension would scrape those release pages too.
- The advisory listing scrapes github.com pages (not rate-limited) with a
  shallow API fallback; the metadata cache absorbs the ~60 req/h API cap.
