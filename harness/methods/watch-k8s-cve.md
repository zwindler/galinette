# watch-k8s-cve - watch the official Kubernetes CVE feed

`harness/scripts/watch-k8s-cve.py` consumes the official channel for
kubernetes core CVEs, which a GHSA watcher cannot see by construction
(kubernetes core CVEs are not GHSA; they arrive as issues on
`kubernetes/kubernetes` labeled `official-cve-feed`, aggregated in the
official feed).

- **Primary source**: the official JSON Feed
  `https://k8s.io/docs/reference/issues-security/official-cve-feed/index.json`
  (one item per CVE; fields `id`, `summary`, `date_published`, `status`, `url`,
  `_kubernetes_io.issue_number`). **Fallback**: GitHub API
  `repos/kubernetes/kubernetes/issues?labels=official-cve-feed&state=all`
  (CVE ids extracted from titles; one issue can cover several CVEs).
- For every CVE not seen yet, the script enqueues a `postmortem-cve-<id>` task
  (type `watch`) with the standard questions: sweep coverage? package read?
  why no finding? concrete process action?
- **Golden rule**: a public CVE is **never submitted**. The script never creates
  findings nor submissions - it only produces process postmortems, so that the
  next bugs are not missed.

## Usage

```bash
python3 harness/scripts/watch-k8s-cve.py               # delta since last run
python3 harness/scripts/watch-k8s-cve.py --dry-run     # print, no enqueue, no state write
python3 harness/scripts/watch-k8s-cve.py --no-enqueue  # print + write state
python3 harness/scripts/watch-k8s-cve.py --all         # re-evaluate all unseen CVEs
python3 harness/scripts/watch-k8s-cve.py --baseline 2026-11-01   # baseline override
```

State: `data/watch-k8s-cve-state.json` (`cves` = ids already seen, `meta` =
metadata cache, `baseline`, `last_run`).

## Baseline (anti-spam)

On the first run, every CVE published before the baseline date is recorded
**without** a postmortem: retro-postmortems of the whole history would be
noise. The baseline defaults to `2026-12-09` (when the watcher started) and is
overridable per run with `--baseline YYYY-MM-DD` or globally with
`watchers.baseline_date` in harness.yaml:

```yaml
# harness.yaml
watchers:
  k8s_cve_feed: true            # set false to disable the watcher
  baseline_date: 2026-12-09     # optional
```

## Cadence

Daily cron (see [EXTENDING.md](../../README.md) section 6):

```
41 5 * * * cd /path/to/repo && python3 harness/scripts/watch-k8s-cve.py >> /tmp/watch-k8s-cve.log 2>&1
```

Make sure `watch`-type tasks route to a lane that someone actually consumes
(`routing.types` in harness.yaml, or `--lane` on enqueue) - otherwise the cron
piles up tasks in a lane nobody drains.

## Limits

- The feed lists only CVEs **announced** by the security response committee; a
  fixed-but-not-yet-announced CVE appears only at announcement time.
- CVEs of components outside `kubernetes/kubernetes` (ingress controllers, CSI
  drivers, dashboards...) also appear in the official feed: their postmortem is
  then often "out of scope / repo not audited", which is expected.
- The GitHub issues fallback is subject to the unauthenticated API cap
  (~60 req/h); it is only used when the official feed is unreachable.
