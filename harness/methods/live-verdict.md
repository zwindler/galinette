# live-verdict - sync live-repro verdicts into the findings/claims DBs

`harness/scripts/live-verdict-sync.py` is the automatic plumbing between a live
repro run and the databases. A live repro writes its verdict in
`private-reports/<id>/repro/live/LIVE-VERDICT.md`, with the verdict on the
first line: `POSITIF` (reproduced live) or `NEGATIF` (not reproduced live).

The script scans all those files and applies:

- **POSITIF** -> `findings.py set <fid> status=contre_expertise` (the `reserve`
  field keeps the verdict line) + `queue.py ce-add <fid>` to enqueue the
  counter-expertise task. (`findings.py set` already auto-enqueues `ce-<fid>`
  on the transition; the explicit `ce-add` is a no-op when the task exists.)
- **NEGATIF** -> `findings.py set <fid> status=ferme final_status=informative`
  + `claims.py kill <claim> --revive default-change`: the claim goes
  **dormant** (not dead) and is re-swept if the default configuration changes.

Idempotent: only findings still in status `candidat`/`hold` are touched - a more
advanced status means already handled (by a human or a previous run), so the
script can be re-run safely.

Note on the kill reason: `claims.py` validates `--reason` against its fixed
`DEATH_REASON` list. The script first tries `live-verdict-negatif`; if the
schema rejects it, it falls back to `config-dependent` (the live verdict showed
the surface absent from the default-managed deployment) with the
`live-verdict-negatif` provenance kept in `--detail`, plus
`--revive default-change`.

## Usage

```bash
python3 harness/scripts/live-verdict-sync.py           # dry-run (default): prints what would change
python3 harness/scripts/live-verdict-sync.py --apply   # execute the changes
```

## Cadence

Run ad-hoc after a live repro session (or on a cron a few times a day):

```
*/20 * * * * cd /path/to/repo && python3 harness/scripts/live-verdict-sync.py --apply >> /tmp/live-verdict.log 2>&1
```

A POSITIF verdict moves the finding into the counter-expertise pipeline (see
[contre-expertise.md](contre-expertise.md)); a NEGATIF verdict closes the
finding as `informative` and parks the claim as dormant - it is **not** a final
rejection of the bug class, only of this configuration.

## Limits

- The report folder slug must be the claim id (or the claim must carry
  `finding_id` pointing at the finding): `private-reports/<claim-id>/...`.
- Only the first ~40 lines of `LIVE-VERDICT.md` are scanned, first line first.
- The script never creates findings, never submits, and never revives claims -
  dormant claims with `revive_on=default-change` are re-evaluated by the normal
  sweep flow when defaults change.
