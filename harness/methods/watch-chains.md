# watch-chains — chain analysis over all claims

`harness/scripts/watch-chains.py` treats chainability as a **property of the primitive**, not a manual label. It walks **all** claims in `data/claims.json` (dormant, dead, promoted — not only those carrying `revive_on: chain-partner`), classifies them by primitive, applies chain rules, and produces scored **chain candidates**. Motivation: a complete chain is often worth more than its links — a single low-impact claim becomes an escalation when two primitives of the same component compose.

## What it produces

1. **Primitive classification** (keywords over titre / component / claim / impact / configuration_necessaire / reach / scenario / classe / ceiling_rationale): `path-traversal`, `symlink-follow`, `root-write`, `fd-leak`, `handle-ownership`, `toctou`, `seccomp-notif`, `memory-writable`, `ssrf`, `argv-injection`, `cache-poison`, `cred-leak`, `authz-bypass`.
2. **Component**: `target_repo` (`org/repo`), else an `org/repo` named in the `component` field, else the id prefix. Two claims chain only when they share the same component; **repos are never mixed**.
3. **Chain rules** (ordered steps of primitives, one distinct claim per step; the default set is overridable via `watchers.chain_rules` in `harness.yaml`):
   - `traversal-symlink-rootwrite` / `traversal-rootwrite` / `symlink-rootwrite` / `toctou-symlink-rootwrite` / `toctou-rootwrite` → root-owned file write;
   - `fdleak-handle-seccomp` / `fdleak-handle` → handle takeover (orchestrator/executor);
   - `ssrf-ssrf-cred` / `ssrf-cred` → credential theft via an internal endpoint;
   - `argv-rootwrite`, `argv-cred`, `cache-poison-cred`, `cache-poison-argv`, `authz-cred`, `authz-rootwrite`, `memwritable-fdleak-handle`, `memwritable-handle`.
4. **Score 0-10**: base points per covered step (2 → 3.5, 3 → 4.5) + link quality (status: dormant 1.0 > promoted 0.6 > dead 0.2, plus the single-claim CVSS ceiling, plus a `chain-partner` bonus), capped at 10. Claims killed as `false-positive`, `duplicate`, `upstream-fixed` or `mitigated` never chain.

Outputs: `data/export/chain-candidates.json` (classified primitives, rules, scored chains with per-step detail and verification verdicts) and `data/watch-chains-state.json` (ids + scores of the previous run, for the delta, plus verify verdicts).

## Mechanical auto-verification

Every kept chain gets a `verification` field, computed on the **local git clone** of its component's repo. Clone resolution is config-driven (`sources:` in `harness.yaml`): explicit `sources.repos` map (`org/repo` → absolute clone path) first, then discovery by scanning `sources.root` (depth 2) for `.git` directories and matching `git remote get-url origin`.

- **Reference** = `target_commit` of the oldest link when the clone knows that sha (≥ 8 hex chars), else the clone HEAD (flag `on_head`).
- **Cited refs** = each `file:line` mentioned in the claim text (`component`, `claim`, `impact`, `configuration_necessaire`), resolved in the clone under common prefixes (`src/`, `pkg/`, `cmd/`, `internal/`, `staging/src/k8s.io/`); `git log -3` runs on each resolved file.
- **Verdicts**:
  - `LIKELY-FIXED` — every cited file is gone from the tree, or the last commit touching a cited file is a security fix (`security`, `cve-…`, `ghsa-…`, `fix the race/leak/…`, `sanitize`…);
  - `STALE` — the ref is older than `watchers.chain_stale_days` (default 60) **and** no cited file has a commit after the ref (code unchanged since the audit);
  - `INSUFFISANT` — no resolvable `file:line` (the verify task then judges on text);
  - `NO-CLONE` — no local clone for the component;
  - `STILL-PLAUSIBLE` — otherwise.
- **Enqueue**: a `STILL-PLAUSIBLE` chain with `score >= --verify-threshold` (default 7.0) enqueues one `chain-verify-<component>-<rule>` task (type `audit`, routed via `routing.types`/pool). Bounds: `--verify-limit` (default 5 tasks/run), one task per set of claims (rule variants over the same links are competing hypotheses). Anti-duplicate: if the id is already queued, skip. `--no-verify` disables verification entirely.

The verdict is only a mechanical filter (is the code still there?); whether the chain truly crosses its boundary is judged by the verify task.

## Absolute rule: no automatic revive

The script **never writes to `claims.json`** and never creates findings or submissions. A chain is a **candidate**. Revival follows the existing gate (`harness/methods/spec-claims-db.md`): check that the claims really compose (not two alternative paths to the same sink), run threat-model (`threat-model-check.md`) + program policy + class dedup, then `python3 harness/scripts/claims.py revive <id> --trigger chain-partner` and enqueue the repro.

## Usage

```bash
python3 harness/scripts/watch-chains.py                 # delta + enqueue one watch task if new chains >= threshold
python3 harness/scripts/watch-chains.py --dry-run       # print only: no json, no state, no enqueue
python3 harness/scripts/watch-chains.py --no-enqueue    # write json+state, enqueue nothing
python3 harness/scripts/watch-chains.py --all           # ignore state: all chains >= threshold count as new
python3 harness/scripts/watch-chains.py --threshold 8   # enqueue threshold (default 7.0, or watchers.chain_threshold)
python3 harness/scripts/watch-chains.py --explain <id>  # detail of one chain (+ verification), id = <component>::<rule>
python3 harness/scripts/watch-chains.py --no-verify     # no verification, no chain-verify tasks
python3 harness/scripts/watch-chains.py --verify-threshold 6 --verify-limit 10
python3 harness/scripts/watch-chains.py --top 50
```

Enqueue: a single task `chain-watch-candidats` (type `watch`; its lane comes from `routing.types` in `harness.yaml`, e.g. `{watch: r0}`) carrying the top new chains and the evaluation instructions. Anti-duplicate: `queue.py add` refuses an existing id; the next run takes the next free id (`chain-watch-candidats-2`, …). `--dry-run` writes nothing at all.

Config keys read (via `config.load_config()`, all optional): `sources.root`, `sources.repos`, `watchers.chain_threshold`, `watchers.chain_rules`, `watchers.chain_verify_threshold`, `watchers.chain_verify_limit`, `watchers.chain_top`, `watchers.chain_stale_days`. CLI flags override config values.

## Cadence

Daily cron, like the other watchers:

```cron
47 5 * * * cd /path/to/repo && python3 harness/scripts/watch-chains.py >> /tmp/watch-chains.log 2>&1
```

`watch-chains.py` rewrites the export before enqueueing, so the watch task always sees the current state.

## Known limits

- Keyword classification: a claim can inherit a primitive from its text (e.g. "credential" in the impact) without that being its mechanism. The watch task's triage is the only truth.
- One claim serves only one step of a rule; rule variants (e.g. `traversal-symlink-rootwrite` and `toctou-symlink-rootwrite`) may reuse the same links — they are competing hypotheses, not independent chains.
- `promoted` claims (already reported as findings) participate in chains: a `promoted + dormant` chain marks where a dormant claim would complement an existing report.
- Verification is mechanical and best-effort: truncated or approximate `file:line` citations resolve as `INSUFFISANT`, and a stale clone can mislabel a chain `STALE` — the verify task re-judges on the real code.
