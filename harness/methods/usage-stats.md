# Usage statistics (usage-stats.py)

Status: **ADOPTED (v1)**.
Companions: [`task-stats.md`](task-stats.md) (durations/claims), `data/usage/README.md`
(schema of the canonical CSV ledger).

## 1. Problem

Worker consumption is spread across runtimes and historical traces (ACP exports,
Devin session exports, legacy Vibe exports, OpenCode sqlite DB, OpenRouter
activity exports, one-shot calibration responses, local gateway meta.json).
Reading only one source undercounts tokens and double counts when two sources
describe the same session. We need one offline, regenerable, git-versioned
ledger with explicit provenance and estimated/measured separation.

## 2. Tool: `harness/scripts/usage-stats.py`

```bash
usage-stats.py                    # rebuild data/usage/usage.csv + summary + COVERAGE.md
usage-stats.py --verify           # sanity checks + compare committed CSV with fresh scan
usage-stats.py --dry-run          # print totals only, write nothing
usage-stats.py --summary          # print totals by runtime/model only
usage-stats.py --self-test        # offline parser/dedupe/sanity fixture
usage-stats.py --devin-csv FILE --runs-dir DIR --vibe-dir DIR \
  --opencode-db FILE --openrouter-csv FILE --calibration-dir DIR \
  --sources-dir DIR --out CSV --summary-out JSON --coverage-out MD
```

All sources are optional; missing files/DBs are skipped. No network access, no
secrets: only counters and non-secret routing metadata (session id, model,
provider, task/lane/title, provenance path, notes).

## 3. Inputs (auto-detected, override with flags)

- `data/devin-usage.csv`: one row per Devin CLI session (CSV generated from the
  local sessions.db by a consumer-local exporter).
- `data/runs/acp/**/export.json`: ACP worker exports for any runtime. Handles
  camelCase (`inputTokens/outputTokens/thoughtTokens/cachedReadTokens`) and
  snake_case/OpenAI-style usage keys; reads `lane`, `model`, `started_at`,
  `session_id`, `usage_update._meta.steps`.
- `data/runs/vibe/**/export.json`: legacy Vibe worker exports (snake_case usage,
  `config.active_model`, `steps`, and `subagents[]` usage). Subagents become
  separate child rows with `parent_session_id`.
- `~/.local/share/opencode/opencode.db` (or `$OPENCODE_DB`): `session_v2` rows
  (model JSON, token counters, cost, parent_id, title/time_created; assistant
  message count as `requests`).
- `data/stats/openrouter-activity.csv`: one row per generation (prompt,
  completion, reasoning, cached, cost_total, provider/model/app).
- `data/calibration/**/*.usage` and `**/response.json`: one-shot API traces.
- `data/**/meta.json`: gateway responses carrying a `usage` object.
- `data/usage/sources/*.jsonl` (optional): compact archived snapshots/estimates
  (`kind` = `acp_export`, `vibe_legacy`, `opencode_session`, `estimate`),
  useful when local runs/DB are git-ignored or absent on a fresh clone.
- `data/usage/channels.json` (optional): rename the generic `meta.json` channel
  (`{"meta_json": {"runtime": "...", "provider": "..."}}`).

## 4. Dedupe

- ACP `runtime=devin` session_id already in `devin-usage.csv`: CSV row wins
  (full Devin CLI session total); ACP export enriches `task`/`lane` only.
- ACP `runtime=opcode` session_id already in OpenCode DB: DB row wins
  (includes child sessions/thought tokens); ACP export enriches `task`/`lane`;
  token deltas are reported in `COVERAGE.md`.
- Archived snapshots vs live disk/DB: live wins by path/session_id; `record_id`
  is unique across the ledger.
- No network or fabricated rows: `completeness=estimated`/`estimated=1` is used
  only for documented extrapolations (e.g. an `estimate` source record).

## 5. Outputs and sanity checks

- `data/usage/usage.csv`: canonical rows (schema in `data/usage/README.md`).
- `data/usage/usage-summary.json`: totals by runtime/provider/model/source/month,
  sources scanned, dedupe counts, gaps, sanity checks and column coverage.
- `data/usage/COVERAGE.md`: human report; optional project notes appended from
  `data/usage/coverage-notes.md`.
- `--verify` re-runs sanity checks on both committed and fresh rows and compares
  them (tolerant only to documented live growth/enrichment of OpenCode DB rows,
  and reports new rows as drift). Exit status is non-zero on failure.

`kanban.py` reads the canonical CSV when present (aggregating totals and
`by_runtime`) and falls back to scanning ACP exports when the ledger is absent.
The pre-commit hook does not regenerate the ledger automatically (live sources
change continuously); run `usage-stats.py` when you want to refresh the snapshot
and commit it if your repo keeps the ledger, or keep it local/gitignored.
