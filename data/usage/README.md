# Canonical token usage base (`data/usage/`)

Device-independent, offline, regenerable ledger of token consumption for every
worker/channel. No network, no secrets: only usage counters and non-secret
routing metadata. In private workspaces the generated outputs are local and
gitignored by default; run the script to build them (commit them only if they
contain no private session titles/paths).

## Files

- `data/usage/usage.csv`: canonical base, one row per session/run/generation or
  channel trace. Source of truth for kanban stats and notes.
- `data/usage/usage-summary.json`: generated totals by runtime, provider/model,
  source, month, plus sources scanned, dedupe counts, gaps and sanity checks.
- `data/usage/COVERAGE.md`: generated coverage report (dynamic sections) plus
  optional project notes from `data/usage/coverage-notes.md`.
- `data/usage/sources/*.jsonl`: optional compact snapshots/estimates for local
  sources that are not versioned (ACP exports from git-ignored `data/runs/`,
  legacy Vibe exports, OpenCode DB snapshot, explicit estimates). Format: one
  JSON object per line with `kind` = `acp_export`, `vibe_legacy`,
  `opencode_session` or `estimate`.
- `data/usage/channels.json` (optional): channel mapping, currently
  `{"meta_json": {"runtime": "...", "provider": "..."}}`.

## CSV schema

| column | meaning |
|---|---|
| `record_id` | stable unique key of the row (e.g. `devin:<session_id>`, `vibe:legacy:<session_id>`, `opencode:<session_id>`, `openrouter:<generation_id>`, `calibration:...`, `gateway:...`) |
| `date` | `YYYY-MM-DD` extracted from timestamp (empty when source has no timestamp) |
| `timestamp` | ISO-8601 timestamp as recorded by the source (UTC when the source is UTC; blank for untimed `.usage` traces) |
| `runtime` | `devin`, `vibe`, `opencode`, `openrouter`, `calibration`, `gateway` (or the runtime name configured in `channels.json`), or another local channel |
| `source` | `devin-usage-csv`, `acp-export`, `vibe-export`, `opencode-db`, `openrouter-activity`, `calibration-usage`, `calibration-response`, `meta-json`, `estimate` |
| `provider` | provider label from the source (e.g. `devin`, `mistral`, `opencode-go`, OpenRouter `provider_name`, gateway label) |
| `model` | model name/id as reported by the source |
| `session_id` | session/run/generation id from the source; for calibration runs the relative path/run name |
| `parent_session_id` | parent session id when known (OpenCode child sessions, legacy Vibe subagents) |
| `task` | ACP run/task directory name, calibration run name, OpenRouter app name, or gateway meta parent dir |
| `lane` | ACP lane when known |
| `title` | human title/session label when known |
| `input_tokens` | input tokens as reported by the source (semantics vary by source: OpenCode input excludes cache read; Devin input excludes cache read; OpenRouter/Vibe/Mistral prompt tokens may include cached reads; see notes per source) |
| `output_tokens` | output/completion tokens as reported |
| `reasoning_tokens` | thinking/reasoning tokens when reported (subset of output for OpenRouter/Mistral; separate counter for OpenCode) |
| `cached_read_tokens` | cache read tokens when reported |
| `cache_write_tokens` | cache creation/write tokens when reported |
| `requests` | steps/requests/messages count when known (Vibe steps, OpenCode assistant messages, OpenRouter = 1, etc.) |
| `cost_usd` | cost in USD when reported by the source; blank when unknown (subscriptions/metadata-only traces) |
| `source_file` | path/provenance of the local source file (relative to repo root when possible; archive records keep their original path) |
| `completeness` | `measured` or `estimated` |
| `estimated` | `0` / `1` flag matching `completeness` (1 only for extrapolated rows) |
| `notes` | per-row provenance/dedupe/source details |

Token columns are integers (0 when not reported). `cost_usd` is blank when the
source does not carry cost; never fabricated. `reasoning_tokens` may be a subset
of `output_tokens` depending on upstream semantics; it is never silently added
to output. The kanban headline uses `input_tokens + output_tokens` and also
shows reasoning/cached separately.

## Regeneration and verification

```bash
python3 harness/scripts/usage-stats.py            # rebuild CSV + summary + COVERAGE.md
python3 harness/scripts/usage-stats.py --verify   # sanity checks + exact diff vs committed CSV
python3 harness/scripts/usage-stats.py --dry-run  # print totals only
python3 harness/scripts/usage-stats.py --self-test
```

The script auto-detects the local sources (devin CSV, `data/runs/acp`,
`data/runs/vibe`, OpenCode DB at `$OPENCODE_DB` or
`~/.local/share/opencode/opencode.db`, OpenRouter CSV, `data/calibration`,
`data/**/meta.json`, optional `data/usage/sources/*.jsonl`). All paths can be
overridden with CLI flags (`--devin-csv`, `--runs-dir`, `--vibe-dir`,
`--opencode-db`, `--openrouter-csv`, `--calibration-dir`, `--sources-dir`,
`--out`, `--summary-out`, `--coverage-out`, `--coverage-notes`). Missing sources
are skipped gracefully.

Dedupe:
- ACP runtime `devin` matched by `session_id` to `devin-usage.csv` -> CSV row
  wins (full Devin CLI session total), ACP export only enriches `task`/`lane`.
- ACP runtime `opcode` matched by `session_id` to OpenCode `session_v2` -> DB
  row wins (includes subagents/thought tokens), ACP export only enriches
  `task`/`lane`; deltas are reported in `COVERAGE.md`.
- Snapshot vs live files: on-disk exports and live OpenCode DB win over
  `data/usage/sources/*.jsonl`; remaining duplicates are prevented by
  `record_id`.

Sanity checks fail the run (non-zero exit) on duplicate `record_id`, missing
columns, negative tokens, unparseable dates/timestamps, missing
runtime/source/session, model coverage < 99%, impossible date range, or source
sums not matching the collected totals after dedupe.
