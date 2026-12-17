# Task statistics (task-stats.py)

Status: **ADOPTED (v1)**.
Companions: [`usine.md`](usine.md) (the factory lanes), [`queue.md`](queue.md)
(task queue), [`spec-kanban-json.md`](spec-kanban-json.md) (exported views).

## 1. Problem

The factory runs many ACP worker tasks across lanes. Without measurement
there is no answer to: which lanes / task types are slow (tasks to split),
and which lanes actually produce claims (tasks that drift without
producing)? Two signals are needed: **wall-clock duration** and **claims
created per run**.

## 2. Tool: `harness/scripts/task-stats.py`

```bash
task-stats.py                          # writes data/export/task-stats.json
task-stats.py --dry-run                # prints the JSON to stdout, writes nothing
task-stats.py --runs DIR --queue FILE --claims FILE -o FILE   # override inputs
```

### Inputs

- **Runs**: `data/runs/acp/<task>-a<attempt>[-fb<N>]/export.json`, written
  by `acp-worker.py` per attempt (`started_at`, `ended_at`, `lane`). One
  task = one logical run: minutes span from the first attempt's start to
  the last attempt's end (attempts and runtime fallbacks pooled).
- **Task metadata**: `data/queue.json` - a task's `statut`, and the
  `claims_created` field (`{"n": ..., "ids": [...]}`) that `acp-worker.py`
  records on `fait` tasks (diff of claim ids before/after the task).
- **Claims**: `data/claims.json` - used only as a staleness check: a task
  whose recorded claim ids have all disappeared is discarded (its diff is
  no longer reliable).

A task's **type** is the prefix of its id before the first dash
(`repro-`, `ce-`, `admit-`, `intake-`, `audit-`, `report-`, `watch-`, ...),
matching the factory task types of `queue.py`.

### Output: `data/export/task-stats.json`

- `overall`, `lanes[]`, `lane_types[]` (lane x type), `slow_types[]`:
  duration stats per group - `n`, `med`, `mean`, `p90`, `max` in minutes.
- `claims.overall`, `claims.lanes[]`, `claims.lane_types[]`: over the
  `fait` tasks that are instrumented - `n`, `instrumented`, `claims_total`,
  `claims_per_run`, `claims_per_min` (medians), `zero_pct` (% of runs that
  produced no claim).
- `verdict`: global level (`ok` | `split`) + `targets` - every lane, or
  lane x type with n >= 3, whose **median exceeds `threshold_min` (60)**.

## 3. Reading the stats

- **Duration**: a lane x type whose median exceeds 60 min is a task too
  big - split it (narrower scope, explicit bounds in the prompt, or a
  `--budget-tokens` cap). `p90`/`max` show the tail; `med` is the robust
  signal.
- **Claims throughput**: `claims_per_run` and `claims_per_min` per lane x
  type show what actually produces knowledge. Backlog detection: a type
  whose long tasks report fewer claims/min than its short tasks is
  drifting (the agent burns time without output) - investigate before
  splitting.
- **Instrumentation caveat**: tasks without `claims_created` (older runs,
  non-`fait` tasks) are counted in durations but excluded (`null`) from
  the claims medians; `instrumented` vs `n` shows the coverage of the
  metric.

## 4. Hard rules

- Read-only over runs and queue: the script never writes to
  `data/runs/`, `data/queue.json` or `data/claims.json`; the only write is
  the single output file (`--dry-run` writes nothing).
- A task with several attempts counts once, spanning all attempts (a
  requeued task is re-measured at its next run by the worker).
- The stats are an aggregate signal, not a per-task judgment: never
  kill or reprioritize an individual task from these numbers alone.
