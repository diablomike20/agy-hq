# RFC-0033: Unified Observability Infrastructure (`internal/obs` + `internal/obs/metrics`), Latency Views & Hot-Path Optimization

- **Status:** Implemented (Rev 2 — Unified `internal/obs` + `internal/obs/metrics`)
- **Created:** 2026-12-04
- **Builds On:** [ADR-0002 (Go Microkernel Binary)](../decisions/0002-go-microkernel-binary.md), [RFC-0012 (Token Observability)](./0012-token-observability.md), [RFC-0025 (Pluggable Workspaces)](./0025-pluggable-workspace-providers.md), [RFC-0030 (Console UX & Token Calibration)](./0030-console-ux-token-audit.md)
- **Research:** [28 — Empirical Audit of `agy-hq` Telemetry Coverage, End-to-End Hot-Path Benchmarks & Bottleneck Analysis](../research/28_generic_telemetry_and_latency_benchmark_audit.md)

---

## 1. One-Page Summary (TL;DR)

Token usage, agent turn latency, and harness/OS runtime health should share **one single observability infrastructure (`internal/obs` + `<vault>/memory/obs/` + `hq obs` + Console UI)** rather than two parallel silos. Benchmarking our production-scale Vault (689 conversations, 1,684 journal files, 12 git worktrees) showed why runtime visibility matters: `hq status` takes **638 ms** (475 ms spent spawning ~200 serial `git` subprocesses in `InspectWorktrees`), pure `6–23 ms` hook handlers balloon to **212–890 ms** due to synchronous `SyncMarkdownConsole`, and `doctor` hashes **54 MB** of binaries on every render.

This RFC extends `internal/obs` with a pure-Go-stdlib leaf subpackage (`internal/obs/metrics`, zero `internal/*` imports) so **all** observability—tokens, cost, context watermarks, agent turn latency, hook/CLI/spawn/console/daemon latency, cache hit ratios, guard decisions, and resource gauges—flows through one metric schema, one aggregator/SLO engine, one cache (`summary_cache.json`), and one CLI/Console surface.

| Problem Today | Approved Design |
|---|---|
| **1. `internal/obs` only covers transcript tokens; low-level packages (`store`, `kernel`, `vault`) cannot emit runtime metrics without import cycles** | **Unified `internal/obs` + Leaf `internal/obs/metrics`:** Pure-stdlib leaf subpackage (`0` `internal/*` imports) with three universal primitives: **`Timer`** (latency/distributions), **`Counter`** (cache hits, hook decisions, spawn outcomes, errors), and **`Gauge`** (index/cache bytes, queue depths). Lock-free `O_APPEND` daily JSONL at `<vault>/memory/obs/metrics/YYYY-MM-DD.jsonl` (`<0.05 ms` process-exit batch flush, 14-day retention, strict non-PII attrs). |
| **2. Token rollups drop LLM vs. tool latency splits and percentiles; harness latency & operational SLOs are completely invisible** | **One Aggregation & SLO Spine (`hq obs metrics`, `hq obs latency`, `hq obs tokens`):** `internal/obs` projects transcript-derived token & turn-latency records (`agent.turn.*`) and pushed runtime records (`hook.*`, `cli.*`, `spawn.*`, `console.*`, `daemon.*`, `store.*`, `channel.*`) through the **same** `metrics.Aggregate` + `metrics.EvaluateSLOs` engine and caches both in `obs.DashboardSummary` (`summary_cache.json`), powering `hq obs`, `hq doctor`, and Console Ops/Tokens tabs. |
| **3. Unmeasured regressions made `hq status` (`638 ms`), `Stop` (`~850 ms`), `SessionStart` (`~700 ms`), and `hq obs` (`105 ms`) sluggish** | **Observability-Verified Hot-Path Fixes:** Ship M2A instrumentation first, then M2B–M2C: deduplicate/parallelize/cache `InspectWorktrees` (`475 ms → <15 ms`), delegate hook/CLI `SyncMarkdownConsole` to the running daemon (`Stop` `~850 ms → ~35 ms`), skip `doctor`'s unused 54 MB binary hash (`89 ms → ~12 ms`), persist Front Desk transcript & obs journal/archive caches, and accelerate journal search. |

---

## 2. What It Looks Like in Practice (Before vs. After)

### Example A — One Shared Observability Spine (Push + Pull Collectors)
```
  [Push] hooks / CLI / spawn / console / daemon / store / channels
           └──► internal/obs/metrics ──► memory/obs/metrics/YYYY-MM-DD.jsonl
                                                      │
  [Pull] Antigravity transcripts (incl. 0-hook /swarm)├──► internal/obs (Aggregate + SLOs + DashboardSummary)
           └──► internal/obs parser  ──► memory/obs/index.json        │
                                                                      ▼
                        hq obs [tokens | latency | metrics | top | inspect] · hq doctor · Console UI
```
- **Recording latency (primary use case) or counters/gauges in any package:**
  ```go
  span := metrics.Begin(vaultDir, "console.sync", metrics.Attr("trigger", "hook_stop"))
  span.Mark("unified_surface_ms", surfMs)
  span.Mark("doctor_ms", docMs)
  span.Attr("obs_cache", cacheResult) // "hit" | "miss"
  span.End(err)

  metrics.Count(vaultDir, "obs.summary_cache", 1, metrics.Attr("result", "hit"))
  metrics.Gauge(vaultDir, "obs.index.bytes", float64(size), "bytes")
  ```

### Example B — CLI & Console Experience
- **Today:** `hq obs` shows only summed `Active Latency` with no percentiles, no LLM vs. tool breakdown, and zero harness visibility.
- **With RFC-0033:**
  - `hq obs metrics --since=24h` (alias: `hq obs telemetry`) queries **all** recorded metrics (timers, counters, gauges, and optional `--include-turns` projected token/turn-latency metrics).
  - `hq obs latency --since=24h` shows a focused latency scorecard joining harness `timer` SLOs with agent turn `LLM vs. Tool` `p50/p95` by model and tier.
  - `hq doctor` evaluates `Harness Telemetry & SLOs` in `<2 ms` from `obs.DashboardSummary`; Console **Ops** tab renders a "System Telemetry & Latency (24h)" card and **Tokens** tab adds turn latency `p50`.

### Example C — Hot-Path Speedup Targets (Verified via `hq obs latency`)

| Hot Path | Measured Baseline (Real Vault) | Target After M2B–M2C |
|---|---:|---:|
| `hq status` | `637.6 ms` p50 | **`< 25 ms`** |
| `hq hook session-start` (task / FD) | `~690–825 ms` (w/ 12 worktrees) | **`< 25 ms`** |
| `hq hook stop` | `~890 ms` (w/ 12 worktrees) | **`< 40 ms`** |
| `hq hook pre-tool` (`{{HQ_SYNC}}`) | `~685 ms` (w/ 12 worktrees) | **`< 25 ms`** |
| `hq console` (sync) | `~680–790 ms` (w/ 12 worktrees) | **`< 60 ms`** |
| `hq models` / WebUI `GET /api/obs` | `132.2 ms` / `21.6 ms` | **`< 20 ms` / `< 2 ms`** |
| `hq obs` (cold proc, warm index) | `104.8 ms` | **`< 40 ms`** |

---

## 3. Technical Specification

### Pillar 1: Leaf Metrics Subpackage (`internal/obs/metrics`)

1. **Zero-Cycle Pure-Stdlib Leaf:** `internal/obs/metrics` imports **only Go stdlib** (`0` `internal/*` imports, `Gate H4-A` compliant). Every package from `internal/store` up to `cmd/hq` imports it cleanly.
2. **Unified `Record` Schema:**
   ```json
   {"ts":"2026-12-04T23:10:01.123Z","k":"timer","name":"hook.stop","v":24.3,"u":"ms","ok":true,"attrs":{"role":"task","sync":"delegated"},"sub":{"handler_ms":22.8,"wake_ms":1.5}}
   ```
   - `ts` (UTC RFC3339 ms), `k` (`"timer" | "counter" | "gauge"`), `name` (`<domain>.<metric>`), `v` (`float64`), `u` (`"ms" | "bytes" | "count" | "pct"`), `ok` (`*bool`), `attrs` (`map[string]string`), `sub` (`map[string]float64` for sub-phase timings inside one atomic line).
3. **Strict Non-PII Attribute Sanitizer:** `attrs` enforces low-cardinality lowercase keys and a strict ASCII allowlist `[a-zA-Z0-9_.:-]{1,48}` (dropping any value with spaces, paths, emails, phone numbers, control/ANSI/NUL/bidi bytes, or non-ASCII text); CLI command names in `cmd/hq/main.go` are mapped through a fixed known-command allowlist (unknown/typo commands collapse to `"other"`).
4. **Lock-Free Persistence & Incremental Tail Cache (`Gate H5-C` Safe):**
   - Daily append-only JSONL at `<vault>/memory/obs/metrics/YYYY-MM-DD.jsonl` (`0600`).
   - Short-lived CLIs/hooks batch in memory and flush in **one single `O_APPEND` write** on normal return and error exits (`finishCLITelemetry` / `dieIfErr` / `fatalf`, `<0.05 ms` overhead).
   - Long-lived `hq daemon` runs periodic `2s` background flushes (`metrics.EnableDaemonMode`) plus SIGTERM flush; disk JSONL remains the single source of truth across all processes (hooks, CLI, daemon), accelerated by an in-process incremental per-file byte-offset tail cache (`readFileRecordsIncremental`) and `DailyFilesStamp` memoization (`30s` TTL).
   - Fail-open on all I/O errors; `16 MiB/day` soft cap; `14`-day auto-pruning during daemon heartbeat; disabled via `HQ_TELEMETRY=0` or `HQ_OBS_METRICS=0`.

### Pillar 2: Shared `internal/obs` Projection, Latency Views & SLOs

1. **Instrumented Domains:**
   - `hook.*`: `hook.session_start`, `hook.pre_tool`, `hook.stop` (`sub: {handler_ms, console_sync_ms}`) + `hook.pre_tool.decision` counter.
   - `cli.*`: top-level `cmd/hq/main.go` allowlisted CLI timer (`attrs: {cmd}`, `ok=false` on fatal error exits).
   - `spawn.*`: `spawn.task`, `spawn.subagent` (skipped on `dryRun`, `sub: {ls_rpc_ms | agentapi_ms}`, `attrs: {path: "ls|agentapi", tier}`) + `spawn.outcome` counter.
   - `console.*` / `webui.*` / `obs.*`: `console.sync` (`attrs: {trigger}`, `sub: {reconcile_ms, unified_surface_ms, obs_ms, doctor_ms, render_html_ms}`), `webui.http` (`ok = status < 500`), `obs.summary_cache` (`result=hit|miss`, excluding periodic `/api/obs` polls), `obs.index_load`, `obs.index.bytes` gauge.
   - `daemon.*`: `daemon.wake`, `daemon.fast_tick`, `daemon.cron_tick`, `daemon.monitor_tick`, `daemon.pulse_tick`, `daemon.heartbeat`.
   - `store.*` / `memory.*` / `channel.*`: `store.lock_wait` (emitted strictly after lock release when `>= 5 ms`), `memory.search` (`sub` per layer + `docs` gauge), and `channel.delivery` / `channel.inbound`.
2. **Transcript Turn Projection (`internal/obs/metrics_bridge.go`):**
   - Preserve `LLMLatencyMs` and `ToolLatencyMs` in `TokenRollup` & `WindowBreakdown`, and compute per-turn `p50 / p95 / max` (active, LLM, tool) by model & tier.
   - `ProjectIndexMetrics(idx, since)` projects `obs/index.json` turns (with RFC3339Nano UTC normalized timestamps) as `metrics.Record`s (`agent.turn.uncached_tokens`, `agent.turn.cache_read_tokens`, `agent.turn.cost_usd`, `agent.turn.latency`, `agent.context.tokens`) into the exact same `metrics.Aggregate` engine (`0` duplicate disk storage).
3. **CLI, `hq doctor` & Console Surfacing:**
   - `hq obs metrics` (alias `hq obs telemetry`) + `hq obs latency` (`--since`, `--cat`, `--slowest`, `--json`).
   - Default SLO rules (`hook.pre_tool` p95 `< 50 ms`, `hook.session_start`/`stop` p95 `< 150 ms`, `console.sync` p95 `< 100 ms`, `cli.status` p95 `< 50 ms`, `daemon.fast_tick` p95 `< 500 ms`, `obs.summary_cache` hit `>= 80%`) cached in `obs.DashboardSummary.RuntimeMetrics` (reused when `MetricsFilesStamp` is unchanged) and surfaced in `hq doctor` (`NO_DATA` when disabled or collecting baseline, `PASS`, or `WARN`) + Console Ops/Tokens tabs.

### Pillar 3: Observability-Verified Hot-Path Optimizations

1. **`InspectWorktrees` Dedup, Parallelism & Stat Cache (`internal/kernel/worktree_sync.go`, `worktree_cache.go`):** Resolve `repoRoot`, `headSHA`, `branch`, and per-repo default refs once; inspect worktrees in parallel (`max 4`); cache display results (`10s` TTL, mode `0600`) in `memory/obs/worktree_status_cache.json` keyed by `.git` `HEAD`/`index`/local+remote branch refs + dir mtimes. Destructive callers (`PruneOrphanWorktrees`) call `InspectWorktreesWithOptions(..., InspectWorktreesOptions{NoCache: true})` so cleanliness is always verified live with `git`.
2. **Daemon-Delegated Async Console Sync (`internal/webui/console_sync_async.go`, `cmd/hq/main.go`, `internal/hooks/pre_tool.go`):** Loopback `POST /api/console-sync` (authenticated with `daemon_token` after `/healthz` verification, `250ms` debounced single-flight with panic recovery and per-vault render lock) lets hooks and read-only `hq status` trigger a ~1 ms async refresh when `hq daemon` is running (falling back synchronously when offline or in tests). Mutating `hq spawn` / `hq subagent` and cold `{{HQ_SYNC}}` missing-file pre-sync render synchronously, and `pre_tool.go` denies unhydrated `{{HQ_SYNC}}` rather than writing the literal placeholder.
3. **`doctor` & Front Desk Scan Fixes (`internal/plugin/plugin.go`, `internal/doctor/doctor.go`, `internal/kernel/front_desk.go`, `internal/obs/obs.go`):** Add `plugin.StatusOptions{SkipBinaryHash: true, DaemonInfo: &dInfo}` for `doctor`; persist reconciled transcript `(size, modNano)` in `memory/obs/fd_reconcile_stamp.json` (`0600`); serve `GetFrontDeskContextStatus` (with `FrontDeskTranscriptStamp` `brainDir` fallback) from `summary_cache.json` without rescanning runtime metrics.
4. **Persistent Obs Journal/Archive Cache & Fast Search (`internal/obs/journal_cache.go`, `internal/vault/search.go`, `internal/vault/entities_and_forget.go`, `cmd/hq/models_cli.go`, `internal/webui/webui.go`):** Persist per-date & `archive/*.jsonl` hints in `memory/obs/journal_hints_cache.json` (`0600`) and parsed hot journal search docs in `memory/obs/journal_search_cache.json` (`0600`), both keyed on full bucket `(dirModNano, fileCount, totalBytes, maxFileModNano)` with a `50ms` clock guard so in-place rewrites and `TaintedSession` flips invalidate immediately. `ForgetMemory` unconditionally purges all five derived cache files under `memory/obs/`. Route `hq models` & `GET /api/obs` through `BuildDashboardSummaryCached`.
5. **Non-Blocking Daemon Slow Ticks (`cmd/hq/ops_cli.go`):** Run `cronTicker`, `monitorTicker`, and `pulseTicker` behind `atomic.Bool` single-flight goroutines so slow gatekeepers/HTTP polls never stall `wakeCh` or `fastTicker`.

---

## 4. Phased Implementation Plan (`Gate H5-F` Safe)

- **New Dedicated Files:** `internal/obs/metrics/{metrics,sink,query,slo,metrics_test}.go`, `internal/obs/{metrics_bridge,journal_cache}.go`, `internal/kernel/worktree_cache.go`, `internal/webui/console_sync_async.go`, `cmd/hq/telemetry_cli.go`, and `internal/e2e/cuj55_unified_obs_metrics_test.go`.
- **Milestone 2A (Unified Obs Foundation):** `internal/obs/metrics`, `internal/obs` bridge + turn latency percentiles, harness instrumentation, `hq obs metrics`/`latency`, `hq doctor` SLO check, and `CUJ-55` E2E test.
- **Milestone 2B (P0 Hot-Path Wins):** `InspectWorktrees` dedup/parallel/cache, daemon-delegated async console sync + `{{HQ_SYNC}}`/`hq status` fixes, `doctor`/`plugin.Status` + Front Desk stamp fixes, and single-flight daemon slow ticks.
- **Milestone 2C (Obs, Search & Console UI):** Persistent journal/archive hint cache, `hq models` & `/api/obs` cache reuse, journal search cache, Console Ops/Tokens UI cards, and end-to-end before/after benchmark verification.
