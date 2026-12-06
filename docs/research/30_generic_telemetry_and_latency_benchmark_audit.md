# 30 — Empirical Audit of `agy-hq` Telemetry Coverage, End-to-End Hot-Path Benchmarks & Bottleneck Analysis

- **Date:** 2026-12-04
- **Task Scope:** `[Task:agy-hq] Latency telemetry & benchmarks` (`hq/latency-telemetry-bench`)
- **Companion Specification:** [RFC-0035: Unified Observability Infrastructure (`internal/obs` + `internal/obs/metrics`), Latency Views & Hot-Path Optimization](../design/0035-generic-telemetry-and-hot-path-optimization.md)
- **Related Documents:** [08 — Empirical Token Telemetry Audit](08_token_observability_and_telemetry.md), [25 — Forensic Audit of Token Math & Console UX](25_console_ux_and_token_observability_audit.md), [RFC-0012 (Token Observability)](../design/0012-token-observability.md), [RFC-0024 (Memory v2)](../design/0024-memory-v2-prediction-and-eval.md), [RFC-0025 (Pluggable Workspaces)](../design/0025-pluggable-workspace-providers.md), [RFC-0030 (Console UX & Token Calibration)](../design/0030-console-ux-token-audit.md)

---

## 1. Executive Summary

We audited all existing telemetry in `agy-hq` and ran multi-trial end-to-end benchmarks (`n = 5..15`, reporting `min / p50 / p95 / max`) plus sub-stage Go micro-profiles at live production Vault scale (**689** indexed conversations, **514** brain transcripts, **1,684** daily journal JSON files, **6.9 MB** monthly archive JSONL, **4.2 MB** `obs/index.json`, **117 KB** `summary_cache.json`, **12** managed git worktrees, and a **27 MB** `hq` binary).

**Five key findings:**

1. **Telemetry Is Fragmented and Missing Harness Visibility (§2):** Today `agy-hq` has only two narrow, non-reusable timing hooks: post-hoc transcript turn sums (`internal/obs/parser.go`, which drop LLM vs. tool splits during rollup and compute zero percentiles) and Channel Bridge webhook `LatencyMs` (`internal/channels/`). There is **zero** structured telemetry for hooks, CLI commands, spawns, console hydration, daemon ticks, cache hit/miss ratios, guard decisions, index sizes, or lock contention—and **zero** latency visibility in `hq_console_live.html`.
2. **Why Telemetry Must Be a Generic Leaf Primitive, Not a Latency Silo:** `internal/obs` sits high in the import DAG (`obs -> kernel -> routing`, `store`, `transcript`), so low-level packages (`store`, `vault`, `kernel`, `approvals`, `watcher`, `monitors`) cannot emit metrics into `obs` without import cycles. A zero-internal-dependency leaf package (`internal/telemetry`) exposing three universal primitives—**timers/distributions**, **counters**, and **gauges**—lets latency be the first-class primary use case while unifying cache hit ratios, spawn outcomes, guard denials, queue depths, and storage sizes on one tiny append-only JSONL pipeline.
3. **One Function Accounts for ~75% of Console & Status Latency (`475.2 ms`):** `kernel.InspectWorktrees` inside `kernel.UnifiedSurfaceEntries` spawns **~16–20 serial `git` subprocesses per worktree** (~200+ `git` calls across 12 worktrees, including `git cherry` patch-ID diffs and 2–3× redundant `rev-parse` / `symbolic-ref` calls) on every `hq status`, `hq console`, `SessionStart`, `Stop`, and `hq spawn`.
4. **Pure Hook Handlers Are Fast (`0.56–23 ms`), but Post-Hook Console Sync Inflates Them 15×–40×:** `HandlePreToolUse` takes `0.56 ms`, `HandleSessionStart` (task) takes `6.4 ms`, and `HandleStop` takes `23.1 ms`—yet synchronous `SyncMarkdownConsoleForHook` turns `SessionStart`, `Stop`, and `{{HQ_SYNC}}` into **212–422 ms** on stub worktrees and **~700–900 ms** on 12 real worktrees. Worse, `HandleStop` writes a journal file + `tasks.json` immediately before `SyncMarkdownConsoleForHook`, guaranteeing a **100% `summary_cache.json` miss** on every turn stop.
5. **Three Low-Complexity Secondary Leaks Add Another ~230 ms per Cold Invocation:**
   - `plugin.Status` (`41.1 ms` inside `doctor.RunWithObs`) SHA-256 hashes **54 MB** of `hq` binaries even though `doctor` never inspects `BinaryInSync`; `rsi.GetStatus` adds `30.7 ms`.
   - `ReconcileFrontDeskFromTranscript` (`38.6 ms`) keeps its stamp cache in memory only, rescanning the full Front Desk transcript on every cold CLI/hook invocation (and Front Desk `SessionStart` scans it twice, or falls back to full `LoadOrRefreshIndex`).
   - Cold `obs.LoadOrRefreshIndex` (`105–158 ms`) re-reads and unmarshals all **1,684** journal JSON files (`37.2 ms`) and the **6.9 MB** `archive/*.jsonl` (`15.8 ms`, uncached even inside the long-lived daemon!).

---

## 2. Existing Telemetry Inventory & Gap Audit

| Area | Current Instrumentation | Gaps Identified |
|---|---|---|
| **Transcript Turns** (`internal/obs/parser.go`, `obs.go`, `hooks/stop.go`) | `TurnMetrics` records `llmLatencyMs`, `toolLatencyMs`, `humanWaitMs`, `activeLatencyMs` (post-hoc timestamp diffs; 250 ms fallback, 180 s LLM cap). Surfaced in `hq obs`, `hq obs top --sort=latency`, `hq obs inspect`, and daily journal entries. | `TokenRollup` & `WindowBreakdown` drop `LLMLatencyMs` and `ToolLatencyMs`, store only raw sums (no `p50`/`p95`/`max`), and expose nothing in `DashboardSummary` or Console UI. |
| **Channel Bridges** (`internal/channels/`) | `LatencyMs` recorded on inbound events, outbound deliveries, and callbacks. | Isolated in `channels` ledger; not queryable alongside harness or turn metrics. |
| **Hooks** (`SessionStart`, `PreToolUse`, `Stop`; no `PostToolUse` registered) | None. | No wall time, no handler vs. `SyncMarkdownConsoleForHook` split, no timeout-hit counter, no `PreToolUse` allow/deny/force_ask telemetry. |
| **CLI & Spawning** (`cmd/hq/`, `internal/kernel/spawn.go`, `ls_client.go`) | Quota ledger counts daily spawns & 429 fallbacks only. | Zero command latency, zero LS vs. `agentapi` latency/split, zero worktree-add or `checkCascadeStep1Error` poll timing. |
| **Console / WebUI / `doctor`** (`internal/webui/`, `internal/doctor/`) | None. | Zero `SyncMarkdownConsole` stage timings, zero `/api/state` or `/api/obs` HTTP latencies, zero `summary_cache.json` hit/miss counters. |
| **Daemon & Proactive Loop** (`cmd/hq/ops_cli.go`, `watcher/`, `monitors/`, `pulse/`) | Trigger cursors store timestamps & error strings only. | Zero tick duration (`fast`, `cron`, `monitor`, `pulse`, `heartbeat`), zero gatekeeper subprocess duration, zero head-of-line queue lag visibility. |
| **Obs Index, Memory Search & Store Locks** (`obs/`, `vault/search.go`, `store/`) | None. | Zero `LoadOrRefreshIndex` / `SearchMemory` latency or doc counts, zero `index.json` / `summary_cache.json` size gauges, zero `store.With` flock wait tracking. |

---

## 3. End-to-End Benchmark Measurements

### 3.1 CLI Commands & Live WebUI (Read-Only on Production-Scale Vault)

| Command / Endpoint | `n` | min | p50 | p95 | max | Primary Cost Driver |
|---|---:|---:|---:|---:|---:|---|
| `hq version` | 15 | 10.9 ms | **11.8 ms** | 17.8 ms | 28.6 ms | Go binary startup (`ResolveRoot`+`Vault` = 0.02 ms) |
| `hq vault-path` | 15 | 10.9 ms | **11.4 ms** | 12.0 ms | 12.1 ms | Go binary startup + `BackfillFrontDesk`/`RecordLiveLS` |
| `hq daemon status` | 10 | 16.2 ms | **16.9 ms** | 18.4 ms | 18.9 ms | `systemctl --user show` (`5.8 ms`) |
| `hq tasks --active` | 15 | 17.7 ms | **18.2 ms** | 19.0 ms | 19.8 ms | Fast JSON load |
| `hq obs` (warm `index.json`, cold proc) | 7 | 104.0 ms | **104.8 ms** | 107.7 ms | 107.8 ms | `index.json` unmarshal + full journal & archive scan |
| `hq obs top --limit=10` | 7 | 103.2 ms | **105.3 ms** | 110.1 ms | 111.3 ms | Same cold `LoadOrRefreshIndex` path |
| `hq models` | 10 | 125.2 ms | **132.2 ms** | 136.4 ms | 137.0 ms | Calls `obs.BuildSummaryReport("7d", "model")` (~105 ms) |
| `hq memory search "routing"` (all layers) | 10 | 132.8 ms | **134.8 ms** | 143.7 ms | 147.1 ms | `journal` layer = **102.6 ms** (76%); `notes` = 39.5 ms; `facts,topics` = 17.3 ms |
| `hq doctor` | 7 | 248.4 ms | **261.8 ms** | 296.1 ms | 309.4 ms | `obs` rebuild + `plugin.Status` (41 ms) + FD scan (39 ms) + `rsi` (31 ms) |
| **`hq status`** | 15 | 631.6 ms | **637.6 ms** | 671.8 ms | 744.2 ms | Synchronous `SyncMarkdownConsole` (`InspectWorktrees` = 475 ms) |
| `agentapi --help` (baseline) | 15 | 95.7 ms | **99.1 ms** | 102.8 ms | 107.5 ms | **8.4×** heavier binary startup than `hq` |
| WebUI `GET /api/state` (15s cache hit) | 10 | 1.1 ms | **1.2 ms** | 1.6 ms | 1.6 ms | 267 KB cached JSON |
| WebUI `GET /` (Console HTML) | 10 | 3.2 ms | **3.7 ms** | 4.6 ms | 4.7 ms | 446 KB HTML render |
| WebUI `GET /api/obs` | 10 | 19.2 ms | **21.6 ms** | 29.9 ms | 33.0 ms | Bypasses `loadStateCached` & `summary_cache.json` |

### 3.2 Hooks, Console Hydration & Spawn Dry-Runs

*(Measured on a cloned production-scale Vault with stub worktrees; add **`+475 ms`** on live Vaults with 12 real git worktrees whenever `SyncMarkdownConsole` runs.)*

| Path | `n` | p50 | p95 | max | Pure Handler (excl. Console Sync) |
|---|---:|---:|---:|---:|---|
| `hook pre-tool` (task `read_file` / `write_file` / `run_command`) | 15 | **11.1–12.2 ms** | 12.1–12.6 ms | 13.1 ms | **0.56 ms** (`hooks.json` `sh -c` adds +0.4 ms) |
| `hook pre-tool` (FD `read_file` research cap) | 15 | **19.4 ms** | 20.1 ms | 20.2 ms | Reads + rewrites `front_desk_turn.json` |
| `hook pre-tool` (`{{HQ_SYNC}}` md / html, warm) | 7 | **211.7–214.4 ms** | 216.2–336.7 ms | 355.1 ms | **8.74 ms** (rest is redundant post-sync) |
| `hook session-start` (task conv) | 7 | **212.1 ms** | 227.5 ms | 234.0 ms | **6.37 ms** (`hooks.json` `find` check adds +3.1 ms) |
| `hook session-start` (FD conv) | 7 | **349.7 ms** | 462.5 ms | 510.3 ms | Falls back to `LoadOrRefreshIndex` when transcript empty (**4.57 s** cold re-parse spike) |
| `hook stop` (task conv, guaranteed cache miss) | 7 | **421.9 ms** | 438.5 ms | 445.3 ms | **23.12 ms** (~890 ms on 12 real git worktrees) |
| `hq console` (`summary_cache.json` HIT / MISS) | 7 / 5 | **202.9 / 316.9 ms** | 207.8 / 320.0 ms | 209.0 / 320.6 ms | +475 ms on 12 real git worktrees |
| `hq spawn --dry-run` (no worktree) | 10 | **491.2 ms** | 518.8 ms | 531.6 ms | `RegisterTask` invalidates `summary_cache.json` -> miss |
| `hq subagent --dry-run` | 10 | **292.5 ms** | 442.8 ms | 474.4 ms | Synchronous `SyncMarkdownConsole` |

### 3.3 Live Language Server RPCs & Git Worktree Ops

| Operation | `n` | min | p50 | p95 | max | Payload / Notes |
|---|---:|---:|---:|---:|---:|---|
| LS TCP dial (`isTCPReachable`) | 15 | 0.1 ms | **0.1 ms** | 0.4 ms | 1.2 ms | Loopback |
| LS `GetUserStatus` (`resolveModelEnumLive`) | 10 | 0.9 ms | **0.9 ms** | 8.7 ms | 15.0 ms | 33 KB |
| LS `GetCascadeTrajectory` (unary) | 10 | 9.9 ms | **10.4 ms** | 14.3 ms | 14.3 ms | 1.6 MB |
| LS `GetAllCascadeTrajectories` (fallback) | 5 | 140.1 ms | **184.3 ms** | 231.9 ms | 237.3 ms | 218 KB |
| `git worktree add` (repo scale) | 7 | 61.9 ms | **62.3 ms** | 63.9 ms | 64.3 ms | Isolated local clone |
| `git worktree remove --force` | 7 | 11.0 ms | **11.2 ms** | 12.0 ms | 12.2 ms | Isolated local clone |

Direct LS RPCs are **~10× faster** than spawning `agentapi` (`99.1 ms` startup alone). However, `checkCascadeStep1Error` (`internal/kernel/ls_client.go:1172`) polls `GetCascadeTrajectory` up to `4 × 120 ms` (`~360+ ms`) when Step 1 is not yet running.

---

## 4. Sub-Stage Profiling Breakdown (Production-Scale Vault)

### 4.1 `SyncMarkdownConsole` / `loadStateWithObsMaxAge`

| Sub-Stage | Measured Time | Share |
|---|---:|---|
| `kernel.UnifiedSurfaceEntries` (`InspectWorktrees` × 12 worktrees) | **475.22 ms** | Dominant (~61% on miss, ~77% on hit) |
| `obs.BuildDashboardSummary` (cache MISS / warm in-mem / cache HIT) | **157.71 ms** / `38.62 ms` / `1.04 ms` | 100% miss after `Stop` & `RegisterTask` |
| `doctor.RunWithObs` (with precomputed `obsSum` / `nil`) | **89.34 ms** / `126.56 ms` | `plugin.Status` `41.1 ms` + `rsi.GetStatus` `30.7 ms` + `GetDaemonInfo` `5.8 ms` |
| `kernel.ReconcileFrontDeskFromTranscript` (cold process) | **37.61 ms** | Uncached full-file JSONL scan across processes |
| `RenderStaticConsoleHTML` (397 KB HTML, 148 KB bootstrap JSON) | **9.39 ms** | Fast (`StateBootstrapJSON` = `0.35 ms`) |
| `ListTasks + FilterLayer1 + Cold`, `BuildMemoryDashboard`, `Goals/Outbox`, `TodayJournals` | **4.4 / 3.8 / 2.9 / 2.0 ms** | Healthy |
| `approvals.*`, `watcher.InspectStatus`, `buildScheduleSummaries`, `channels`, `delegates`, `worktree.List` | **< 0.6 ms each** | Negligible |

### 4.2 `obs.LoadOrRefreshIndex` (Cold Process, 689 Conversations)

| Sub-Stage | Measured Time | Root Cause |
|---|---:|---|
| `scan journal/*/*.json` (1,684 files `ReadFile + Unmarshal`) | **37.17 ms** | `journalByDate` cache is in-memory only; rebuilt every CLI process |
| `loadCachedIndex` (`4.4 MB` `index.json` `Unmarshal`) | **27.21 ms** | Full monolith unmarshal even for summary-only reads |
| `json.Marshal(idx)` (when dirty) | **25.14 ms** | Full monolith rewrite on every single transcript update |
| `scan journal/archive/*.jsonl` (`6.9 MB`, 1,658 lines) | **15.79 ms** | Zero caching—even inside the long-lived daemon! |
| `enrichAndBuildDAG` | **9.12 ms** | Reasonable |
| `scan brainDir` (514 transcripts `ReadDir + Stat`) | **3.45 ms** | Fast |

---

## 5. Ranked Bottleneck Matrix (Impact vs. Complexity)

| Rank | Bottleneck | Measured Cost | Impact / Complexity | Recommended Fix |
|---:|---|---:|---|---|
| **1** | `InspectWorktrees` serial git storm (`worktree_sync.go:446`) | **475 ms** / sync | **Massive / Low–Med** | Deduplicate git queries per worktree/repo, parallelize with bounded pool, cache per-worktree status keyed by `.git` HEAD/index/refs mtimes. |
| **2** | Synchronous `SyncMarkdownConsole` on hooks & 60+ CLI cmds (`main.go:334,368,381,385`) | **200–850 ms** / call | **Massive / Low** | Delegate async refresh to running `hq daemon` wake channel; skip redundant post-sync on `{{HQ_SYNC}}`; remove sync side-effect from read-only `hq status`. |
| **3** | Uncached journal/archive scans & `summary_cache.json` bypasses (`obs.go:721`, `models_cli.go:92`, `webui.go:307`) | **105–158 ms** cold | **High / Low–Med** | Persist per-date & archive mtime/size hint cache, cache `archive/*.jsonl` in memory, route `hq models` & `/api/obs` via `BuildDashboardSummaryCached`. |
| **4** | `doctor.RunWithObs` waste (`plugin.go:1096`, `proposer.go:992`) | **89 ms** / sync | **High / Very Low** | Skip 54 MB binary SHA-256 hashing in `doctor` (or stat-check), deduplicate `GetDaemonInfo`, use fast cached check mode during console renders. |
| **5** | Uncached `ReconcileFrontDeskFromTranscript` & double FD scan (`front_desk.go:623`, `obs.go:1516`) | **39 ms** (+**140 ms–4.5 s** on FD start) | **Med–High / Very Low** | Persist reconciled transcript `(size, modNano)` in `front_desk.json`; read FD context tokens from `summary_cache.json` / tail scan. |
| **6** | `hq memory search` 1,684-file journal scan (`vault/search.go:162`) | **103 ms** (76% of search) | **Medium / Medium** | Maintain a compact rolling journal search digest file instead of opening 1,684 JSON files per query. |
| **7** | Sequential daemon `select` loop (`cmd/hq/ops_cli.go:158`) | Head-of-line blocking (unmeasured) | **Medium / Low–Med** | Instrument every tick/gatekeeper first; run slow ticks (`cron`, `monitor`, `pulse`) in single-flight goroutines like `triggerWorkspaceMaintenance`. |
