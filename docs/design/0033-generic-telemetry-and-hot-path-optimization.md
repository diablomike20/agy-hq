# RFC-0033: Generic Telemetry Engine (`internal/telemetry`), Latency Observability & Hot-Path Optimization

- **Status:** Draft (Phase 1 Review)
- **Created:** 2026-12-04
- **Builds On:** [ADR-0002 (Go Microkernel Binary)](../decisions/0002-go-microkernel-binary.md), [RFC-0012 (Token Observability)](./0012-token-observability.md), [RFC-0025 (Pluggable Workspaces)](./0025-pluggable-workspace-providers.md), [RFC-0030 (Console UX & Token Calibration)](./0030-console-ux-token-audit.md)
- **Research:** [28 — Empirical Audit of `agy-hq` Telemetry Coverage, End-to-End Hot-Path Benchmarks & Bottleneck Analysis](../research/28_generic_telemetry_and_latency_benchmark_audit.md)

---

## 1. One-Page Summary (TL;DR)

Today `agy-hq` tracks LLM token usage well, but is blind to its own runtime health: there is **zero** telemetry for hooks, CLI commands, subagent spawns, console hydration, daemon ticks, cache hit rates, guard decisions, or lock contention. Benchmarking our production-scale Vault (689 conversations, 1,684 journal files, 12 git worktrees) immediately exposed why visibility matters: `hq status` takes **638 ms** (475 ms spent spawning ~200 serial `git` subprocesses in `InspectWorktrees`), pure `6–23 ms` hook handlers balloon to **212–890 ms** due to synchronous `SyncMarkdownConsole`, and `doctor` hashes **54 MB** of binaries on every render.

Rather than adding a single-purpose latency logger, this RFC introduces a **generic, pure-Go leaf telemetry engine (`internal/telemetry`)** where **latency measurement is the flagship use case**, alongside cache hit ratios, outcome counters, and resource gauges—followed by telemetry-verified fixes for the top hot-path bottlenecks.

| Problem Today | Proposed Design |
|---|---|
| **1. No shared telemetry primitive; `internal/obs` sits too high in the import DAG for `store`, `kernel`, or `vault` to emit signals** | **Zero-Dependency Leaf Package (`internal/telemetry`):** Pure Go stdlib (`0` `internal/*` imports) with three universal primitives: **`Timer`** (distributions/latency), **`Counter`** (rates/hits/errors/decisions), and **`Gauge`** (sizes/depths). Lock-free `O_APPEND` daily JSONL under `<vault>/memory/obs/telemetry/YYYY-MM-DD.jsonl` (`<0.05 ms` overhead, process-exit batch flush, 14-day retention, strict non-PII attribute contract). |
| **2. Latency is blind on harness paths and drops LLM/tool splits & percentiles on agent turns** | **Generic Query + Curated Latency View (`hq obs telemetry` & `hq obs latency`):** Generic `telemetry.Query` computes `count`, `ok%`, `p50/p95/p99/max`, counter ratios, and gauge trends across any metric. `hq obs latency` joins `timer` streams (`hook`, `cli`, `spawn`, `console`, `daemon`, `store`, `channel`) with transcript-derived `TurnMetrics` (upgrading `TokenRollup`/`WindowBreakdown` to keep `LLMLatencyMs`/`ToolLatencyMs` and turn `p50`/`p95`). Surfaced in `hq doctor` and Console Ops/Tokens tabs. |
| **3. Unmeasured regressions turned `hq status` (`638 ms`), `Stop` (`~850 ms`), `SessionStart` (`~700 ms`), and `hq obs` (`105 ms`) sluggish** | **Telemetry-Verified Hot-Path Optimizations:** Once `internal/telemetry` ships in M1, execute M2–M3 to cut `InspectWorktrees` (`475 ms → <15 ms`), offload hook/CLI `SyncMarkdownConsole` to the running daemon (`Stop` `~850 ms → ~35 ms`), remove `doctor`'s unused 54 MB binary hash (`89 ms → ~12 ms`), persist Front Desk transcript & obs journal/archive caches, and compact journal search. |

---

## 2. What It Looks Like in Practice (Before vs. After)

### Example A — Generic Telemetry API (Any Package, 1–3 Lines)
- **Latency (primary use case) with sub-phases in one atomic record:**
  ```go
  span := telemetry.Begin(vaultDir, "console.sync", telemetry.Attr("trigger", "hook_stop"))
  // ... work ...
  span.Mark("unified_surface_ms", surfDurMs)
  span.Mark("doctor_ms", docDurMs)
  span.Attr("obs_cache", cacheResult) // "hit" | "miss"
  span.End(err)
  ```
- **Counters & Gauges (non-latency telemetry on the exact same pipeline):**
  ```go
  telemetry.Count(vaultDir, "obs.summary_cache", 1, telemetry.Attr("result", "hit"))
  telemetry.Count(vaultDir, "hook.pre_tool.decision", 1, telemetry.Attr("decision", "deny"))
  telemetry.Gauge(vaultDir, "obs.index.bytes", float64(fileSize))
  ```

### Example B — CLI & Console Experience
- **Today:** `hq obs` prints a single summed `Active Latency: 42m10s` with no percentiles, no LLM vs. tool split, and zero visibility into why `hq status` or `Stop` hooks feel slow.
- **With RFC-0033:**
  - `hq obs telemetry --since=24h` lists all harness timers (`p50/p95/max`), counters (cache hit %, spawn `ls` vs. `agentapi` %, hook denial counts), and gauges (`obs.index.bytes`, `worktree.count`).
  - `hq obs latency --since=24h` renders a focused latency scorecard combining harness `timer` SLOs and agent turn `LLM vs. Tool` `p50/p95` by model/tier.
  - `hq doctor` flags any breached 24h SLO (`PASS` / `WARN`) in `<2 ms`.
  - Console **Ops** tab shows a compact "System Telemetry (24h)" card; **Tokens** tab adds LLM/Tool turn latency `p50/p95`.

### Example C — Hot-Path Speedup Targets (Verified by `hq obs latency`)

| Hot Path | Measured Baseline (Real Vault) | Target After M2–M3 |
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

### Pillar 1: Generic Leaf Telemetry Engine (`internal/telemetry`)

1. **Zero-Cycle Leaf Package Boundary:**
   - `internal/telemetry` imports **only Go stdlib** (`0` `internal/*` imports, `0` external deps per `Gate H4-A`). Any layer—including `internal/store`, `internal/vault`, `internal/kernel`, `internal/hooks`, `internal/obs`, `internal/webui`, `internal/doctor`, and `cmd/hq`—can record telemetry cleanly.
2. **Unified Record Schema (`Record`):**
   ```json
   {"ts":"2026-12-04T23:10:01.123Z","k":"timer","name":"hook.stop","v":24.3,"u":"ms","ok":true,"attrs":{"role":"task","sync":"delegated"},"sub":{"handler_ms":22.8,"wake_ms":1.5}}
   ```
   - `ts` (UTC RFC3339 ms), `k` (`"timer" | "counter" | "gauge"`), `name` (hierarchical `<domain>.<metric>`), `v` (`float64`), `u` (`"ms" | "bytes" | "count" | "pct"`, optional), `ok` (`*bool`, optional), `attrs` (`map[string]string`, optional), `sub` (`map[string]float64`, optional child phase timings attached to one parent record).
3. **Privacy & Low-Cardinality Contract (Zero PII):**
   - `attrs` accepts only bounded, low-cardinality enum tags (`role`, `cmd`, `path`, `result`, `decision`, `tier`, `schedule_id`, `trigger`, `cat`). Values are validated/truncated (`<= 64` chars, stripped of whitespace/paths); callers **never** pass prompts, file paths, conversation titles, emails, or user content.
4. **Lock-Free, Near-Zero-Overhead Persistence (`Gate H5-C` Safe):**
   - Stored as daily append-only JSONL at `<vault>/memory/obs/telemetry/YYYY-MM-DD.jsonl` (`0600` perms).
   - **Short-lived CLI/hook processes:** Buffer emitted records in memory and flush in **one single `O_APPEND` write** (`< 4 KB` POSIX atomic) via `defer telemetry.Flush()` in `cmd/hq/main.go`. Overhead: **`< 0.05 ms`**.
   - **Long-lived `hq daemon`:** Buffers in an in-process ring buffer (flushed every `2s` or 64 records) and serves live 24h rollups to `/api/state` and `/api/telemetry` with **0 disk reads**.
   - **Fail-open & bounded:** All I/O errors are silently swallowed (telemetry can never break a hook or command). A `16 MiB/day` soft file-size circuit breaker prevents runaway disk growth; files older than `14` days are pruned during `hq daemon` heartbeat and `hq obs compact`.
   - **Hermetic test isolation:** Automatically no-ops when `HQ_TELEMETRY=0` or when `vaultDir == ""` (tests point explicitly at `t.TempDir()`).

### Pillar 2: Latency & Operational Views Built on `internal/telemetry`

1. **Standardized Metric Catalog (First-Class Instrumentation Points):**
   - **Hooks (`hook.*`):** `hook.session_start`, `hook.pre_tool`, `hook.stop` (`timer` with `sub: {handler_ms, console_sync_ms}` + `hook.pre_tool.decision` `counter`). Fast `pre_tool` allows (`< 15 ms`) increment a lightweight counter or flush cleanly in 1 line (configurable `telemetry.min_pretool_ms` threshold if desired).
   - **CLI (`cli.*`):** Top-level `cmd/hq/main.go` `defer` timer for every subcommand (`attrs: {cmd}`).
   - **Spawning (`spawn.*`):** `spawn.task`, `spawn.subagent` (`timer` with `sub: {worktree_ms, ls_rpc_ms, step1_poll_ms, console_sync_ms}`, `attrs: {path: "ls|agentapi", tier}`) + `spawn.outcome` `counter`.
   - **Console & WebUI (`console.*`, `webui.*`):** `console.sync` (`sub: {unified_surface_ms, doctor_ms, obs_ms, render_html_ms}`), `webui.http` (`attrs: {route}`), `obs.summary_cache` `counter` (`result=hit|miss`), `obs.index.bytes` `gauge`.
   - **Daemon (`daemon.*`):** `daemon.wake`, `daemon.fast_tick`, `daemon.cron_tick`, `daemon.monitor_tick`, `daemon.pulse_tick`, `daemon.heartbeat`, `daemon.gatekeeper` (`attrs: {schedule_id, outcome}`).
   - **Storage & Memory (`store.*`, `memory.*`):** `store.lock_wait` (`timer`, emitted only when flock wait `>= 5 ms`), `memory.search` (`timer` + `sub` per layer + `docs_scanned` gauge).
   - **Existing Channels (`channel.*`):** Mirror existing `internal/channels` `LatencyMs` into `channel.delivery` / `channel.inbound` timers so bridges appear in the same view.
2. **Transcript Turn Latency Upgrade (`internal/obs`):**
   - Preserve `LLMLatencyMs` and `ToolLatencyMs` in `TokenRollup` and `WindowBreakdown`, and compute per-turn `p50 / p95 / max` latency (total, LLM, tool) per model and tier from already-parsed `TurnMetrics` (`0` extra transcript reads).
3. **Query CLI, SLO Budgets & Console Surfacing:**
   - `hq obs telemetry [--since=24h|7d] [--match=<glob>] [--kind=timer|counter|gauge] [--attr=k=v] [--json]`
   - `hq obs latency [--since=24h|7d] [--cat=hook|cli|spawn|console|daemon|turn] [--slowest=10] [--json]`
   - Default SLO budgets evaluated by `telemetry.EvaluateSLOs` (surfaced in `hq obs latency` and a single `Harness Telemetry & SLOs` check in `hq doctor`):
     - `hook.pre_tool` p95 `< 50 ms` · `hook.session_start` p95 `< 150 ms` · `hook.stop` p95 `< 150 ms`
     - `console.sync` p95 `< 100 ms` · `cli.status` p95 `< 50 ms` · `daemon.fast_tick` p95 `< 500 ms`
     - `obs.summary_cache` hit ratio `>= 80%`
   - **Console UI:** Ops tab adds a compact "System Telemetry (24h)" card (SLO health, cache hit %, spawn path split, slowest ops); Tokens tab adds LLM vs. Tool turn latency `p50/p95`.

### Pillar 3: Telemetry-Verified Hot-Path Optimizations

1. **`InspectWorktrees` Deduplication, Parallelism & Stat Cache (`internal/kernel/worktree_sync.go`, `worktree_cache.go`):**
   - Resolve `repoRoot`, `headSHA`, `branch`, and `candidateDefaultBranchRefs` **once** per worktree/repo instead of 2–3×; run worktree checks across a bounded worker pool (`min(4, len)`).
   - Add a lightweight disk+memory cache (`memory/obs/worktree_status_cache.json`) keyed by each worktree's `.git` `HEAD`, `index`, packed-refs/branch-ref mtime+size, and working-dir mtime (falling back to live `git` on mismatch or explicit `--fresh`).
2. **Daemon-Delegated Async Console Sync (`cmd/hq/main.go`, `internal/webui/console_md.go`, `internal/hooks/pre_tool.go`):**
   - When `hq daemon` is active (`IsDaemonActiveFast`), hooks (`SessionStart`, `Stop`) and mutating CLI commands trigger a fast non-blocking daemon console-sync wake (single local HTTP `POST /api/console-sync` with 50 ms timeout or dirty stamp file) instead of blocking synchronously for 400–850 ms; fall back to bounded in-process sync only when the daemon is offline.
   - Skip redundant `needsSync` after `{{HQ_SYNC}}` hydrates already-present console artifacts; remove the synchronous `SyncMarkdownConsole` side-effect from read-only `hq status`.
3. **Eliminate `doctor` & Front Desk Scan Waste (`internal/plugin/plugin.go`, `internal/doctor/doctor.go`, `internal/kernel/front_desk.go`, `internal/obs/obs.go`):**
   - Add `plugin.StatusOptions{SkipBinaryHash: true}` for `doctor` (eliminating 54 MB of unused SHA-256 hashing) and pass already-fetched `DaemonInfo` into `plugin.Status`.
   - Persist `(ReconciledTranscriptSize, ReconciledTranscriptModNano)` in `front_desk.json` so cold processes skip full Front Desk transcript scans when unchanged; serve `GetFrontDeskContextStatus` from `summary_cache.json` / tail scan before ever falling back to `LoadOrRefreshIndex`.
4. **Persistent Obs Journal/Archive Cache & Compact Journal Search (`internal/obs/`, `internal/vault/search.go`, `cmd/hq/models_cli.go`, `internal/webui/webui.go`):**
   - Persist per-date and `archive/*.jsonl` mtime/size journal hints in `memory/obs/journal_hints_cache.json` (and cache `archive/*.jsonl` in memory inside the daemon).
   - Route `hq models` (`7d` by-model stats) and `GET /api/obs` through `BuildDashboardSummaryCached`.
   - Maintain an append-only compacted journal search digest (`memory/journal/search_digest.jsonl`) updated on `Stop` so `hq memory search` reads 1 file instead of opening 1,684 `.json` files.
5. **Non-Blocking Daemon Slow Ticks (`cmd/hq/ops_cli.go`):**
   - Guard `cronTicker`, `monitorTicker`, and `pulseTicker` with `atomic.Bool` single-flight goroutines (matching `triggerWorkspaceMaintenance`) so slow gatekeepers or external HTTPS polls never stall `wakeCh` or `fastTicker`.

---

## 4. Phased Implementation Plan (`Gate H5-F` Safe)

All new logic lives in dedicated files to keep existing monoliths (`cmd/hq/main.go`, `internal/hooks/hooks.go`, `internal/kernel/kernel.go`, `internal/obs/obs.go`) safely below `Gate H5-F` LOC ceilings:

- **New Dedicated Files:**
  - `internal/telemetry/{telemetry,sink,query,slo}.go` + `internal/telemetry/telemetry_test.go`
  - `cmd/hq/telemetry_cli.go` (`hq obs telemetry` & `hq obs latency`)
  - `internal/kernel/worktree_cache.go`
  - `internal/obs/journal_cache.go`
  - `internal/e2e/cuj55_generic_telemetry_test.go` (covering generic timer/counter/gauge recording, lock-free flush, query/SLO evaluation, PII-free attrs, and latency optimization parity)
- **Milestone 2A (Telemetry Foundation First):** Ship `internal/telemetry`, instrument all 6 harness domains + `TokenRollup` LLM/tool percentiles, add `hq obs telemetry` / `hq obs latency`, `hq doctor` SLO check, and `CUJ-55` E2E test. Capture live baseline telemetry before changing hot paths.
- **Milestone 2B (P0 Hot-Path Wins):** Ship Pillar 3 #1 (`InspectWorktrees` dedup/parallel/cache), #2 (daemon-delegated async console sync + `{{HQ_SYNC}}` & `hq status` fixes), #3 (`plugin.Status` skip hash, `front_desk.json` transcript stamp, `GetFrontDeskContextStatus` fast path), and #5 (single-flight daemon slow ticks). Verify every target in Section 2C via `hq obs latency`.
- **Milestone 2C (Obs, Search & Console UI):** Ship Pillar 3 #4 (persistent journal/archive hint cache, `hq models` & `/api/obs` cache reuse, compacted journal search digest) and add the Console Ops Telemetry card + Tokens LLM/Tool latency columns.
