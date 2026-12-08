# RFC-0036: Daemon Pre-Staging for Quarantined Watcher Reads, Offer Inspection & Low-Sensitivity Queries

- **Status:** Draft (Phase 1 Resolved via `/grill-me` — Awaiting Phase 2 Go-Ahead; zero Phase 2 code written)
- **Created:** 2026-12-08
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 31 — Quarantined Watcher Sandbox Network Isolation, Dead-Lettered Channel Triage & Sibling Live-Connector Calls](../research/31_quarantined_watcher_sandbox_network_isolation_audit.md)
- **Builds On:** [RFC-0017a](0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](0017d-enterprise-extensibility-and-portability.md), [RFC-0018](0018-always-on-agent-runtime-hardening.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0033](0033-nightly-consolidation-hardening.md)

---

## 1. One-Page Summary

Since `2026-12-05T00:17:18Z`, unattended `[Auto] Channel Triage` (`inbox-triage`) workers on `gmail:work` have hit a **100% failure rate** (`65/65` events dead-lettered into `PoisonedItems` at `AttemptCount = 5`, `197` wasted worker conversations across `42` tasks, `200/200` tainted journal turns with tool errors; [Research 31 §2](../research/31_quarantined_watcher_sandbox_network_isolation_audit.md)). Unsandboxed 0-token polling in `hq daemon` remained healthy throughout (`920` automated bulk rollups emitted in the same window).

**Why it fails:**
1. `DispatchPendingEvents` binds `TaintOnSpawn: true` watcher batches to `authz.ProfileQuarantinedReader` (`HostPresetRequestReview` → `AGENT_PERMISSION_PRESET_REQUEST_REVIEW`), engaging a **network-isolated terminal sandbox** (`127.0.0.1:53: connection refused`, sandbox proxy `HTTP 502`).
2. `watcher.RunPrecheck` persists **opaque IDs only** in `events.json` (zero raw prose), so `watcher.ReadItems` (`hq watch read`) invokes `connector.ReadQuarantined` live inside the sandbox.
3. [RFC-0033](0033-nightly-consolidation-hardening.md) `NI-5` (`internal/hooks/noprompt.go:146-161`) rightly blocked `BypassSandbox: true` across all unattended and tainted profiles — eliminating silent sandbox escape and approval stalls, and giving `sleep-consolidate` an in-process daemon pre-stage (`RegisteredDreamPrestage`), but leaving `inbox-triage` with no staged data source.
4. Source audit also revealed two sibling sandbox-blocked live connector calls (`offer.StageOffer` calling `connector.InspectThread` at `internal/offer/offer.go:213-220`, and `watcher.Query` calling `connector.QueryContext` at `internal/watcher/watcher.go:1246-1262`) plus hardcoded `sleep-consolidate` text inside `noPromptBypassDenial`.

| # | Gap today | What RFC-0036 proposes | LLM tokens |
|---|---|---|---|
| **1. Protected staging store** | No disk staging for watcher threads or queries; `events.json` holds opaque IDs only. | Add `<vault>/private/watch_stage/{threads,queries}/` (`0700`/`0600`, git-ignored, Vault schema `v13 → v14`), covered by `protectedPrivateSubs` (`NI-4`), with atomic writes, `Lstat` + `EvalSymlinks` containment, envelope identity checks, and strict byte caps (`256 KiB`/thread, `64 KiB`/query, `16 MiB` total). | `0` |
| **2. Daemon & piggyback pre-staging** | Unsandboxed `hq daemon` and `desktop_piggyback.go` poll IDs without fetching thread payloads. | Mirror `RegisteredDreamPrestage` with `kernel.RegisteredWatchPrestage` (defaulting to `watcher.PrestageBatch`, zero import cycle) immediately before spawn in `DispatchPendingEvents`. For `requires_desktop_session` accounts, pre-stage threads (and `freebusy` query) inside `RunPrecheck` while `allowDesktop == true` is live in memory (`0` disk persistence of `ANTIGRAVITY_CREDENTIAL_SCOPE`), and reuse in `DispatchPendingEvents`. Defer `0/N` staged batches under `host_preset_bridge` without spawning doomed LLM workers. | `0` |
| **3. Offline sandbox reads, offers & queries** | `watch read`, `offer stage`, and `watch query` (`freebusy`) all call live network connectors inside the sandbox. | `watcher.ReadItems` persists fsynced `taint.Mark` **first**, reads staged `QuarantinedThread`, and still runs `SanitizeBoundedSubject`, `SanitizeUntrustedBody`, and fresh-nonce `renderQuarantinedThreadFence` at read time. `offer.StageOffer` reuses staged `HeadItemID` + `AuthenticatedParticipants` under taint (keeping **live** `InspectThread` at `hq approve` time). `watcher.Query` serves rolling pre-projected low-sensitivity `freebusy` windows in-process with loud `WATCH_QUERY_UNAVAILABLE` exit `3` fallback. | `0` |
| **4. Retention & lifecycle cleanup** | N/A | Zero rewrite on `hq watch ack` (safe for same-turn out-of-order `offer stage`); immediate unlink of unreferenced thread files on `CompleteConversationEvents` (`Stop`), `completedAcked` lease reap (`<= 15m`), `ReconcileAutoTasks`, `RecordPoisonedDrops`, `PruneBacklog`, and `ResetPoisoned`, plus periodic `72h` thread / `20m` query TTL reaping. | `0` |
| **5. Profile-aware `NI-5` remediation** | `noprompt.go` tells every profile to run `hq memory verify-transcript` and `hq memory commit --verification=skipped`. | Dispatch denial remediation by `authz.ProfileKind` (+ `IsSleepConsolidateAutoAttempt`), keeping `sleep-consolidate` text verbatim for `CUJ-56` compatibility. | `0` |

**What does not change:** `ProfileQuarantinedReader` stays on `HostPresetRequestReview`. `NI-5` stays strict (`AllowSandboxBypass: false`). `events.json` stays 100% opaque (zero sender/subject/body). `go.mod` stays 100% pure Go stdlib (`0` external dependencies, Gate `H4-A`). Zero new lock ranks are added.

---

## 2. Goals, Non-Goals & Invariants

### 2.1 Goals

1. Unattended `inbox-triage` workers read inbound threads (`hq watch read`), stage replies (`hq offer stage`), and check low-sensitivity schedule availability (`hq watch query --query=freebusy`) **completely offline** inside `HostPresetRequestReview` with zero `BypassSandbox` requests.
2. Mirror existing `agy-hq` architecture: `kernel.RegisteredDreamPrestage` ([RFC-0033 §3.4.1](0033-nightly-consolidation-hardening.md)) and `<vault>/private/delegates/requests/` ([RFC-0026 §7.1](0026-declarative-scoped-delegates.md)).
3. Preserve full compatibility for `requires_desktop_session: true` connectors polled via `Stop`-hook `desktop_piggyback.go` without persisting `ANTIGRAVITY_CREDENTIAL_SCOPE` to disk.
4. Bound untrusted payload retention at rest with deterministic cleanup on ack, finalization, drops, pruning, reset, and TTL expiry.
5. Eliminate wasted LLM spawns (`0` tokens) when pre-staging fails completely under `host_preset_bridge`, and avoid poisoning desktop-scoped items while the desktop host is closed.
6. Provide clear, profile-accurate `NI-5` remediation messages in `internal/hooks/noprompt.go`.
7. Recover the `65` dead-lettered `gmail:work` items cleanly via `hq watch reset-poisoned` without re-triaging mail already read manually.

### 2.2 Non-Goals

- Weakening `HostPresetRequestReview`, enabling outbound network inside the terminal sandbox, or adding a `BypassSandbox` allowlist for `hq watch read`.
- Introducing a localhost Unix-socket or HTTP proxy that lets sandboxed workers execute arbitrary live connector RPCs through `hq daemon`.
- Pre-staging the legacy `hq gchat read-quarantined` command (`internal/gchat/gchat.go:822`); new/automated Google Chat watcher triage runs through the `gchat` connector's `hq watch read`.
- Rewinding `AccountWatchState.PollCursor` automatically inside `hq watch reset-poisoned` (could cause duplicate re-polls beyond `MaxAckedHistory = 1024` on cursor-advancing connectors).
- Pre-staging binary email attachments (text message bodies only; attachments remain explicit interactive reads).
- Modifying `internal/authz` non-interference invariants `NI-1`–`NI-5` or adding a new `internal/store.Rank`.

### 2.3 Invariants (Enforced in Go, Verified by CI)

| ID | Invariant |
|---|---|
| **WS-1 Ring-0 Opacity** | `<vault>/private/watch_stage/**` is listed in `protectedPrivateSubs` (`0700` dirs / `0600` files, Vault `.gitignore`), blocking all direct LLM file/search/shell access across every profile (`⊥..⊤`, extending `NI-4`). No sender, subject, or body ever enters `events.json`. |
| **WS-2 Taint-Before-Staged-Read** | `watcher.ReadItems` verifies `itemAllowedByLeasedOrTaintedScope` AND persists fsynced monotonic `taint.Mark` strictly **before** opening any file under `private/watch_stage/`. |
| **WS-3 Read-Time Sanitization & Fresh Nonces** | Every staged `QuarantinedThread` passes through `SanitizeBoundedSubject`, `SanitizeUntrustedBody`, and `renderQuarantinedThreadFence` with a fresh per-call `store.RandomHex(16)` nonce at `ReadItems` read time. Nonces are never persisted on disk. |
| **WS-4 Containment & Identity Binding** | Every read/write under `private/watch_stage/` verifies `os.Lstat` non-symlink regular directories/files and `filepath.EvalSymlinks` containment under `WatchStageRoot`. Reads additionally require `schema_version == 1`, `now < expires_at`, and exact `(connector, account, thread_key)` (or `query_name`) equality inside the decoded envelope. |
| **WS-5 Zero Credential Persistence** | Desktop-scoped pre-staging in `desktop_piggyback.go` keeps `ANTIGRAVITY_CREDENTIAL_SCOPE` strictly in process memory; staged envelopes contain only normalized thread/query data, never tokens or env vars. |
| **WS-6 Apply-Time Live Verification** | `offer.StageOffer` may use staged `HeadItemID` and `AuthenticatedParticipants` under taint, preserving RFC 5322 `participant_lock`; `offer.RegisterPreconditions` MUST still execute live `connector.InspectThread` at `hq approve` time. |

---

## 3. Architecture & Detailed Design

### 3.1 End-to-End Flow

```mermaid
flowchart TD
    subgraph Unsandboxed["Unsandboxed Processes (Network + Optional Desktop Scope)"]
        DP["desktop_piggyback.go (Stop hook)\nhq watch precheck --desktop-only\n(ANTIGRAVITY_CREDENTIAL_SCOPE in RAM)"]
        DM["hq daemon (cron_tick / fast_tick)\nwatcher.RunPrecheck + DispatchPendingEvents"]
    end

    subgraph Ring0["Ring-0 Protected Vault Storage (NI-4, 0700/0600, git-ignored)"]
        EV["memory/events.json\nOpaque IDs ONLY (item_id, thread_key)\n+ watch_stage_status metadata"]
        WS["private/watch_stage/\nthreads/<sha256[:32]>.json\nqueries/<sha256[:32]>.json"]
        TAINT["private/taint/<sha256>.json\nMonotonic taint.Record (RankTaint=70)"]
    end

    subgraph Sandboxed["Network-Isolated Worker (HostPresetRequestReview, NI-5)"]
        WR["hq watch read\n1. Scope check  2. taint.Mark\n3. LoadStagedThread\n4. Sanitize + Fresh Nonce Fence"]
        OS["hq offer stage\nStaged HeadItemID +\nAuthenticatedParticipants (RFC 5322 lock)"]
        WQ["hq watch query freebusy\nPre-projected low-sensitivity\nbusy[] window filter"]
        ACK["hq watch ack\nMarks acked=1 (0 stage rewrite)"]
    end

    subgraph Interactive["Owner Interactive Session / Console (Outside Sandbox)"]
        APP["hq approve\nLIVE connector.InspectThread\n(stale-head precondition) + apply-offer"]
    end

    DP -->|"poll + pre-stage desktop threads & freebusy"| WS
    DP -->|"opaque EnqueueBatch"| EV
    DM -->|"poll non-desktop"| EV
    DM -->|"RegisteredWatchPrestage (reuse fresh or fetch)"| WS
    DM -.->|"defer 0/N (0 LLM tokens)"| EV
    WR -->|"fsync FIRST"| TAINT
    WS -.->|"read AFTER taint.Mark"| WR
    WS -.->|"read under taint"| OS
    WS -.->|"read low-sens projection"| WQ
    ACK --> EV
    OS -->|"approvals/payloads/<id>.json"| APP
```

### 3.2 Pillar 1 — Protected Staging Store (`<vault>/private/watch_stage/`)

All staging storage and helper logic lives in a **new file**, `internal/watcher/stage.go`, keeping `internal/watcher/watcher.go` (`1,877` LOC) lean and staying clear of all Gate `H5-F` monolith files.

#### 3.2.1 Directory Layout & Keying

```text
<vault>/private/watch_stage/          # mode 0700 (protectedPrivateSubs: "watch_stage")
  threads/                            # mode 0700
    <hex32>.json                      # mode 0600; hex32 = sha256(connID + "\x00" + acct + "\x00" + threadKey)[:16] (32 hex chars)
  queries/                            # mode 0700
    <hex32>.json                      # mode 0600; hex32 = sha256(connID + "\x00" + acct + "\x00" + queryName)[:16] (32 hex chars)
```

**Why content-addressed per-`(connector, account, thread_key)` instead of per-`eventId` directories (like `memory/dream/packets/<eventId>/`)?**

1. **Poll-time desktop piggyback compatibility:** `desktop_piggyback.go` stages threads during `RunPrecheck`, *before* `LeaseNextBatchesWithReaped` has assembled `LeasedBatch` groupings or assigned a `LeaseID`.
2. **Thread deduplication:** When multiple messages arrive on the same `thread_key` (`ev1`, `ev2`), one atomic overwrite refreshes the thread snapshot to include the newest head message without storing `N` duplicate thread copies.
3. **Retry stability without cross-event corruption:** Retries look up the exact `(connID, acct, threadKey)` already authorized by `itemAllowedByLeasedOrTaintedScope`; `LoadStagedThread` verifies `env.Connector == connID && env.Account == account && env.ThreadKey == threadKey` so no hash truncation collision can ever substitute another thread (128-bit prefix = collision probability `< 10⁻³⁰` at typical Vault scale, plus exact field match).
4. **No path-escaping hazards:** Arbitrary opaque `thread_key` values (`^[A-Za-z0-9._:@/-]{1,128}$`, which allow `/` and `:`, e.g., `spaces/AAA/threads/BBB`) map to flat lowercase hex filenames `[0-9a-f]{32}.json` — immune to directory traversal or separator quirks.

#### 3.2.2 On-Disk Schemas (`internal/watcher/stage.go`)

```go
const (
	WatchStageSchemaVersion = 1

	MaxStagedThreadBytes     = 256 * 1024       // 256 KiB per staged thread JSON
	MaxStagedQueryBytes      = 64 * 1024        // 64 KiB per staged query JSON
	MaxStagedTotalBytes      = 16 * 1024 * 1024 // 16 MiB soft cap across private/watch_stage/
	DefaultStagedThreadTTL     = 72 * time.Hour     // 3 days (covers weekends + circuit holds)
	StagedThreadReuseWindow    = 30 * time.Minute   // skip re-fetch across retries/piggyback if fresher
	DesktopDeferredMaxAge      = 7 * 24 * time.Hour // drop/poison desktop_deferred events older than 7d
	TaintedLiveFallbackTimeout = 5 * time.Second    // cap live fallback on staged miss under taint
	DefaultStagedQueryTTL      = 20 * time.Minute   // freebusy snapshot validity
	DefaultFreebusyLookahead   = 7 * 24 * time.Hour
	MaxPollPrestageThreads     = 16                 // cap per desktop account per RunPrecheck tick
	BatchPrestageTimeout       = 15 * time.Second   // bounds worst-case synchronous daemon fast_tick stall
)

// StagedThreadEnvelope persists a daemon- or piggyback-fetched QuarantinedThread strictly inside
// LLM-invisible <vault>/private/watch_stage/threads/<hash>.json (0600).
type StagedThreadEnvelope struct {
	SchemaVersion             int                         `json:"schema_version"`
	Connector                 string                      `json:"connector"`
	Account                   string                      `json:"account"`
	ThreadKey                 string                      `json:"thread_key"`
	StagedAt                  string                      `json:"staged_at"`
	ExpiresAt                 string                      `json:"expires_at"`
	StagedBy                  string                      `json:"staged_by"` // "daemon_dispatch" | "desktop_piggyback" | "cli_manual"
	HeadItemID                string                      `json:"head_item_id,omitempty"`
	AuthenticatedParticipants []string                    `json:"authenticated_participants,omitempty"`
	BodyTruncated             bool                        `json:"body_truncated,omitempty"`
	TruncatedMessages         int                         `json:"truncated_messages,omitempty"`
	RawBytes                  int                         `json:"raw_bytes"`
	Thread                    connector.QuarantinedThread `json:"thread"`
}

// StagedQueryEnvelope persists a pre-projected low-sensitivity query snapshot
// (e.g. gcalendar freebusy) inside <vault>/private/watch_stage/queries/<hash>.json (0600).
type StagedQueryEnvelope struct {
	SchemaVersion int                    `json:"schema_version"`
	Connector     string                 `json:"connector"`
	Account       string                 `json:"account"`
	QueryName     string                 `json:"query_name"`
	Sensitivity   string                 `json:"sensitivity"` // MUST be "low"
	WindowStart   string                 `json:"window_start,omitempty"`
	WindowEnd     string                 `json:"window_end,omitempty"`
	StagedAt      string                 `json:"staged_at"`
	ExpiresAt     string                 `json:"expires_at"`
	StagedBy      string                 `json:"staged_by"`
	Data          map[string]interface{} `json:"data"`
}
```

#### 3.2.3 Deterministic Truncation & Total Store Cap

- **Per-thread trimming (`trimThreadToMaxBytes`):** If marshaled `StagedThreadEnvelope` exceeds `MaxStagedThreadBytes` (`256 KiB`), iteratively halve the longest `Messages[i].Body` starting from the **oldest** messages first (appending `\n[truncated by watch_stage: exceeded 256 KiB budget]`), setting `BodyTruncated = true` and counting `TruncatedMessages`. Always preserve the **newest** message's headers, `HeadItemID`, and full `AuthenticatedParticipants` slice so `offer.StageOffer` `participant_lock` is never corrupted by trimming!
- **Global store cap (`MaxStagedTotalBytes = 16 MiB`):** Before writing a new staged file, scan existing file sizes in `threads/` and `queries/`. If `total + len(newBytes) > MaxStagedTotalBytes`, first run `PruneStagedPayloads` (evicting expired files), then if still over budget evict oldest unreferenced thread files (outside any active event in `events.json`). If active unacked threads alone exceed `16 MiB`, refuse the write with `ErrStageBudgetExceeded` (never silently corrupting or deleting another active batch's staged thread).
- **Atomic writes & lock ranks:** Writes use `store.WriteJSONAtomic(path, env, 0o600)` (temp file + `fsync` + atomic rename). Because each `(conn, acct, threadKey)` is an independent immutable snapshot file, **no new `store.Rank` is needed**, matching `private/delegates/requests/<reqID>.json` and `memory/dream/packets/`. Active event inspection during cleanup calls `events.List` (`RankEvents = 40`) strictly **outside** `RankWatcher (30)` and `RankTaint (70)` — zero nested locks and zero Gate `H5-C` violations.

#### 3.2.4 Ring-0 `PreToolUse` Guard (`internal/hooks/pre_tool.go`)

1. Append `"watch_stage"` to `protectedPrivateSubs` ([`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go#L23-L26)).
   - Automatically adds `<vault>/private/watch_stage` to `protectedCredentialTargets` (`pre_tool.go:220-222`), blocking `read_file`, `write_file`, `edit_file`, `grep_search`, and `find_by_name` (`pre_tool.go:364-380`).
   - Automatically includes `watch_stage` in `reLocalCredentialShell` (`pre_tool.go:58-73`) and `matchesProtectedShellTarget` (`pre_tool.go:240-283`), blocking every direct shell access pattern across **all** profiles (`⊥..⊤`).
2. Update the hardcoded shell-denial string at [`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go#L648) to include `watch_stage` (ideally formatted via `strings.Join(protectedPrivateSubs, ",")` so it never drifts from the slice again).
3. Canonical `hq watch read --connector=gmail --account=work --thread=<tk>` never mentions `private/watch_stage` in its `CommandLine`, so it passes `matchesProtectedShellTarget` cleanly and receives `auto_approve` under `pre_tool.go:422-424`.

---

### 3.3 Pillar 2 — In-Process Pre-Staging (`RegisteredWatchPrestage` + Desktop Piggyback)

#### 3.3.1 Daemon Dispatch Hook (`internal/kernel/events_dispatch.go`)

Mirroring `RegisteredDreamPrestage` ([`internal/kernel/events_dispatch.go`](../../internal/kernel/events_dispatch.go#L192-L244)):

```go
// RegisteredWatchPrestage stages bounded thread payloads (and optional lazy low-sensitivity
// freebusy context when the cached snapshot is missing or older than 20m) into <vault>/private/watch_stage/
// inside the unsandboxed daemon immediately before spawning a quarantined inbox-triage worker.
// Runs synchronously inside DispatchPendingEvents under BatchPrestageTimeout (15s), mirroring
// RegisteredDreamPrestage. Defaults to watcher.PrestageBatch (kernel already imports watcher with
// no import cycle); swappable in unit/E2E tests.
var RegisteredWatchPrestage = watcher.PrestageBatch
```

```go
// internal/watcher/stage.go
type BatchPrestageStatus string

const (
	PrestageStatusStaged          BatchPrestageStatus = "staged"
	PrestageStatusPartial         BatchPrestageStatus = "partial"
	PrestageStatusUnavailable     BatchPrestageStatus = "unavailable"
	PrestageStatusDesktopDeferred BatchPrestageStatus = "desktop_deferred"
)

type BatchPrestageReport struct {
	Status          BatchPrestageStatus `json:"status"`
	TotalThreads    int                 `json:"total_threads"`
	StagedThreads   int                 `json:"staged_threads"`
	ReusedThreads   int                 `json:"reused_threads"`
	MissingThreads  []string            `json:"missing_threads,omitempty"` // opaque thread keys only
	QueryStaged     bool                `json:"query_staged,omitempty"`
	ErrorSummary    string              `json:"error_summary,omitempty"`   // sanitized, <= 180 chars
	StagedAt        string              `json:"staged_at,omitempty"`
}

func PrestageBatch(ctx context.Context, vaultDir string, batch events.LeasedBatch, now time.Time) BatchPrestageReport
```

**Execution inside `DispatchPendingEvents` (`events_dispatch.go`):**

1. Trigger when `strings.HasPrefix(head.Source, "connector:") && !dryRun && RegisteredWatchPrestage != nil`. (In `dryRun`, return synthetic `PrestageStatusStaged` matching `runInProcessDreamPrestage` lines `208-210`.)
2. Run **after** quota check (`line 367`) and `NI-6` pre-spawn fence (`lines 421-465`), and **before** `SpawnTaskWithOptions` (`line 526`).
3. Extract unique `(connector, account, thread_key)` triples across `batch.Events` (at most `MaxBatchEvents = 8` unique threads per batch, bounded by `BatchPrestageTimeout = 15s`).
4. For each unique thread:
   - Check `LoadStagedThread(vaultDir, connID, acct, tk, now)`. If present AND `now.Sub(stagedAt) < StagedThreadReuseWindow` (`30m`) AND (`env.HeadItemID` already covers the latest `item_id` in the batch, or `batch.Events` item_id matches an existing message inside `env.Thread.Messages`!): count as **reused** (`<1ms`, zero subprocesses!).
     > **Subtle freshness edge case:** If a *new* reply (`item_id = M2`) arrived on thread `T` 3 minutes after `M1` was staged, checking whether every `item_id` in the batch is already present in `env.Thread.Messages` guarantees we **refresh** `T` instead of serving stale `M1`-only content!
   - Otherwise, fetch via `connector.ReadQuarantined(pCtx, vaultDir, rc.FQID, acct, tk, allowDesktop)` inside `connector.RunPool(pCtx, connector.DefaultMaxWorkers, jobs)` (outside all locks) and persist atomically to `private/watch_stage/threads/<hash>.json` (`staged_by: "daemon_dispatch"`).
5. In parallel inside the same `BatchPrestageTimeout` (`15s`) window, if an enabled `gcalendar` connector declares a `freebusy` query with `sensitivity == "low"` and `queries/<hash>.json` is missing or older than `DefaultStagedQueryTTL` (`20m`), best-effort refresh it lazily on **any** watcher batch — not only `schedule_or_invite=true`, because `classifyGmailAutomationAndUrgency` (`builtin_drivers.go:1140-1149`) only matches literal invite/reschedule phrases and misses plain-text scheduling emails. Yields at most 1 tiny call per 20m while mail is arriving (`0` calls when idle) and never fails the thread batch if calendar query fails.
6. Persist **opaque status metadata only** via `events.RecordEventMetadata`:
   - `watch_stage_status`: `"staged" | "partial" | "unavailable" | "desktop_deferred"`
   - `watch_stage_at`: RFC3339 timestamp
   - `watch_stage_missing`: comma-separated opaque thread keys (when `partial` or `unavailable`)
   - `watch_stage_error`: sanitized error summary (`<= 180` chars, passed through `connector.SanitizeStderr`)

#### 3.3.2 Outcome Matrix (Preventing Doomed Spawns)

Unlike `sleep-consolidate` (which can still consolidate meaningfully from journals when `DreamPacket` fails), an `inbox-triage` worker in a network-isolated sandbox has **zero** message data when `0/N` threads are staged.

| `PrestageBatch` Outcome | `host_preset_bridge` / `native_force_ask` ON | Standalone Host (bridge OFF) | Cleanup of Unbound `ActiveTask` |
|---|---|---|---|
| **`staged` (`N/N`)** | Append prompt line: `Watch Stage: N/N thread(s) pre-staged for offline hq watch read; never request BypassSandbox.` Spawn worker. | Same (worker still benefits from `0ms` staged reads). | N/A |
| **`partial` (`0 < k < N`)** | Append prompt line listing opaque `missing` thread key(s); instruct worker to triage and `hq watch ack --item=...` staged items only, leaving missing items unacked for retry. Spawn worker. | Same (worker may also succeed live on missing keys if host has network). | N/A |
| **`desktop_deferred` (`0/N`, desktop scope absent)** | **Do NOT spawn.** Defer batch for `2m` (`countAttempt = false` via `DeferBatchWithDelay`) so items are **never poisoned** while desktop is closed. Once an event's `CreatedAt` exceeds `DesktopDeferredMaxAge` (`7d`), transition it to `StatusDropped` / `PoisonedItems` (`lastError = "desktop credential scope unavailable for >7d"`) so an abandoned or misconfigured desktop account cannot wedge its `ScopeKey` forever. Emit single-episode `brief_rollup` stall notice only if desktop LS is reachable across consecutive deferrals. | Same (live worker also lacks desktop scope). | Call `RemoveUnboundTaskBySlug` if `!hadPrev`. |
| **`unavailable` (`0/N`, transient/auth/perm error)** | **Do NOT spawn** (`0` LLM tokens wasted!). Defer batch via `events.DeferBatchOnSpawnError` (`countAttempt = true`, standard backoff `5s/30s/2m/10m`; poisons only after 5 real pre-stage failures). | Spawn worker with `Watch Stage: unavailable (<err>); falling back to live hq watch read; never request BypassSandbox.` | Call `RemoveUnboundTaskBySlug` if `!hadPrev` (when deferred). |

> **Note on `DeferBatchWithDelay`:** `events.DeferBatchOnSpawnError` ([`internal/events/events.go`](../../internal/events/events.go#L1174-L1232)) hardcodes `30s` when `quotaDeferred == true`. Adding a small helper `DeferBatchWithDelay(vaultDir, eventIDs, reason, delay, countAttempt, now)` (reused by `DeferBatchOnSpawnError`) lets `desktop_deferred` batches sleep `2m` without rewriting `events.json` every `30s` overnight.

#### 3.3.3 `requires_desktop_session` Dual-Path (`desktop_piggyback.go` + `RunPrecheck`)

```mermaid
sequenceDiagram
    participant H as Stop Hook (Desktop Session)
    participant P as Detached Piggyback Child (Setsid)
    participant S as private/watch_stage/ (0600)
    participant E as memory/events.json
    participant D as hq daemon (Background)
    participant W as Quarantined Worker (Sandboxed)

    Note over H,P: ANTIGRAVITY_CREDENTIAL_SCOPE passed in env only (0 disk writes)
    H->>P: MaybeLaunchDesktopPiggyback -> hq watch precheck --desktop-only
    P->>E: EnqueueBatch (opaque IDs)
    P->>S: Stage up to 16 new/pending desktop threads + refresh gcalendar freebusy
    Note over H: User later closes Desktop window (daemon loses LS scope)
    D->>E: LeaseNextBatchesWithReaped
    D->>S: PrestageBatch checks LoadStagedThread
    S-->>D: HIT (fresh, all batch item_ids present!) -> reused, 0 network calls
    D->>W: Spawn worker (HostPresetRequestReview)
    W->>W: taint.Mark (fsync)
    W->>S: hq watch read -> HIT -> Sanitize + Fresh Nonce Fence
    W->>S: hq watch query freebusy -> HIT -> filtered busy[] JSON
    W->>S: hq offer stage -> HIT -> HeadItemID + AuthenticatedParticipants
    W->>E: hq watch ack --all (0 stage rewrite)
    H->>S: CompleteConversationEvents unlinks unreferenced staged files
```

Changes for `requires_desktop_session` connectors:

1. **In `watcher.RunPrecheck` (`internal/watcher/watcher.go`, after Step 4 `EnqueueBatch` at line `902`, outside `RankEvents` & `RankWatcher`):**
   - For any polled target where `rc.EffectiveRequiresDesktopSession(vaultDir, acct) && allowDesktop && !opts.DryRun`:
     - Collect unique `thread_key`s from newly enqueued `eventsBatch` items for `(connID, acct)` **plus** any existing `StatusPending` events for `(connID, acct)` lacking a fresh staged file (covering retries or expired staged snapshots!).
     - Pre-stage up to `MaxPollPrestageThreads = 16` threads using `connector.RunPool` with `allowDesktop = true` and `staged_by = "desktop_piggyback"` (or `"daemon_precheck"` when triggered from daemon with reachable `ls_session.json`).
     - Failures here are **non-fatal** to `RunPrecheck` (the cursor/events already committed cleanly; the next piggyback tick or daemon dispatch retries staging).
   - When `opts.DesktopOnly && allowDesktop && !opts.DryRun`, also best-effort refresh `gcalendar` `freebusy` query snapshot (`queries/<hash>.json`) if `gcalendar` is enabled, declares `queries.freebusy` (`sensitivity == "low"`), and its cached snapshot is missing or older than `DesktopPiggybackMinInterval` (`15m`).
2. **In `watcher.DesktopPollNeeded` (`internal/watcher/desktop_piggyback.go:30-75`):**
   - Preserve existing `15m` poll cadence check **and** return `needed = true` if a `requires_desktop_session` account has at least one `StatusPending` watcher event whose `(conn, acct, thread_key)` lacks a fresh staged file (still strictly gated by `.desktop_piggyback_stamp` + `RankWatcher` `TryWith` singleflight lock so `Stop` hook overhead stays bounded!).
3. **In `PrestageBatch` (`internal/watcher/stage.go`):**
   - Always check `LoadStagedThread` **before** checking `EffectiveRequiresDesktopSession && !allowDesktop`. Thus a piggyback-staged thread dispatches cleanly even after the desktop session closes!
   - When `LoadStagedThread` misses (or is missing a newly arrived `item_id`) AND `rc.EffectiveRequiresDesktopSession(vaultDir, acct)` AND `!connector.HasActiveDesktopPluginScope(vaultDir)`: classify that thread as `desktop_scope_unavailable` without spawning a doomed CLI subprocess.

#### 3.3.4 Explicit Operator / Test CLI (`hq watch stage`)

Mirroring `hq memory dream-stage` ([RFC-0033 §3.4.1](0033-nightly-consolidation-hardening.md)):

- `hq watch stage --connector=<id> [--account=<acct>] --thread=<t1>[,<t2>...] [--json]`
- `hq watch stage --prune [--json]` (triggers `PruneStagedPayloads` immediately)
- Refused via `denyIfCallerTainted` AND refused for `[Auto]` callers (`PreToolUse` `EvalHQArgv` also omits `watch stage` from `quarantinedReaderVerbs`).

---

### 3.4 Pillar 3 — Offline Sandbox Reads, Offer Staging & Low-Sensitivity Queries

#### 3.4.1 `watcher.ReadItems` (`internal/watcher/watcher.go:1113-1243`)

Resolution order for each `tk` in `resolvedThreads` — strictly **after** `itemAllowedByLeasedOrTaintedScope` (`line 1169`) **and** fsynced `taint.Mark` (`lines 1213-1222`):

1. **Try staged first (`LoadStagedThread(vaultDir, connID, account, tk, now)`):**
   - Validates `Lstat` non-symlink, `EvalSymlinks` containment, `schema_version == 1`, `now < expires_at`, and exact `(connID, account, tk)` identity.
   - If the caller is **tainted / has a watcher lease**, **prefer the staged hit directly** (`0ms`, zero DNS/network delay).
   - If the caller is **untainted interactive** (e.g., manual operator `hq watch read` with no active watcher lease), try live `connector.ReadQuarantined` first so manual reads always reflect real-time state, falling back to staged only if live fails (or allow explicit `--prefer-staged` if desired).
2. **Staged miss / expired / corrupt → bounded live fallback:**
   - Call `connector.ReadQuarantined(liveCtx, vaultDir, rc.FQID, account, tk, allowDesktop)` — bounded by `TaintedLiveFallbackTimeout` (`5s`) when the caller is tainted so a hanging sandbox proxy never stalls a turn, while `127.0.0.1:53` RSTs fail in `<5ms` (preserves 100% compatibility with existing mock-dir unit tests `HQ_GMAIL_MOCK_DIR` and standalone or non-sandboxing hosts).
   - If live read fails for a quarantined/tainted caller with a recognizable sandbox/network/desktop error (`isSandboxNetworkError(rErr)`: `127.0.0.1:53`, `connection refused`, `no such host`, `502`, `network is unreachable`, `operation not permitted`, `no active desktop conversation`, `i/o timeout`), wrap as typed `*WatchStageUnavailableError` causing `cmd/hq/extensions_cli.go` to exit **`3`** with one canonical line:
     ```text
     WATCH_STAGE_UNAVAILABLE: thread <tk> on <conn>:<acct> has no staged payload and live read failed inside sandbox (<reason>); do not retry with BypassSandbox; leave this item unacked for daemon retry.
     ```
3. **Read-time sanitization & fresh nonce fencing (ALWAYS runs on both staged and live `QuarantinedThread`):**
   - `qt.SubjectOrRoom = SanitizeBoundedSubject(qt.SubjectOrRoom, 160)`
   - Per-message `SanitizeBoundedSubject` on `Sender` (`160`), `To` (`240`), `Cc` (`240`) and `SanitizeUntrustedBody` on `Body`.
   - `renderQuarantinedThreadFence(qt)` with a **fresh** `store.RandomHex(16)` nonce.
   - If `env.BodyTruncated == true`, include a single metadata header line inside the fence (`Truncated: true (<k> message body/bodies trimmed to fit 256 KiB stage cap)`).
   - In `--json` mode (`extensions_cli.go:543-553`), optionally add `"sources": map[string]string{tk: "staged"|"live"}` (additive field, non-breaking).

#### 3.4.2 `offer.StageOffer` (`internal/offer/offer.go:210-220`)

`internal/offer` is currently imported only by `cmd/hq/extensions_cli.go`, and `internal/watcher` does not import `internal/offer` — so `internal/offer` imports `internal/watcher` with **zero import cycle**.

When `threadKey != "" && rc.Manifest.Capabilities.InspectThread != nil && rc.Manifest.Capabilities.InspectThread.Enabled`:

1. **If `isTainted`:** Check `watcher.LoadStagedThread(vaultDir, rc.ID, acct, threadKey, time.Now())` first.
   - **Hit:** Populate `expectedHeadItemID` (`env.HeadItemID`, fallback `env.Thread.HeadItemID`) and `authParticipants` (`env.AuthenticatedParticipants`, fallback `env.Thread.AuthenticatedParticipants`), setting `meta["inspectionSource"] = "staged"`. Note: if `rc.EffectiveParticipantLock(vaultDir)` is `true` and `len(authParticipants) == 0` AND `accCfg.Email == ""` (e.g., an external connector whose `read_quarantined` omitted participants while `inspect_thread` populates them), fall through to live `InspectThread` so we **never** silently weaken or falsely trip `participant_lock`!
   - **Miss:** Fall through to live `connector.InspectThread(...)` bounded by `TaintedLiveFallbackTimeout` (`5s`) (setting `meta["inspectionSource"] = "live"`). If that fails with a sandbox/network error, return a clear error advising not to retry with `BypassSandbox`.
2. **If `!isTainted` (interactive/owner session):** Keep existing live `connector.InspectThread(...)` unchanged.
3. **At `hq approve` time (`offer.RegisterPreconditions`, `internal/offer/offer.go:25-61`):** **Unchanged — ALWAYS executes live `connector.InspectThread`.** Any reply arriving between daemon pre-stage and human approval still triggers the stale-offer rejection before sending (`WS-6`).

#### 3.4.3 `watcher.Query` (`internal/watcher/watcher.go:1246-1262`, e.g., `gcalendar` `freebusy`)

For `hq watch query --connector=<id> [--account=<acct>] --query=<name>`:

1. **Pre-staging (`StageLowSensitivityQuery` in `internal/watcher/stage.go`):**
   - Strictly refuses any query where `strings.ToLower(qSpec.Sensitivity) != "low"`.
   - For `freebusy`: queries rolling window `[start, end]` = `[now.UTC().Truncate(15*time.Minute), now.UTC().Truncate(15*time.Minute).Add(DefaultFreebusyLookahead)]` (`7d`).
   - Runs `connector.QueryContext(..., callerTainted: true, allowDesktop: allowDesktop)` so `qSpec.ProjectFields` projection (e.g., `["start", "end", "busy"]` with each `busy[]` element stripped strictly to `{"start", "end"}` — zero event titles, descriptions, or attendees!) is applied **before** writing to disk!
   - Triggered in two places:
     - Inside `PrestageBatch` (in parallel with thread fetches under `BatchPrestageTimeout`) whenever **any** watcher batch runs and cached `freebusy` is missing or older than `DefaultStagedQueryTTL` (`20m`), covering plain-text scheduling emails missed by `HasSchedule` heuristics (`builtin_drivers.go:1140-1149`) with `0` calls during idle periods.
     - Inside `RunPrecheck` (`DesktopOnly && allowDesktop`) for `requires_desktop_session` calendar connectors (since `templates/connectors/gcalendar/connector.json:7` sets `requires_desktop_session: true` and `capabilities.poll.enabled: false`).
   - Size cap: `MaxStagedQueryBytes = 64 KiB`; TTL: `DefaultStagedQueryTTL = 20m`.
2. **Reading inside `watcher.Query`:**
   - When `callerTainted == true` and `queryName == "freebusy"` (after enforcing existing foreign-account check `watcher.go:1255-1257` and `sensitivity == "low"` check):
     - Load `LoadStagedQuery(vaultDir, connID, account, "freebusy", now)`.
     - Parse requested `params["start"]` and `params["end"]` (RFC3339; default to `[now, now+24h]` when omitted).
     - If `[reqStart, reqEnd]` is contained inside `[env.WindowStart, env.WindowEnd]`, filter `busy[]` intervals overlapping `[reqStart, reqEnd]` (`slotEnd > reqStart && slotStart < reqEnd`) in pure Go (`0ms`, `0` network calls), returning `{"start": reqStart, "end": reqEnd, "busy": filtered, "source": "staged", "staged_at": env.StagedAt}`.
   - **Out-of-window / non-`freebusy` query / staged miss:** Attempt live `connector.QueryContext` bounded by `TaintedLiveFallbackTimeout` (`5s`) when tainted (preserves interactive sessions, mock tests, and unsandboxed hosts). If live fails for a tainted caller with a sandbox/network/desktop error, exit **`3`** with:
     ```text
     WATCH_QUERY_UNAVAILABLE: query <conn>.<query> has no fresh staged snapshot covering the requested window and live query failed inside sandbox (<reason>); do not retry with BypassSandbox; continue triage without calendar/context query and note availability was not verified.
     ```
   - `freebusy` unavailability is **non-blocking**: the worker finishes triaging the thread and calls `hq watch ack` normally rather than dead-lettering the email!

---

### 3.5 Pillar 4 — Retention & Lifecycle Cleanup Matrix

Every staged thread file under `<vault>/private/watch_stage/threads/` follows a bounded, crash-safe lifecycle without reference-count drift:

| Event / Lifecycle Point | Code Location | Action on `private/watch_stage/` | Rationale |
|---|---|---|---|
| **Pre-stage write** | `PrestageBatch` / `RunPrecheck` | Write `threads/<hash>.json` (`0600`) with `expires_at = now + 72h` | Covers retries, weekends, and quota circuit holds |
| **`hq watch ack`** | `watcher.Ack` (`watcher.go:1266`) | **No stage-file rewrite** (marks `acked="1"` only) | Avoids rewriting up to `256 KiB` JSON right before `Stop` deletes it; keeps same-turn out-of-order `offer stage` working |
| **Worker `Stop` (`completed` / `dropped`)** | `kernel.CompleteConversationEvents` (`events_dispatch.go:609`) | Call `watcher.CleanupUnreferencedStagedThreads(vaultDir, finalizedTriples)` | Immediate `<1s` unlink at normal turn end; protects sibling active events sharing the same `thread_key` |
| **Acked lease reap (`completedAcked`)** | `events.LeaseNextBatchesWithReaped` (`events.go:606-613`) → `DispatchPendingEvents` | Return/unlink `completedAcked` watcher triples via `CleanupUnreferencedStagedThreads` | Caps missed-`Stop` residue at `<= 15m` (`fastTicker` checks every `15s`) with zero `ack`-path write amplification |
| **Worker `Stop` (`requeued`) / Lease reap** | `FinalizeByConversation` / `LeaseNextBatchesWithReaped` | **Retain** staged file | Retry attempt `2..N` reuses fresh snapshot in `<1ms` |
| **Daemon auto-reconcile (`ackedToComplete`)** | `kernel.ReconcileAutoTasks` (`auto_reconcile.go:113`) | Call `CleanupUnreferencedStagedThreads` after `events.CompleteIDs` | Reclaims files when `Stop` hook was missed |
| **Dead-letter drop (`AttemptCount == MaxAttempts`)** | `watcher.RecordPoisonedDrops` (`watcher.go:1338`) | Call `CleanupUnreferencedStagedThreads` for dropped `(conn, acct, tk)` | Poisoned items will not dispatch again until reset + re-polled |
| **Backlog prune (`--reclassify`)** | `watcher.PruneBacklog` (`watcher.go:1632`) | Call `CleanupUnreferencedStagedThreads` for auto-rollup-pruned events | Coalesced duplicate threads stay referenced by the surviving pending event |
| **Operator recovery (`reset-poisoned`)** | `watcher.ResetPoisoned` (`watcher.go:1419`) | Delete any staged thread/query files matching `(connFilter, acctFilter)` | Guarantees re-polled items receive fresh remote snapshots |
| **Periodic TTL sweep** | Daemon `hbTicker` (`30m`, `cmd/hq/ops_cli.go:259`) + `hq memory compact` (`internal/vault/journal.go:387`) | `watcher.PruneStagedPayloads(vaultDir, now)`: delete expired `threads/*.json` (`expires_at <= now` or corrupt/mtime `> 72h`), expired `queries/*.json` (`expires_at <= now` or corrupt/mtime `> 2h`), and stale `*.tmp` (`> 1h`) | Crash-safe backstop catching any orphaned file |

**`CleanupUnreferencedStagedThreads` algorithm (strictly lock-order safe):**
1. Deduplicate candidate `(conn, acct, threadKey)` triples. If empty, return `0`.
2. Call `events.List(vaultDir, "", false, 0)` (acquires and immediately releases `RankEvents = 40`).
3. Build set of `(conn, acct, threadKey)` appearing on any active event where `ev.Status == StatusPending || (ev.Status == StatusLeased && ev.Metadata["acked"] != "1")`.
4. For each candidate **not** in that active unacked set, verify `os.Lstat` non-symlink regular file under `WatchStageRoot` and `os.Remove`. Never fails the caller on `os.ErrNotExist`.

**Observability (`hq watch status`):** Extend `watcher.StatusReport` (`internal/watcher/watcher.go:1495-1500`) with additive, zero-PII diagnostic counters: `staged_threads int`, `staged_queries int`, `staged_bytes int64` (and emit `metrics.Count` / `metrics.Begin` under `watch.prestage` reusing [RFC-0035](0035-generic-telemetry-and-hot-path-optimization.md) `internal/obs/metrics`).

---

### 3.6 Pillar 5 — Profile-Aware `NI-5` Remediation (`internal/hooks/noprompt.go`)

Replace the single hardcoded string in `noPromptBypassDenial` ([`internal/hooks/noprompt.go`](../../internal/hooks/noprompt.go#L146-L161)) with a dedicated helper `formatNoPromptBypassDenial(ctx *preToolSessionCtx, pol authz.SessionPolicy) string`:

| Resolved Session Context | Denial Remediation Text (Summary) |
|---|---|
| `authz.ProfileQuarantinedReader` | Explains quarantined background sessions cannot request `BypassSandbox`; instructs re-running single canonical `hq watch read`, `hq watch query`, or `hq offer stage` inside the sandbox to consume daemon-staged payloads; on `WATCH_STAGE_UNAVAILABLE` / `WATCH_QUERY_UNAVAILABLE`, do not retry with `BypassSandbox`, leave unread items unacked for daemon retry, and continue without `freebusy` if only query is unavailable. |
| `authz.ProfileScopedDelegate` / `authz.ProfileClassifier` | Explains delegated peer sessions cannot request `BypassSandbox`; instructs using granted `hq delegate ...` verbs inside the sandbox (`hq delegate read-request <id>`) or escalating via `hq delegate escalate`. |
| `authz.ProfileUnattendedAuto` with `kernel.IsSleepConsolidateAutoAttempt(vaultDir, convID)` | **Preserves exact existing RFC-0033 text** referencing `hq memory verify-transcript <id>` and `hq memory commit --verification=skipped` (`CUJ-56` backward compatible). |
| Generic `authz.ProfileUnattendedAuto` / unattended or tainted `ProfileSubagent` descendant | Explains background sessions cannot request `BypassSandbox`; instructs using local Vault files or canonical `hq` CLI verbs inside the sandbox, and reporting unreachable external data cleanly via `hq outbox add --tier=brief_rollup`. |

Every branch still contains `"Blocked by agy-hq Unattended No-Prompt policy"` and `"BypassSandbox"` so existing substring assertions in `internal/hooks/noprompt_test.go` and `cuj56_nightly_consolidation_hardening_test.go` remain green.

### 3.7 `inbox-triage/SKILL.md` Update

Minimal additive update to [`.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md`](../../.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md):
- Note in Step 1 (`Read Inside Quarantine`) that `hq watch read` serves daemon-staged payloads offline inside the sandbox; **never** request `BypassSandbox: true`. On `WATCH_STAGE_UNAVAILABLE` (exit `3`), do not acknowledge that item — triage and ack any other staged threads in the batch, then exit cleanly so the daemon retries.
- Note in Step 1 (`Data-Minimized Context`) that on `WATCH_QUERY_UNAVAILABLE` (exit `3`), proceed with triage without `freebusy` context and note in the card/offer that calendar availability was not verified.

---

## 4. Alternatives Considered

| Alternative | Why Rejected |
|---|---|
| **Switch `ProfileQuarantinedReader` off `HostPresetRequestReview` (or allow outbound network in sandbox)** | Unacceptable security regression. `quarantined_reader` processes untrusted external content; keeping OS-level network isolation breaks exfiltration paths even if a hook or parser had a bug ([RFC-0026 §3.7](0026-declarative-scoped-delegates.md)). |
| **Exempt `hq watch read` from `NI-5` (`AllowSandboxBypass` allowlist)** | Re-opens silent unattended sandbox escape via `BypassSandbox: true` and violates the lattice-wide `NI-5` invariant in `authz.ValidateProfile`. |
| **Localhost Unix-socket / HTTP proxy from sandbox to `hq daemon`** | Requires punching socket/loopback access through host sandbox isolation (host-dependent, fragile) and expands the daemon attack surface to live SSRF/query-amplification from prompt-injected workers. Pre-staging keeps the sandbox 100% offline with strictly bounded inputs. |
| **Embed thread bodies directly in `events.json` (`Event.Prompt` or `Event.Metadata`)** | Violates [RFC-0017b](0017b-provenance-taint-and-offer-gateway.md) zero-prose ingress: `events.json` and `events_archive.jsonl` are readable outside `NI-4` taint, leak into journals/diagnostics/task boards, and bloat the lock-ranked active event file on every lease renewal. |
| **Always stage *every* polled item inside `RunPrecheck` (even non-desktop)** | Unnecessary eager fan-out when 50 unread emails arrive at once (many may be pruned via `prune-backlog` or wait behind quota circuit breakers). Staging **at dispatch time** for non-desktop accounts fetches strictly the active batch (`<= 8` threads), while staging **at poll time** is scoped strictly to `requires_desktop_session` accounts whose credential scope is ephemeral in memory. |
| **Store raw pre-fenced text with a fixed nonce on disk** | Weakens prompt-injection nonce isolation (replayed across retries) and freezes old sanitization rules on disk. Storing normalized `QuarantinedThread` and sanitizing + fencing with a fresh `store.RandomHex(16)` nonce on every `ReadItems` call eliminates both issues. |
| **Spawn `inbox-triage` workers even on `0/N` pre-stage failure (mirroring `sleep-consolidate` `Packet: unavailable`)** | Unlike `sleep-consolidate` (which has Vault journals), an `inbox-triage` worker has zero email prose without `watch read`. Deferring `0/N` batches under `host_preset_bridge` saves `100%` of wasted LLM tokens and prevents `interrupt` alert spam (`32` false alarms during the Dec 5–8 outage). |
| **Stage under `<vault>/memory/watcher/stage/` instead of `<vault>/private/watch_stage/`** | `memory/` is intended for lower-sensitivity kernel ledgers (which interactive sessions may read unless blocked explicitly). `<vault>/private/` is the Ring-0 `NI-4` sovereign tier (`protectedPrivateSubs`) blocking both reads and writes across *all* profiles (`⊥..⊤`), matching `private/delegates/requests/`. |

---

## 5. Security, Privacy & Containment Analysis

- **Ring-0 isolation (`NI-4` / `WS-1`):** Adding `"watch_stage"` to `protectedPrivateSubs` prevents untainted interactive sessions, Front Desk, subagents, `[Auto]` workers, delegates, and quarantined readers from directly inspecting raw staged channel prose via `read_file`, `grep_search`, `find_by_name`, or shell commands.
- **No taint bypass (`WS-2`):** An untainted session running `hq watch read` still writes fsynced `taint.Mark` **before** opening `private/watch_stage/threads/<hash>.json`, preserving monotonic downward attenuation (`⊤ → quarantined_reader`).
- **Scope confinement:** A quarantined worker can only read threads inside its own leased event batch (`itemAllowedByLeasedOrTaintedScope`), never another account's or another pending batch's staged files sitting in `private/watch_stage/threads/`.
- **Symlink & substitution defense (`WS-4`):** `os.Lstat` regular non-symlink checks + `filepath.EvalSymlinks` prefix validation prevent symlink escape; inner envelope `(connector, account, thread_key)` verification prevents hash-collision substitution.
- **Minimal low-sensitivity query surface:** `StageLowSensitivityQuery` enforces `qSpec.Sensitivity == "low"` and `callerTainted: true` projection *before* persistence — calendar event titles, descriptions, locations, and attendee emails are **never** written to `private/watch_stage/queries/`.
- **External-repo global plugin deployments:** Staged payloads reside inside the same `<vault>/private/` tree that `taint.Mark` (`<vault>/private/taint/`) already writes to during `hq watch read`, requiring no extra host sandbox mounts.
- **Zero-internal-leak OSS boundary:** All staged data lives exclusively inside the git-ignored private Vault (`local/private/watch_stage/`). Nothing enters the public `agy-hq` repository; `go.mod` remains 0 external dependencies (`H4-A`), and CI gates `P1`–`P6` remain green.

---

## 6. Migration, Compatibility & Post-Rollout Recovery

### 6.1 Vault Schema Migration (`v13 → v14`, Additive)

1. Add `private/watch_stage/` to `templates/gitignore.tmpl`.
2. Bump `vault.CurrentSchemaVersion` from `13` to `14` in `internal/vault/migrate.go`:
   - Merge `gitignore.tmpl` additively into `<vault>/.gitignore`.
   - Create `<vault>/private/watch_stage/{threads,queries}` with mode `0o700`.
3. Backward compatibility:
   - New `Event.Metadata` keys (`watch_stage_status`, `watch_stage_at`, `watch_stage_missing`, `watch_stage_error`) and `StatusReport` fields (`staged_threads`, `staged_queries`, `staged_bytes`) are purely additive; older binaries ignore them.
   - Mock-directory tests (`HQ_GMAIL_MOCK_DIR`, `HQ_GCAL_MOCK_DIR`) and standalone hosts without `host_preset_bridge` continue to pass via live fallback when no staged file exists.

### 6.2 Post-Rollout Recovery Runbook (`gmail:work` — 65 Poisoned Items)

As verified in [Research 31 §6](../research/31_quarantined_watcher_sandbox_network_isolation_audit.md), `evalBuiltinGmail` polls via `DefaultQuery` (`label:INBOX is:unread ...`) rather than filtering on `PollCursor`:

```sh
# 1. Build, upgrade global binary + plugin, and migrate Vault schema (v13 -> v14)
go build -o ./bin/hq ./cmd/hq
./bin/hq upgrade          # or ./bin/hq plugin install --global
./bin/hq migrate

# 2. Restart hq daemon so the new binary owns RegisteredWatchPrestage
# (also check daily spawn quota before draining backlog: ~8 coalesced batches at MaxBatchEvents=8)
./bin/hq status

# 3. Canary check: wait for (or send) 1 fresh inbound email to gmail:work and confirm end-to-end
#    staged read -> ack -> Stop cleanup (0 DNS/502/BypassSandbox errors, staged_threads returns to 0)
./bin/hq watch status --connector=gmail --account=work

# 4. Once canary passes, clear the 65 dead-lettered items and matching dropped archive records
#    (unblocks DedupIncludesDropped)
./bin/hq watch reset-poisoned --connector=gmail --account=work

# 5. Trigger immediate poll (re-enqueues ONLY items still unread in INBOX; already-read items are skipped)
./bin/hq watch precheck --connector=gmail --account=work

# 6. Preview automated-mail pruning before daemon drains the backlog
./bin/hq watch prune-backlog --connector=gmail --account=work --dry-run

# 7. Verify recovery: poisoned=0, staged_threads drains back to 0 after Stop, 0 DNS/502/BypassSandbox errors
./bin/hq watch status --connector=gmail --account=work
```

> **Note for cursor-advancing connectors (non-Gmail / external `hq-connector-protocol/v1`):** `hq watch reset-poisoned` intentionally preserves `AccountWatchState.PollCursor` so clearing one poisoned item never forces a deep re-poll beyond `MaxAckedHistory = 1024`. Operators recovering a cursor-advancing connector after an extended outage should inspect missed items directly or manually adjust the account's cursor if required.

---

## 7. Phased Implementation Plan (Phase 2 — After Approval)

All edits keep `go.mod` dependency-free (`Gate H4-A`) and leave all 5 `Gate H5-F` monolith files untouched (`+0` LOC on `kernel.go`, `main.go`, `hooks.go`, `webui.go`, `workspace_lifecycle.go`):

| Increment | Priority | Scope | Key Files |
|---|---|---|---|
| **2A — Staging Store, `NI-4` Guard & Profile-Aware `NI-5`** | `P0` | `internal/watcher/stage.go` (envelopes, atomic write, `Lstat`+`EvalSymlinks`, truncation to `256 KiB`, `16 MiB` total cap, `CleanupUnreferencedStagedThreads`, `PruneStagedPayloads`, `isSandboxNetworkError`); `"watch_stage"` in `protectedPrivateSubs` + dynamic denial string; profile-aware `noPromptBypassDenial`; `templates/gitignore.tmpl` + Vault schema `v13 → v14` | `internal/watcher/stage.go` *(new)*, `internal/hooks/pre_tool.go`, `internal/hooks/noprompt.go`, `templates/gitignore.tmpl`, `internal/vault/migrate.go` |
| **2B — Daemon Pre-Stage, `ReadItems`, `StageOffer` & Cleanup** | `P0` | `events.DeferBatchWithDelay` + `completedAcked` return from `LeaseNextBatchesWithReaped`; synchronous `kernel.RegisteredWatchPrestage` in `DispatchPendingEvents` (`15s` cap, hybrid defer on `0/N`, `7d` `desktop_deferred` age cap, `RemoveUnboundTaskBySlug` on deferral, opaque metadata, prompt hints); `ReadItems` staged lookup after `taint.Mark` + fresh-nonce sanitization + `<= 5s` bounded tainted live fallback + exit `3` `WATCH_STAGE_UNAVAILABLE`; `offer.StageOffer` staged inspection under taint (live `InspectThread` kept in `RegisterPreconditions`); cleanup wired into `CompleteConversationEvents`, `completedAcked` reap, `ReconcileAutoTasks`, `RecordPoisonedDrops`, `PruneBacklog`, `ResetPoisoned`, daemon `hbTicker`, and `memory compact` (zero rewrite on `ack`); `hq watch stage` CLI + `watch status` counters | `internal/events/events.go`, `internal/kernel/events_dispatch.go`, `internal/kernel/auto_reconcile.go`, `internal/watcher/watcher.go`, `internal/offer/offer.go`, `internal/vault/journal.go`, `cmd/hq/extensions_cli.go`, `cmd/hq/ops_cli.go` |
| **2C — Desktop Piggyback, `freebusy` Query Staging, Skill & E2E** | `P1` | Poll-time pre-staging for `requires_desktop_session` accounts in `RunPrecheck` (`MaxPollPrestageThreads = 16`, pending unstaged check in `DesktopPollNeeded`); rolling `7d` pre-projected low-sensitivity `freebusy` staging + local interval filtering in `watcher.Query` + exit `3` `WATCH_QUERY_UNAVAILABLE`; `inbox-triage/SKILL.md` notes; `PRD-0003` + `CUJ-62` / `CUJ-63` E2E tests | `internal/watcher/watcher.go`, `internal/watcher/desktop_piggyback.go`, `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md`, `docs/product/0003-critical-user-journeys.md`, `internal/e2e/cuj62_watcher_prestaging_test.go` *(new)* |

---

## 8. Test Plan

Unit tests accompany every increment (`internal/watcher/stage_test.go`, `internal/offer/offer_test.go`, `internal/hooks/noprompt_test.go`, `internal/kernel/events_dispatch_test.go`). Two new end-to-end journeys will be added to [PRD-0003](../product/0003-critical-user-journeys.md) in Phase 2:

| CUJ | Scenario | Pass Condition |
|---|---|---|
| **CUJ-62 Offline Watcher Read, Offer Staging & Lifecycle Cleanup** | Enqueue `gmail` batch (2 threads, one with >`256 KiB` body, one with active HTML `<script>` + `<<<` lookalike + 2 replies). Run `DispatchPendingEvents` with `RegisteredWatchPrestage`, then disable the connector binary (simulating `127.0.0.1:53: connection refused`). Run `hq watch read`, `hq offer stage`, `hq watch ack`, `CompleteConversationEvents`, plus direct `read_file`/shell attempts on `private/watch_stage/`. | `private/watch_stage/` blocked across all profiles (`WS-1`); `taint.Mark` persisted before read (`WS-2`); oversized body trimmed preserving newest headers & `AuthenticatedParticipants`; `<script>`/`<<<` stripped and two consecutive reads emit distinct 16-byte hex nonces (`WS-3`); symlink/identity mismatch rejected (`WS-4`); `offer stage` enforces `participant_lock` offline via staged data while `hq approve` still runs live `InspectThread` (`WS-6`); `ack` leaves staged file untouched (zero rewrite, preserving same-turn out-of-order `offer stage`); `CompleteConversationEvents` and `completedAcked` lease reap unlink unreferenced files while keeping files referenced by a sibling pending event; `0/N` failure under `host_preset_bridge` defers with `0` spawns and no orphaned `ActiveTask`. |
| **CUJ-63 Desktop Piggyback, `freebusy` Query Staging, Profile-Aware `NI-5` & Poison Recovery** | (a) Poll a `requires_desktop_session: true` connector with `allowDesktop = true`, then clear desktop scope and dispatch via daemon; (b) dispatch an unstaged desktop batch with no desktop scope; (c) stage a `gcalendar` `freebusy` snapshot (`7d`), query a sub-window offline and an out-of-window range offline; (d) trigger `BypassSandbox: true` across `quarantined_reader`, `scoped_delegate`, `sleep-consolidate`, and generic `unattended_auto`; (e) run `hq watch reset-poisoned`. | (a) Piggyback-staged thread dispatches and reads offline with zero `ANTIGRAVITY_CREDENTIAL_SCOPE` written to disk (`WS-5`); (b) unstaged desktop batch defers with `countAttempt == false` (`desktop_deferred`, zero poison increment) until `CreatedAt` exceeds `7d`, when it drops cleanly; (c) lazy `freebusy` refresh runs on any watcher batch when stale, in-window `freebusy` returns projected `{start, end}` slots only (`source: "staged"`), out-of-window / miss applies bounded `<= 5s` live fallback and returns exit `3` `WATCH_QUERY_UNAVAILABLE`; (d) each profile receives its profile-specific `NI-5` remediation (`sleep-consolidate` unchanged); (e) `reset-poisoned` clears `PoisonedItems`, dropped archive rows, and matching staged files. |

---

## 9. Resolved Decisions (`/grill-me` — `2026-12-08`)

1. **Offline verb scope:** Bundle all three sandbox-blocked quarantined verbs in Phase 2 — thread pre-staging (`hq watch read` + `hq offer stage` under taint, keeping live `InspectThread` at `hq approve`) **and** rolling `7d` pre-projected `freebusy` query snapshots (`hq watch query`) with exit-`3` degradation. Legacy `hq gchat read-quarantined` stays out of scope.
2. **`0/N` pre-stage failure & `desktop_deferred` cap:** Under `host_preset_bridge` / `native_force_ask`, defer `0/N` without spawning (`0` LLM tokens). Transient failures count toward `MaxAttempts`; `desktop_deferred` defers for `2m` with `countAttempt = false` plus a **`7d` `CreatedAt` age cap** (dropping/poisoning past `7d` so an abandoned or misconfigured account cannot wedge its `ScopeKey`).
3. **Store keying & sanitization timing:** Content-addressed per `(connector, account, thread_key)` (`threads/<hex32>.json`) with `item_id` presence freshness checks, exact envelope identity verification, raw normalized `QuarantinedThread` at rest (`0600`, `NI-4`), and canonical sanitization + fresh 16-byte nonce fencing strictly at `ReadItems` read time.
4. **`hq watch ack` cleanup timing:** **Zero rewrite on `ack`** (avoiding up to `256 KiB` write amplification right before `Stop` deletes the file, while keeping same-turn out-of-order `ack` → `offer stage` working). Unlink unreferenced staged files immediately on `Stop` finalization (`CompleteConversationEvents`), `completedAcked` lease reap (`<= 15m` from `LeaseNextBatchesWithReaped`), `ReconcileAutoTasks`, `RecordPoisonedDrops`, `PruneBacklog`, `ResetPoisoned`, and the `72h` TTL sweep.
5. **`freebusy` refresh trigger:** Refresh lazily inside `PrestageBatch` (in parallel with thread fetches under `BatchPrestageTimeout`) whenever **any** watcher batch runs and the cached snapshot is missing or older than `20m` (1 call per 20m active, `0` when idle), covering plain-text scheduling emails missed by `HasSchedule` heuristics, plus `desktop_piggyback` (`15m`).
6. **Staged-miss fallback under taint:** Attempt a bounded (`<= 5s`) live connector fallback on staged miss so local mock tests and non-sandboxing hosts keep working seamlessly, mapping sandbox/network/desktop errors to exit `3` (`WATCH_STAGE_UNAVAILABLE` / `WATCH_QUERY_UNAVAILABLE`).
7. **Daemon `fast_tick` execution:** Keep `PrestageBatch` synchronous inside `DispatchPendingEvents` with a `15s` cap (matching `RegisteredDreamPrestage`, zero extra daemon concurrency).
8. **Byte & TTL constants:** Accepted as proposed — `MaxStagedThreadBytes = 256 KiB`, `MaxStagedQueryBytes = 64 KiB`, `MaxStagedTotalBytes = 16 MiB`, `DefaultStagedThreadTTL = 72h`, `StagedThreadReuseWindow = 30m`, `DefaultStagedQueryTTL = 20m`, `DefaultFreebusyLookahead = 7d`, `MaxPollPrestageThreads = 16`.
9. **Post-rollout recovery (`65` poisoned `gmail:work` items):** **Canary first** on the first fresh inbound email after Phase 2 deploy, verify staged read → `ack` → `Stop` cleanup with zero DNS/`502`/`BypassSandbox` errors, then run `hq watch reset-poisoned --connector=gmail --account=work` with a `prune-backlog --dry-run` check.
