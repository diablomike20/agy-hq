# RFC-0036: Daemon Pre-Staging for Quarantined Watcher Reads, Offer Inspection & Low-Sensitivity Queries

- **Status:** Implemented (Rev 2 — Fable 5.2 audit integrated; Phases 2A–2C implemented & verified via CUJ-62/63)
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
| **1. Protected staging store** | No disk staging for watcher threads or queries; `events.json` holds opaque IDs only. | Add `<vault>/private/watch_stage/{threads,queries}/` (`0700`/`0600`, self-contained `.gitignore` `*`, Vault schema `v13 → v14` gate), covered by `protectedPrivateSubs` (`NI-4`) + ancestor `grep_search`/`find_by_name` guard on `private/`. Store thread payloads opaque at rest (`gzip+base64`, stdlib), read via `store.OpenReadNoFollow` + `fstat` + `LimitReader`, with envelope identity checks and strict byte caps (`256 KiB`/thread, `64 KiB`/query, `16 MiB` total). | `0` |
| **2. Daemon & piggyback pre-staging** | Unsandboxed `hq daemon` and `desktop_piggyback.go` poll IDs without fetching thread payloads. | Mirror `RegisteredDreamPrestage` with `kernel.RegisteredWatchPrestage` (defaulting to `watcher.PrestageBatch`, zero import cycle) before `RegisterTask` in `DispatchPendingEvents`, dispatching non-connector batches first under one shared `15s` pre-stage budget. Split `partial` leases before spawn (`events.SplitLeasedBatch`) so `ack --all` never acks unread mail. Classify `unavailable` via `ProtocolError.Code` so connector-wide outages defer without poisoning. For `requires_desktop_session` accounts, pre-stage threads post-step-6 commit and refresh queries via a separate handler even when zero pollable desktop connectors exist. | `0` |
| **3. Offline sandbox reads, offers & queries** | `watch read`, `offer stage`, and `watch query` (`freebusy`) all call live network connectors inside the sandbox. | `watcher.ReadItems` persists fsynced `taint.Mark` **first**, reads fresh staged `QuarantinedThread` (`fetch_started_at >= max(ev.CreatedAt)`), normalizes header fields, and runs `SanitizeBoundedSubject`, `SanitizeUntrustedBody`, and fresh-nonce `renderQuarantinedThreadFence` at read time (exit `3` on miss). `offer.StageOffer` maps item ID → thread key and reuses staged non-empty `HeadItemID` + `AuthenticatedParticipants` under taint (keeping **live** `InspectThread` at `hq approve`). `watcher.Query` serves rolling typed RFC3339 `{start,end}` `freebusy` slots in-process with exit `0` `{"available": false, "code": "WATCH_QUERY_UNAVAILABLE"}` degradation. | `0` |
| **4. Retention & lifecycle cleanup** | N/A | Zero rewrite on `hq watch ack`; atomic `RankEvents` check-and-unlink of unreferenced thread files on `CompleteConversationEvents` (`Stop`), `ReapedLease.CompletedAcked` (`<= 15m`), `RecordPoisonedDrops`, `PruneBacklog`, and `ResetPoisoned` (leaving healthy active files & queries untouched; skipping `ReconcileAutoTasks` to preserve same-turn `ack → offer stage`), plus periodic `72h` thread / `20m` query TTL and `.tmp-*` reaping. | `0` |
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
| **WS-1 Ring-0 Guard & Opaque Rest** | `<vault>/private/watch_stage/**` is listed in `protectedPrivateSubs` (`0700` dirs / `0600` files, Vault `.gitignore` + self-contained `private/watch_stage/.gitignore` `*`, refused below schema `v14`), blocking direct LLM file/shell references to `watch_stage` across all profiles (`⊥..⊤`) and blocking `grep_search`/`find_by_name` rooted directly at `private/`. Thread bodies are stored opaque at rest (`gzip+base64`, stdlib) so broad interactive `grep` scans over the workspace or `local/` never match raw channel prose. No sender, subject, or body ever enters `events.json`. |
| **WS-2 Taint-Before-Staged-Read** | `watcher.ReadItems` verifies `itemAllowedByLeasedOrTaintedScope` AND persists fsynced monotonic `taint.Mark` strictly **before** opening any file under `private/watch_stage/`. |
| **WS-3 Read-Time Sanitization & Fresh Nonces** | Every staged `QuarantinedThread` has `Connector`/`Account`/`ThreadKey` normalized to the requested identity, `HeadItemID`/`ItemID`/`Timestamp` validated/bounded, and passes through `SanitizeBoundedSubject`, `SanitizeUntrustedBody`, and `renderQuarantinedThreadFence` with a fresh per-call `store.RandomHex(16)` nonce at `ReadItems` read time. Nonces are never persisted on disk. |
| **WS-4 Containment, FD Safety & Identity Binding** | Every read under `private/watch_stage/` verifies non-symlink directory ancestry, canonical `filepath.EvalSymlinks` containment under `WatchStageRoot`, `store.OpenReadNoFollow` + `fstat` regular/private check + `io.LimitReader`, `schema_version == 1`, `now < staged_at + TTL`, and exact `(connector, account, thread_key)` (or `query_name`) equality inside the decoded envelope. |
| **WS-5 Zero Credential Material in Stage/Stamps** | Stage envelopes (`private/watch_stage/**`) and `.desktop_piggyback_stamp` contain only normalized thread/query data or RFC3339 timestamps — never OAuth tokens, cookies, or `ANTIGRAVITY_CREDENTIAL_SCOPE`. *(Note: `ANTIGRAVITY_CREDENTIAL_SCOPE` is already persisted separately by `kernel.RecordLiveLSSession` in `private/runtime/ls_session.json`, `ls_client.go:270,301`.)* |
| **WS-6 Apply-Time Live Verification** | Staging refuses empty threads (`len(Messages) == 0` or empty `HeadItemID`). `offer.StageOffer` maps item IDs to thread keys and reuses staged `HeadItemID` + `AuthenticatedParticipants` under taint only when `HeadItemID != ""` (preserving RFC 5322 `participant_lock`); `offer.RegisterPreconditions` continues to execute live `connector.InspectThread` at `hq approve` time whenever `expectedHeadItemId != ""`. |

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
// ThreadGzipB64 holds the stdlib gzip+base64 JSON encoding of connector.QuarantinedThread
// (single source of truth for HeadItemID/AuthenticatedParticipants; opaque to raw grep scans).
type StagedThreadEnvelope struct {
	SchemaVersion     int    `json:"schema_version"`
	Connector         string `json:"connector"`
	Account           string `json:"account"`
	ThreadKey         string `json:"thread_key"`
	FetchStartedAt    string `json:"fetch_started_at"` // RFC3339Nano timestamp captured BEFORE connector call
	StagedAt          string `json:"staged_at"`
	StagedBy          string `json:"staged_by"` // "daemon_dispatch" | "desktop_piggyback" | "daemon_precheck" | "cli_manual"
	BodyTruncated     bool   `json:"body_truncated,omitempty"`
	TruncatedMessages int    `json:"truncated_messages,omitempty"`
	RawBytes          int    `json:"raw_bytes"` // unescaped JSON byte size of QuarantinedThread
	ThreadGzipB64     string `json:"thread_gzip_b64"`
}

// FreebusySlot is a strictly typed low-sensitivity busy interval (zero titles/attendees).
type FreebusySlot struct {
	Start string `json:"start"` // RFC3339 UTC
	End   string `json:"end"`   // RFC3339 UTC
}

// StagedQueryEnvelope persists a strictly typed, pre-projected low-sensitivity query snapshot
// (e.g. gcalendar freebusy) inside <vault>/private/watch_stage/queries/<hash>.json (0600).
type StagedQueryEnvelope struct {
	SchemaVersion int            `json:"schema_version"`
	Connector     string         `json:"connector"`
	Account       string         `json:"account"`
	QueryName     string         `json:"query_name"`
	Sensitivity   string         `json:"sensitivity"` // MUST be "low"
	WindowStart   string         `json:"window_start"`
	WindowEnd     string         `json:"window_end"`
	StagedAt      string         `json:"staged_at"`
	StagedBy      string         `json:"staged_by"`
	Busy          []FreebusySlot `json:"busy"`
}
```

#### 3.2.3 Deterministic Truncation & Total Store Cap

- **Per-thread trimming (`trimThreadToMaxBytes`):** Serialize `connector.QuarantinedThread` with `json.NewEncoder` and `SetEscapeHTML(false)` so HTML `<`, `>`, `&` do not inflate to 6-byte `\u003c` sequences. Reject empty threads (`len(Messages) == 0` or `strings.TrimSpace(HeadItemID) == ""`) as a fetch failure (`P1-2`). While encoded thread JSON exceeds `MaxStagedThreadBytes` (`256 KiB`), pick the **oldest** message whose body exceeds a small floor (`128` bytes), breaking ties by longest body, and halve its `Body` (appending `\n[truncated by watch_stage: exceeded 256 KiB budget]`). If all older bodies are already at floor, halve the newest message body last; if headers alone still exceed `256 KiB`, drop oldest messages while preserving the newest message, `HeadItemID`, and full `AuthenticatedParticipants` slice (`ErrThreadExceedsStageCap` if a single message header still exceeds `256 KiB`). Set `BodyTruncated = true` and `TruncatedMessages`. Compress the final JSON with `compress/gzip` + `encoding/base64` (`ThreadGzipB64`, opaque at rest; single source of truth without duplicated top-level `HeadItemID`/`AuthenticatedParticipants`).
- **Self-contained `.gitignore` & schema gate (`P1-5`):** On directory creation, atomically write `<vault>/private/watch_stage/.gitignore` containing `*\n` (`0600`). Before writing any staged payload, inspect `<vault>/memory/schema_version.json` directly (no `watcher → vault` import): if a persisted version satisfies `0 < version < 14`, refuse with `ErrWatchStageSchemaRequired` so an unmigrated Vault never commits staged files in `SnapshotVault`'s `git add -A`.
- **Single TTL source of truth:** TTL validity is derived from `StagedAt + DefaultStagedThreadTTL` (`72h`, falling back to file `mtime` if corrupt) and `StagedAt + DefaultStagedQueryTTL` (`20m`), eliminating redundant `expires_at` fields.
- **Global store cap (`MaxStagedTotalBytes = 16 MiB`):** Before writing a new staged file, scan existing file sizes in `threads/` and `queries/`. If `total + len(newBytes) > MaxStagedTotalBytes`, first run `PruneStagedPayloads` (evicting expired files + `.tmp-*`), then evict oldest unreferenced thread files (outside any active event in `events.json`). If active unacked threads alone exceed `16 MiB`, refuse the write with `ErrStageBudgetExceeded` (classified as non-poisoning connector deferral in `DispatchPendingEvents`, `P0-2`).
- **Atomic writes & lock ranks:** Writes use `store.WriteAtomic` (`0o600`, temp file `.tmp-<base>-<hex>` + `fsync` + rename). Reads use `store.OpenReadNoFollow` + `fstat` (`store.VerifyOwnedPrivateFile` on non-Windows) + `io.LimitReader(f, MaxStagedThreadBytes*2)` (`P2-17`). No new `store.Rank` is added. Cleanup executes inside a single `RankEvents` critical section (`events.WithActiveEventsLock`, `P1-6`), acquiring zero additional locks.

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
2. **Execution ordering (`P2-2`, `P2-4`):** Reorder leased batches so **non-connector** batches dispatch first (timers, `channel_inbound`, continuations are never blocked behind connector I/O). Share **one** `BatchPrestageTimeout` (`15s`) budget across all connector batches in a single `DispatchPendingEvents` call; any connector batch left when the budget expires is deferred cleanly (`countAttempt = false`, `" (deferred: "` label). Run `PrestageBatch` **after** quota check and `NI-6` pre-spawn fence, and **before** `RegisterTask` (eliminating task add/remove churn on every 2m `desktop_deferred` cycle).
3. Extract unique `(connector, account, thread_key)` triples across `batch.Events` (at most `MaxBatchEvents = 8` unique threads per batch) along with `maxEventCreatedAt` (`RFC3339` max `ev.CreatedAt` per thread).
4. **Freshness & reuse (`P1-1`, `P0-2`):** Capture `fetchStartedAt = time.Now().UTC()` **before** calling `connector.ReadQuarantined`. A staged envelope is **fresh for the batch** iff `env.FetchStartedAt >= maxEventCreatedAt` (and unexpired `< 72h`).
   - If existing envelope is fresh AND `now.Sub(env.StagedAt) < StagedThreadReuseWindow` (`30m`): **skip refetch** and count as `reused` (`<1ms`, zero subprocesses).
   - Otherwise, fetch via `connector.ReadQuarantined` in `connector.RunPool` (`DefaultMaxWorkers = 4`). Reject empty responses (`len(Messages) == 0 || strings.TrimSpace(HeadItemID) == ""`) as a transient/permanent error (`P1-2`).
   - **Refresh-failure precedence (`P0-2`, `P0-1`):** If refetch fails AND an unexpired existing envelope is **still fresh for the batch** (`fetch_started_at >= maxEventCreatedAt`, only older than `30m`), **reuse** the existing valid snapshot instead of failing. Conversely, if the existing snapshot is **stale** (`fetch_started_at < maxEventCreatedAt`, e.g., new message `M2` arrived) and refetch fails, **remove** the stale file so `ReadItems` can never serve `M1` while the worker acks `M2`!
   - **Concurrent-writer guard (`P1-1`):** Before atomic rename, skip overwriting if an existing valid file already has a newer `FetchStartedAt`.
5. **Lazy `freebusy` outside the thread pool (`P2-3`, `P2-14`):** After thread fetches finish (using any remaining call budget, or in parallel outside `RunPool`'s 4 thread workers), best-effort refresh any enabled connector query declaring `sensitivity == "low"` and `prestage: true` (defaulting `true` on `gcalendar.freebusy`) whose staged snapshot is missing or older than `DefaultStagedQueryTTL` (`20m`). Never fails the thread batch.
6. Persist **opaque status metadata only** via `events.RecordEventMetadata` (`watch_stage_status`, `watch_stage_at`, `watch_stage_missing`, `watch_stage_error` sanitized `<= 180` chars; `watch_stage_error_code` normalized from `ProtocolError.Code`).

#### 3.3.2 Outcome Matrix (Preventing Doomed Spawns)

Unlike `sleep-consolidate` (which can still consolidate meaningfully from journals when `DreamPacket` fails), an `inbox-triage` worker in a network-isolated sandbox has **zero** message data when `0/N` threads are staged.

| `PrestageBatch` Outcome | `host_preset_bridge` / `native_force_ask` ON | Standalone Host (bridge OFF) | Cleanup of Unbound `ActiveTask` |
|---|---|---|---|
| **`staged` (`N/N`)** | Append prompt line: `Watch Stage: N/N thread(s) pre-staged for offline hq watch read; never request BypassSandbox.` Spawn worker. | Same (worker still benefits from `0ms` staged reads). | N/A |
| **`partial` (`0 < k < N`)** | **Split lease before spawn (`P0-1`):** call `events.SplitLeasedBatch` to release missing events back to `pending` (respecting `ProtocolError.Code`: `countAttempt = true` only for `permanent` per-thread errors; `false` with delay for transient/desktop/budget) and rebuild `Events`, `Title`, and `Prompt` strictly for the `k` staged thread(s). Thus canonical `--thread=...` and `hq watch ack --all` remain 100% safe and cannot ack unread mail! | Same lease split when bridge OFF if desired, or spawn staged subset safely (reusing one code path eliminates prompt-only reliance). | N/A (runs before `RegisterTask`) |
| **`desktop_deferred` (`0/N`, desktop scope absent or hydration failing)** | **Do NOT spawn.** Defer batch for `2m` (`countAttempt = false` via `DeferBatchWithDelay`, action includes `" (deferred: "`) so items are **never poisoned** while desktop is closed or scope hydration is transient. Once an event's `CreatedAt` exceeds `DesktopDeferredMaxAge` (`7d`), drop/poison it (`lastError = "desktop credential scope unavailable for >7d"`). Emit single-episode `brief_rollup` stall notice (`IncidentKey` scoped per `conn:acct:desktop_deferred`) when desktop LS is reachable. | Same (live worker also lacks desktop scope). | Zero churn (runs before `RegisterTask`) |
| **`unavailable` (`0/N`, connector-wide: `auth_expired`, `transient`, timeout, `budget`, `schema_required`)** | **Do NOT spawn** (`0` LLM tokens; `P0-2`). Defer **without counting attempts** (`countAttempt = false`, `2m` capped backoff, action includes `" (deferred: "`) with a single-episode `brief_rollup` notice so a >13m OAuth expiry or 5xx outage **never** mass-poisons the account. | Spawn worker with `Watch Stage: unavailable (<code>); falling back to live hq watch read; never request BypassSandbox.` | Zero churn (runs before `RegisterTask`) |
| **`unavailable` (`0/N`, per-thread `permanent` error)** | **Do NOT spawn.** Defer via `events.DeferBatchOnSpawnError` (`countAttempt = true`, `5s/30s/2m/10m` backoff); drops/poisons after `MaxAttempts`. | Same or spawn fallback. | Zero churn (runs before `RegisterTask`) |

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
    S-->>D: HIT (fresh: fetch_started_at >= max(ev.CreatedAt)) -> reused, 0 network calls
    D->>W: Spawn worker (HostPresetRequestReview)
    W->>W: taint.Mark (fsync)
    W->>S: hq watch read -> HIT -> Sanitize + Fresh Nonce Fence
    W->>S: hq watch query freebusy -> HIT -> filtered busy[] JSON
    W->>S: hq offer stage -> HIT -> HeadItemID + AuthenticatedParticipants
    W->>E: hq watch ack --all (0 stage rewrite)
    H->>S: CompleteConversationEvents unlinks unreferenced staged files
```

Changes for `requires_desktop_session` connectors:

1. **In `watcher.RunPrecheck` (`internal/watcher/watcher.go`, **after** Step 6 state/cursor commit at line `991`, with its own independent bounded timeout — `P1-4`):**
   - Never delay `PollCursor`/`AckedItemIDs` commit or fight `gatekeeper.go`'s `15s` poll timeout.
   - For any polled target where `rc.EffectiveRequiresDesktopSession(vaultDir, acct) && allowDesktop && !opts.DryRun`:
     - Collect unique `thread_key`s from newly enqueued `eventsBatch` items **plus** existing `StatusPending` events for `(connID, acct)` lacking a fresh staged file (`fetch_started_at >= max(ev.CreatedAt)`).
     - Pre-stage up to `MaxPollPrestageThreads = 16` threads using `connector.RunPool` with `allowDesktop = true` and `staged_by = "desktop_piggyback"` (when `opts.DesktopOnly`) or `"daemon_precheck"`.
     - Failures are non-fatal to `RunPrecheck`.
2. **Separate query refresh handler (`watcher.RefreshStagedQueries`, `P1-4`):**
   - Called from `cmd/hq/extensions_cli.go` `watch precheck --desktop-only` **even when zero pollable desktop connectors exist** (fixing the `watcher.go:552-554` early return when only `gcalendar` — which has `poll.enabled: false` — requires a desktop session!).
3. **In `watcher.DesktopPollNeeded` (`internal/watcher/desktop_piggyback.go:30-75`):**
   - Preserve existing `15m` poll cadence check, return `needed = true` if a desktop account has any `StatusPending` event lacking a fresh staged thread, **and** return `needed = true` if any enabled desktop connector declares a `prestage: true` low-sensitivity query (e.g., `gcalendar.freebusy`) whose staged snapshot is missing or older than `minInterval` (still singleflight-gated by `.desktop_piggyback_stamp`).
4. **In `PrestageBatch` (`internal/watcher/stage.go`):**
   - Always check `LoadStagedThread` **before** checking `EffectiveRequiresDesktopSession && !allowDesktop`. Thus a piggyback-staged thread dispatches cleanly even after the desktop session closes!
   - When `LoadStagedThread` misses (or is stale, `fetch_started_at < max(ev.CreatedAt)`) AND `rc.EffectiveRequiresDesktopSession(vaultDir, acct)` AND `!connector.HasActiveDesktopPluginScope(vaultDir)`: classify that thread as `desktop_scope_unavailable` without spawning a doomed CLI subprocess.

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
   - Validates non-symlink directory ancestry, `EvalSymlinks` containment, `store.OpenReadNoFollow` + `fstat` (`store.VerifyOwnedPrivateFile`) + `io.LimitReader`, `schema_version == 1`, `now < staged_at + DefaultStagedThreadTTL`, `fetch_started_at >= max(ev.CreatedAt)` for the active leased batch, `tk` not listed in the lease's `watch_stage_missing`, and exact `(connID, account, tk)` identity.
   - If the caller is **tainted / has a watcher lease**, **prefer the staged hit directly** (`0ms`, zero DNS/network delay).
   - If the caller is **untainted interactive** (e.g., manual operator `hq watch read` with no active watcher lease), try live `connector.ReadQuarantined` first so manual reads always reflect real-time state, falling back to staged only if live fails (or allow explicit `--prefer-staged` if desired).
2. **Staged miss / expired / corrupt → bounded live fallback:**
   - Call `connector.ReadQuarantined(liveCtx, vaultDir, rc.FQID, account, tk, allowDesktop)` — bounded by `TaintedLiveFallbackTimeout` (`5s`) when the caller is tainted **and** `host_preset_bridge || native_force_ask` is active so a hanging sandbox proxy never stalls a turn, while `127.0.0.1:53` RSTs fail in `<5ms` (preserves 100% compatibility with existing mock-dir unit tests `HQ_GMAIL_MOCK_DIR` and standalone or non-sandboxing hosts).
   - If live read fails for a quarantined/tainted caller with a recognizable sandbox/network/desktop error (`IsSandboxNetworkError(rErr)`: `127.0.0.1:53`, `connection refused`, `no such host`, `502`, `network is unreachable`, `operation not permitted`, `no active desktop conversation`, `i/o timeout`), wrap as typed `*WatchStageUnavailableError` causing `cmd/hq/extensions_cli.go` to exit **`3`** with one canonical line:
     ```text
     WATCH_STAGE_UNAVAILABLE: thread <tk> on <conn>:<acct> has no staged payload and live read failed inside sandbox (<reason>); do not retry with BypassSandbox; leave this item unacked for daemon retry.
     ```
3. **Read-time sanitization & fresh nonce fencing (ALWAYS runs on both staged and live `QuarantinedThread`):**
   - Normalize `qt.Connector = connID`, `qt.Account = account`, `qt.ThreadKey = tk`; sanitize/bound `qt.HeadItemID`, per-message `ItemID`, and `Timestamp`.
   - `qt.SubjectOrRoom = SanitizeBoundedSubject(qt.SubjectOrRoom, 160)`
   - Per-message `SanitizeBoundedSubject` on `Sender` (`160`), `To` (`240`), `Cc` (`240`) and `SanitizeUntrustedBody` on `Body`.
   - `renderQuarantinedThreadFence(qt)` with a **fresh** `store.RandomHex(16)` nonce.
   - If `env.BodyTruncated == true`, include a single metadata header line inside the fence (`Truncated: true (<k> message body/bodies trimmed to fit 256 KiB stage cap)`).
   - In `--json` mode (`extensions_cli.go:543-553`), optionally add `"sources": map[string]string{tk: "staged"|"live"}` (additive field, non-breaking).

#### 3.4.2 `offer.StageOffer` (`internal/offer/offer.go:210-220`)

`internal/offer` is currently imported only by `cmd/hq/extensions_cli.go`, and `internal/watcher` does not import `internal/offer` — so `internal/offer` imports `internal/watcher` with **zero import cycle**.

When `threadKey != "" && rc.Manifest.Capabilities.InspectThread != nil && rc.Manifest.Capabilities.InspectThread.Enabled`:

1. **If `isTainted`:** Map any caller-supplied item ID to its canonical `thread_key` via the conversation's leased watcher events (`offer.go:106` accepts item IDs), then check `watcher.LoadStagedThread(vaultDir, rc.ID, acct, resolvedThreadKey, time.Now())` (verifying `fetch_started_at >= max(ev.CreatedAt)` and non-empty `thread.HeadItemID`).
   - **Hit:** Populate `expectedHeadItemID` (`thread.HeadItemID`) and `authParticipants` (`thread.AuthenticatedParticipants`) decoded from `ThreadGzipB64`, setting `meta["inspectionSource"] = "staged"`. If `thread.HeadItemID == ""` OR (`rc.EffectiveParticipantLock(vaultDir)` is `true` and `len(authParticipants) == 0` AND `accCfg.Email == ""`), fall through to live `InspectThread` so we **never** silently weaken stale-head verification or `participant_lock`!
   - **Miss:** Fall through to live `connector.InspectThread(...)` (bounded by `TaintedLiveFallbackTimeout = 5s` only when `host_preset_bridge || native_force_ask` is active, setting `meta["inspectionSource"] = "live"`). If that fails with a sandbox/network error, return a clear error advising not to retry with `BypassSandbox`.
2. **If `!isTainted` (interactive/owner session):** Keep existing live `connector.InspectThread(...)` unchanged.
3. **At `hq approve` time (`offer.RegisterPreconditions`, `internal/offer/offer.go:25-61`):** **Unchanged — ALWAYS executes live `connector.InspectThread`.** Any reply arriving between daemon pre-stage and human approval still triggers the stale-offer rejection before sending (`WS-6`).

#### 3.4.3 `watcher.Query` (`internal/watcher/watcher.go:1246-1262`, e.g., `gcalendar` `freebusy`)

For `hq watch query --connector=<id> [--account=<acct>] --query=<name>`:

1. **Pre-staging (`StageLowSensitivityQuery` in `internal/watcher/stage.go`, `P1-3`, `P2-14`):**
   - Strictly refuses any query where `strings.ToLower(qSpec.Sensitivity) != "low"`.
   - Declares optional `prestage: bool` on `connector.QuerySpec` (`internal/connector/manifest.go`; enabled on `templates/connectors/gcalendar/connector.json` `freebusy`, with default fallback for legacy `gcalendar.freebusy` manifests). Resolves target account via `DefaultAccount`, sole configured account, or `"default"` (same rule as `ReadItems`).
   - For `freebusy`: queries rolling window `[start, end]` = `[now.UTC().Truncate(15*time.Minute), now.UTC().Truncate(15*time.Minute).Add(DefaultFreebusyLookahead)]` (`7d`).
   - **Strict nested slot re-projection (`P1-3`):** Because `connector.QueryContext` (`builtin_drivers.go:1824-1832`) projects top-level keys only on the live CLI path, `StageLowSensitivityQuery` explicitly extracts `busy[]` elements into typed `FreebusySlot{Start, End}` structs, discarding all extra keys (titles, locations, attendees). Every timestamp is validated as RFC3339 (normalized to UTC); date-only all-day values (`YYYY-MM-DD`) are preserved conservatively as full-day UTC bounds (`00:00:00Z`..next day `00:00:00Z`, never silently dropped); malformed slots fail closed so incomplete busy data is never presented as "free".
   - Size cap: `MaxStagedQueryBytes = 64 KiB`; TTL: `DefaultStagedQueryTTL = 20m`.
2. **Reading inside `watcher.Query` (`P2-15`):**
   - When `callerTainted == true` and `queryName == "freebusy"` (after enforcing existing foreign-account check `watcher.go:1255-1257` and `sensitivity == "low"` check):
     - Load `LoadStagedQuery(vaultDir, connID, account, "freebusy", now)`.
     - Parse requested `params["start"]` and `params["end"]` (RFC3339; default to `[now, now+24h]` when omitted).
     - If `[reqStart, reqEnd]` is contained inside `[env.WindowStart, env.WindowEnd]`, filter `env.Busy` intervals overlapping `[reqStart, reqEnd]` (`slotEnd > reqStart && slotStart < reqEnd`) in pure Go (`0ms`, `0` network calls), returning `{"available": true, "start": reqStart, "end": reqEnd, "busy": filtered, "source": "staged", "staged_at": env.StagedAt}`.
   - **Out-of-window / non-`freebusy` query / staged miss:** Attempt live `connector.QueryContext` (bounded by `TaintedLiveFallbackTimeout = 5s` **only** when `host_preset_bridge || native_force_ask` is active, `P2-9`). If live fails for a tainted caller with a sandbox/network/desktop error, return **exit `0`** with structured JSON (`P2-15`, avoiding `toolErrorCount` / RSI mining inflation for optional context queries):
     ```json
     {"available": false, "code": "WATCH_QUERY_UNAVAILABLE", "connector": "<conn>", "query": "<query>", "reason": "<sanitized>", "guidance": "Do not retry with BypassSandbox; continue triage without calendar availability and note it was not verified."}
     ```

---

### 3.5 Pillar 4 — Retention & Lifecycle Cleanup Matrix

Every staged thread file under `<vault>/private/watch_stage/threads/` follows a bounded, crash-safe lifecycle without reference-count drift:

| Event / Lifecycle Point | Code Location | Action on `private/watch_stage/` | Rationale |
|---|---|---|---|
| **Pre-stage write** | `PrestageBatch` / `RunPrecheck` | Write `threads/<hash>.json` (`0600`, `gzip+base64`) with `staged_at = now` (`DefaultStagedThreadTTL = 72h`) | Covers retries, weekends, and quota circuit holds |
| **`hq watch ack`** | `watcher.Ack` (`watcher.go:1266`) | **No stage-file rewrite** (marks `acked="1"` only) | Avoids rewriting up to `256 KiB` JSON right before `Stop` deletes it; keeps same-turn out-of-order `offer stage` working |
| **Worker `Stop` (`completed` / `dropped`)** | `kernel.CompleteConversationEvents` (`events_dispatch.go:609`) | Call `watcher.CleanupUnreferencedStagedThreads(vaultDir, finalizedTriples)` | Immediate `<1s` unlink at normal turn end; protects sibling active events sharing the same `thread_key` |
| **Acked lease reap (`completedAcked`)** | `events.LeaseNextBatchesWithReaped` (`events.go:606-613`, `ReapedLease.CompletedAcked = true`, `ConvID = ""`) → `DispatchPendingEvents` | Unlink `completedAcked` watcher triples via `CleanupUnreferencedStagedThreads` (no signature change to `LeaseNextBatchesWithReaped`) | Caps missed-`Stop` residue at `<= 15m` (`fastTicker` checks every `15s`) with zero `ack`-path write amplification and zero call-site churn |
| **Worker `Stop` (`requeued`) / Lease reap** | `FinalizeByConversation` / `LeaseNextBatchesWithReaped` | **Retain** staged file | Retry attempt `2..N` reuses fresh snapshot in `<1ms` |
| **Daemon auto-reconcile (`ackedToComplete`)** | `kernel.ReconcileAutoTasks` (`auto_reconcile.go:113`) | **Leave file to `Stop` or TTL (`P2-12`)** | `2m` grace can fire mid-turn while worker is still running; preserves same-turn `ack → offer stage` |
| **Dead-letter drop (`AttemptCount == MaxAttempts`)** | `watcher.RecordPoisonedDrops` (`watcher.go:1338`) | Call `CleanupUnreferencedStagedThreads` for dropped `(conn, acct, tk)` | Poisoned items will not dispatch again until reset + re-polled |
| **Backlog prune (`--reclassify`)** | `watcher.PruneBacklog` (`watcher.go:1632`) | Call `CleanupUnreferencedStagedThreads` for auto-rollup-pruned events | Coalesced duplicate threads stay referenced by the surviving pending event |
| **Operator recovery (`reset-poisoned`)** | `watcher.ResetPoisoned` (`watcher.go:1419`) | Delete **only unreferenced** staged thread files matching `(connFilter, acctFilter)` (`P2-13`; leave healthy active files & query snapshots intact) | Guarantees re-polled items receive fresh snapshots without breaking in-flight batches |
| **Periodic TTL sweep** | Daemon `hbTicker` (`30m`, `cmd/hq/ops_cli.go:259`) + `hq memory compact` (`internal/vault/journal.go:387`) | `watcher.PruneStagedPayloads(vaultDir, now)`: delete expired `threads/*.json` (`staged_at + 72h <= now` or corrupt/mtime `> 72h`), expired `queries/*.json` (`staged_at + 20m <= now` or corrupt/mtime `> 2h`), and stale **`.tmp-*`** (`> 1h`, matching `store.WriteAtomic` `store.go:316`, `P2-1`) | Crash-safe backstop catching any orphaned file or crashed atomic write temp |

**`CleanupUnreferencedStagedThreads` algorithm (`P1-6`, strictly atomic under `RankEvents`):**
1. Deduplicate candidate `(conn, acct, threadKey)` triples. If empty, return `0`.
2. Execute `events.WithActiveEventsLock(vaultDir, func(active []events.Event) error { ... })` — holds `RankEvents = 40` across **both** reference inspection and `os.Remove` (acquires zero other locks, preventing a concurrent `EnqueueBatch` from writing a fresh snapshot that gets unlinked!).
3. Inside the callback, build set of `(conn, acct, threadKey)` appearing on any active event where `ev.Status == StatusPending || (ev.Status == StatusLeased && ev.Metadata["acked"] != "1")`.
4. For each candidate **not** in that active unacked set, verify non-symlink regular file under `WatchStageRoot` and `os.Remove`. Never fails the caller on `os.ErrNotExist`.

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
- Note in Step 1 (`Data-Minimized Context`) that on `WATCH_QUERY_UNAVAILABLE` (exit `0` with `available: false`), proceed with triage without `freebusy` context and note in the card/offer that calendar availability was not verified.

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
#    (e.g. kill existing `hq daemon` / restart launchd or systemd service, then launch `hq daemon`)
pkill -f "hq daemon" || true
nohup ~/.local/bin/hq daemon >/dev/null 2>&1 &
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
| **2A — Staging Store, `NI-4` Guard & Profile-Aware `NI-5`** | `P0` | `internal/watcher/stage.go` (envelopes with `ThreadGzipB64`, atomic write, `store.OpenReadNoFollow`+`fstat`+`LimitReader`+`EvalSymlinks`, self-contained `.gitignore` + schema `<14` gate, `SetEscapeHTML(false)` truncation to `256 KiB`, `16 MiB` total cap, atomic `CleanupUnreferencedStagedThreads`, `PruneStagedPayloads` reaping `.tmp-*`, `IsSandboxNetworkError`); `"watch_stage"` in `protectedPrivateSubs` + dynamic denial string + ancestor `private/` guard for `grep_search`/`find_by_name`; profile-aware `noPromptBypassDenial`; `QuerySpec.Prestage`; `templates/gitignore.tmpl` + Vault schema `v13 → v14` | `internal/watcher/stage.go` *(new)*, `internal/hooks/pre_tool.go`, `internal/hooks/noprompt.go`, `internal/connector/manifest.go`, `templates/connectors/gcalendar/connector.json`, `templates/gitignore.tmpl`, `internal/vault/migrate.go` |
| **2B — Daemon Pre-Stage, `ReadItems`, `StageOffer` & Cleanup** | `P0` | `events.DeferBatchWithDelay`, `events.SplitLeasedBatch`, `events.WithActiveEventsLock`, `ReapedLease.CompletedAcked`; synchronous `kernel.RegisteredWatchPrestage` in `DispatchPendingEvents` (non-connector batches first, shared `15s` cap, before `RegisterTask`, `partial` lease split, `ProtocolError.Code` outage classification, `7d` `desktop_deferred` age cap, `" (deferred: "` label, opaque metadata, prompt hints); `ReadItems` staged lookup after `taint.Mark` + header normalization + fresh-nonce sanitization + gated `<= 5s` tainted live fallback + exit `3` `WATCH_STAGE_UNAVAILABLE`; `offer.StageOffer` item-ID map + staged inspection under taint (live `InspectThread` kept in `RegisterPreconditions`); cleanup wired into `CompleteConversationEvents`, `completedAcked` reap, `RecordPoisonedDrops`, `PruneBacklog`, `ResetPoisoned` (preserving healthy active files & queries), daemon `hbTicker`, and `memory compact` (zero rewrite on `ack`, skipped in `ReconcileAutoTasks`); `hq watch stage` CLI (refused for tainted + `[Auto]`) + `watch status` counters | `internal/events/reap.go`, `internal/events/events.go`, `internal/kernel/events_dispatch.go`, `internal/watcher/watcher.go`, `internal/offer/offer.go`, `internal/vault/journal.go`, `cmd/hq/extensions_cli.go`, `cmd/hq/ops_cli.go` |
| **2C — Desktop Piggyback, `freebusy` Query Staging, Skill & E2E** | `P1` | Post-step-6 poll-time pre-staging for `requires_desktop_session` accounts in `RunPrecheck` (`MaxPollPrestageThreads = 16`, independent timeout) + separate `RefreshStagedQueries` for non-pollable desktop connectors (`gcalendar`) + pending unstaged / stale query checks in `DesktopPollNeeded`; rolling `7d` typed RFC3339 `FreebusySlot` staging (all-day `YYYY-MM-DD` expanded conservatively) + local interval filtering in `watcher.Query` + exit `0` `available: false` (`WATCH_QUERY_UNAVAILABLE`); `inbox-triage/SKILL.md` notes; `PRD-0003` + `CUJ-62` / `CUJ-63` E2E tests | `internal/watcher/watcher.go`, `internal/watcher/desktop_piggyback.go`, `cmd/hq/extensions_cli.go`, `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md`, `docs/product/0003-critical-user-journeys.md`, `internal/e2e/cuj62_watcher_prestaging_test.go` *(new)* |

---

## 8. Test Plan

Unit tests accompany every increment (`internal/watcher/stage_test.go`, `internal/offer/offer_test.go`, `internal/hooks/noprompt_test.go`, `internal/kernel/events_dispatch_test.go`). Two new end-to-end journeys will be added to [PRD-0003](../product/0003-critical-user-journeys.md) in Phase 2:

| CUJ | Scenario | Pass Condition |
|---|---|---|
| **CUJ-62 Offline Watcher Read, Offer Staging & Lifecycle Cleanup** | Enqueue `gmail` batch (2 threads, one with >`256 KiB` body, one with active HTML `<script>` + `<<<` lookalike + 2 replies). Run `DispatchPendingEvents` with `RegisteredWatchPrestage`, then disable the connector binary (simulating `127.0.0.1:53: connection refused`). Run `hq watch read`, `hq offer stage`, `hq watch ack`, `CompleteConversationEvents`, plus direct `read_file`/shell attempts on `private/watch_stage/`. | `private/watch_stage/` blocked across all profiles (`WS-1`); `taint.Mark` persisted before read (`WS-2`); oversized body trimmed preserving newest headers & `AuthenticatedParticipants`; `<script>`/`<<<` stripped and two consecutive reads emit distinct 16-byte hex nonces (`WS-3`); symlink/identity mismatch rejected (`WS-4`); `offer stage` enforces `participant_lock` offline via staged data while `hq approve` still runs live `InspectThread` (`WS-6`); `ack` leaves staged file untouched (zero rewrite, preserving same-turn out-of-order `offer stage`); `CompleteConversationEvents` and `completedAcked` lease reap unlink unreferenced files while keeping files referenced by a sibling pending event; `0/N` failure under `host_preset_bridge` defers with `0` spawns and no orphaned `ActiveTask`. |
| **CUJ-63 Desktop Piggyback, `freebusy` Query Staging, Profile-Aware `NI-5` & Poison Recovery** | (a) Poll a `requires_desktop_session: true` connector with `allowDesktop = true`, then clear desktop scope and dispatch via daemon; (b) dispatch an unstaged desktop batch with no desktop scope; (c) stage a `gcalendar` `freebusy` snapshot (`7d`, including all-day `YYYY-MM-DD` slot), query a sub-window offline and an out-of-window range offline; (d) trigger `BypassSandbox: true` across `quarantined_reader`, `scoped_delegate`, `sleep-consolidate`, and generic `unattended_auto`; (e) run `hq watch reset-poisoned` and `hq watch stage` under `[Auto]`. | (a) Piggyback-staged thread dispatches and reads offline with zero `ANTIGRAVITY_CREDENTIAL_SCOPE` written to stage/stamps (`WS-5`); non-pollable `gcalendar` `freebusy` refreshes via `RefreshStagedQueries`; (b) unstaged desktop batch defers with `countAttempt == false` (`desktop_deferred`, zero poison increment) until `CreatedAt` exceeds `7d`, when it drops cleanly; (c) lazy `freebusy` refresh runs outside thread pool when stale, in-window `freebusy` returns typed `{start, end}` slots only (`available: true, source: "staged"`), out-of-window / miss applies gated `<= 5s` live fallback and returns exit `0` JSON `{"available": false, "code": "WATCH_QUERY_UNAVAILABLE"}`; (d) each profile receives its profile-specific `NI-5` remediation (`sleep-consolidate` unchanged); (e) `reset-poisoned` clears `PoisonedItems`, dropped archive rows, and unreferenced matching staged thread files while preserving healthy active files & queries; `hq watch stage` is refused for tainted and `[Auto]` callers. |

---

## 9. Resolved Decisions (`/grill-me` — `2026-12-08`)

1. **Offline verb scope:** Bundle all three sandbox-blocked quarantined verbs in Phase 2 — thread pre-staging (`hq watch read` + `hq offer stage` under taint, keeping live `InspectThread` at `hq approve`) **and** rolling `7d` pre-projected `freebusy` query snapshots (`hq watch query`, refined to exit-`0` `available: false` in item 10). Legacy `hq gchat read-quarantined` stays out of scope.
2. **`0/N` pre-stage failure & `desktop_deferred` cap:** Under `host_preset_bridge` / `native_force_ask`, defer `0/N` without spawning (`0` LLM tokens). Per-thread `permanent` errors count toward `MaxAttempts`, while connector-wide outages defer without poisoning (item 10 `P0-2`); `desktop_deferred` defers for `2m` with `countAttempt = false` plus a **`7d` `CreatedAt` age cap** (dropping/poisoning past `7d` so an abandoned or misconfigured account cannot wedge its `ScopeKey`).
3. **Store keying & sanitization timing:** Content-addressed per `(connector, account, thread_key)` (`threads/<hex32>.json`) with `fetch_started_at >= max(ev.CreatedAt)` freshness checks (item 10 `P1-1`), exact envelope identity verification, opaque `gzip+base64` normalized `QuarantinedThread` at rest (`0600`, `NI-4`, item 10 `P1-5`), and canonical sanitization + fresh 16-byte nonce fencing strictly at `ReadItems` read time.
4. **`hq watch ack` cleanup timing:** **Zero rewrite on `ack`** (avoiding up to `256 KiB` write amplification right before `Stop` deletes the file, while keeping same-turn out-of-order `ack` → `offer stage` working). Unlink unreferenced staged files atomically under `RankEvents` on `Stop` finalization (`CompleteConversationEvents`), `completedAcked` lease reap (`<= 15m` via `ReapedLease.CompletedAcked`), `RecordPoisonedDrops`, `PruneBacklog`, `ResetPoisoned` (unreferenced matching files only), and the `72h` TTL sweep (skipping `ReconcileAutoTasks` per item 10).
5. **`freebusy` refresh trigger:** Refresh lazily inside `PrestageBatch` (outside the 4-worker thread pool under the shared `BatchPrestageTimeout`) whenever **any** watcher batch runs and the cached snapshot is missing or older than `20m` (1 call per 20m active, `0` when idle), covering plain-text scheduling emails missed by `HasSchedule` heuristics, plus `desktop_piggyback` (`15m`, via `RefreshStagedQueries`).
6. **Staged-miss fallback under taint:** Attempt a gated bounded (`<= 5s`, active when `host_preset_bridge || native_force_ask`) live connector fallback on staged miss so local mock tests and non-sandboxing hosts keep working seamlessly, mapping sandbox/network/desktop errors to exit `3` (`WATCH_STAGE_UNAVAILABLE`) for `watch read` and exit `0` `{"available": false, "code": "WATCH_QUERY_UNAVAILABLE"}` for `watch query`.
7. **Daemon `fast_tick` execution:** Keep `PrestageBatch` synchronous inside `DispatchPendingEvents` with one shared `15s` cap per call (matching `RegisteredDreamPrestage`, zero extra daemon concurrency).
8. **Byte & TTL constants:** Accepted as proposed — `MaxStagedThreadBytes = 256 KiB`, `MaxStagedQueryBytes = 64 KiB`, `MaxStagedTotalBytes = 16 MiB`, `DefaultStagedThreadTTL = 72h`, `StagedThreadReuseWindow = 30m`, `DefaultStagedQueryTTL = 20m`, `DefaultFreebusyLookahead = 7d`, `MaxPollPrestageThreads = 16`.
9. **Post-rollout recovery (`65` poisoned `gmail:work` items):** **Canary first** on the first fresh inbound email after Phase 2 deploy, verify staged read → `ack` → `Stop` cleanup with zero DNS/`502`/`BypassSandbox` errors, then run `hq watch reset-poisoned --connector=gmail --account=work` with a `prune-backlog --dry-run` check.
10. **Fable 5.2 Adversarial Review Revisions (`Rev 2`, `2026-12-08`):**
    - **`P0-1` Lease split on `partial`:** `events.SplitLeasedBatch` releases missing events before spawn and rebuilds `Events`/`Title`/`Prompt` strictly for the staged subset; stale snapshots whose refresh failed are unlinked immediately, and `watch_stage_missing` keys are treated as misses in `ReadItems`.
    - **`P0-2` Outage classification:** Defer connector-wide `unavailable` causes (`auth_expired`, `transient`, timeout, desktop-idle, `ErrStageBudgetExceeded`, `ErrWatchStageSchemaRequired`) with `countAttempt = false` (`2m` delay + single-episode notice); count attempts only on per-thread `permanent` errors. On refresh failure, reuse an unexpired snapshot that is still fresh for the batch (`30m` only skips refetch).
    - **`P1-1` `fetch_started_at` freshness:** Replace `item_id ∈ Thread.Messages` with `fetch_started_at >= max(ev.CreatedAt)` checked in both `PrestageBatch` and `ReadItems` (and monotonic overwrite guard before rename).
    - **`P1-2` Empty/head-less guard & item-ID mapping:** Treat `len(Messages) == 0` or empty `HeadItemID` as fetch failure; map item ID → thread key in `offer.StageOffer` and fall through to live when staged `HeadItemID` is empty.
    - **`P1-3` Typed `busy[]` slots:** Re-project live CLI `busy[]` entries into typed RFC3339 `FreebusySlot{Start, End}` structs (all-day `YYYY-MM-DD` expanded conservatively to full UTC day; malformed slots fail closed).
    - **`P1-4` Non-pollable desktop queries & post-commit staging:** Separate `watcher.RefreshStagedQueries` invoked even with zero pollable desktop connectors, include stale `prestage: true` queries in `DesktopPollNeeded`, and run poll-time staging **after** step-6 state commit with its own timeout.
    - **`P1-5` Opaque at rest & pre-migration guard:** Store `ThreadGzipB64` (stdlib `gzip+base64`), write self-contained `private/watch_stage/.gitignore` (`*`), refuse staging when persisted schema `< 14`, and deny `grep_search`/`find_by_name` rooted directly at `private/`.
    - **`P1-6` Atomic cleanup:** Execute reference check and `os.Remove` inside one `RankEvents` critical section (`events.WithActiveEventsLock`).
    - **`P2` refinements:** Reap `.tmp-*` (`store.WriteAtomic`), share one `15s` prestage budget per `DispatchPendingEvents` call (non-connector batches first, before `RegisterTask`, `" (deferred: "` label), run `freebusy` outside thread `RunPool`, add `ReapedLease.CompletedAcked` flag (no signature change), gate `5s` live fallback on `host_preset_bridge`/`native_force_ask`, disable HTML escaping when sizing threads, drop duplicated top-level `HeadItemID`/`AuthenticatedParticipants`/`expires_at`, skip unlink in `ReconcileAutoTasks`, preserve healthy active files & queries in `ResetPoisoned`, add `QuerySpec.Prestage`, return **exit `0` `{"available": false, "code": "WATCH_QUERY_UNAVAILABLE"}`** for optional `watch query` misses, deny `hq watch stage` for `[Auto]` callers, open via `store.OpenReadNoFollow` + `fstat` + `LimitReader`, normalize fence header fields, narrow `WS-5` to stage envelopes & stamps, and include daemon restart command in §6.2.
