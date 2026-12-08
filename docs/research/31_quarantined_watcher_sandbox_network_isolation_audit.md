# 31 — Forensic Audit: Quarantined Watcher Sandbox Network Isolation, Dead-Lettered Channel Triage & Sibling Live-Connector Calls

> **Status:** Complete (Phase 1 Research Audit — Feeds [RFC-0036](../design/0036-watcher-daemon-prestaging.md))
> **Date:** 2026-12-08
> **Scope:** Root-cause audit of the `2026-12-05` → `2026-12-08` `gmail:work` channel-triage outage against `origin/main` at `6feef46` (`v0.4.1-dev`, Vault schema `v13`): `internal/kernel/events_dispatch.go`, `internal/authz/authz.go`, `internal/watcher/watcher.go`, `internal/watcher/desktop_piggyback.go`, `internal/offer/offer.go`, `internal/connector/builtin_drivers.go`, `internal/hooks/pre_tool.go`, `internal/hooks/noprompt.go`, and `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md`.
> **Evidence:** One production Vault (`local/memory/watcher/state.json`, `events_archive.jsonl`, `tasks.json`, `outbox/items.jsonl`, and `journal/` turn counters from `2026-11-17` → `2026-12-08`).
> **Privacy Note:** Zero message bodies, subjects, senders, email addresses, thread/item IDs, or external binary names are reproduced. Only aggregate counts, UTC timestamps, schema shapes, and generic error classes (`127.0.0.1:53: connection refused`, `HTTP 502`) are reported.

---

## 1. Executive Summary

Starting **`2026-12-05T00:17:18Z`**, unattended `[Auto] Channel Triage` (`inbox-triage`) workers stopped completing on `gmail:work`, dropping from **1,247 consecutive `done` events** (`2026-11-17` → `2026-12-04T23:31:00Z`) to a **100% dead-letter rate**: **65 of 65** events (`62` unique threads, `50` routine-tier urgency-signaled items) exhausted `DefaultMaxAttempts = 5` and landed in `AccountWatchState.PoisonedItems`, wasting **197 spawned worker conversations** across **42 coalesced tasks** (`200/200` tainted journal turns recorded tool errors).

Meanwhile, **0-token background polling (`hq watch precheck`) stayed 100% healthy** (`920` automated bulk rollups emitted during the exact same window), because `hq daemon` runs outside the agent terminal sandbox.

The outage is the exact channel-watcher analogue of the transcript-verifier failure audited in [Research 28](28_nightly_consolidation_cascade_and_auto_sandbox_lease_audit.md) and fixed for `sleep-consolidate` in [RFC-0033](../design/0033-nightly-consolidation-hardening.md):

1. **Kernel pushes a network-isolated host sandbox onto quarantined workers (`RC-1`).** `DispatchPendingEvents` binds `TaintOnSpawn: true` events to `authz.ProfileQuarantinedReader` (`HostPreset: HostPresetRequestReview` → `AGENT_PERMISSION_PRESET_REQUEST_REVIEW`), isolating the terminal sandbox from outbound DNS and network (`127.0.0.1:53: connection refused`, sandbox proxy `HTTP 502`).
2. **Watcher precheck persists opaque IDs only, leaving `hq watch read` to fetch live (`RC-2`).** `watcher.RunPrecheck` rightly omits sender/subject/body from `events.json` ([RFC-0017b](../design/0017b-provenance-taint-and-offer-gateway.md)), but stores no daemon-staged thread copy on disk. `watcher.ReadItems` therefore executes `connector.ReadQuarantined` (e.g., the configured CLI transport `get_thread` verb, `readonly get-thread --json -- <thread_key>`) live inside the network-isolated sandbox.
3. **RFC-0033 `NI-5` rightly closed the silent `BypassSandbox` escape hatch (`RC-3`).** Prior to `NI-5` (`internal/hooks/noprompt.go:146-161`, commits `6ed049c`–`9a91953`), single canonical `hq watch read` retries with `BypassSandbox: true` received `auto_approve` under `pre_tool.go:422-424`. On `2026-12-04`, `26/44` (`59.1%`) tainted turns recorded tool errors yet `101/101` events still finished `done` because workers escaped the sandbox via `BypassSandbox: true`. Once `NI-5` went live, `sleep-consolidate` received an in-process daemon pre-stage (`RegisteredDreamPrestage`), but `inbox-triage` did not.
4. **Source audit surfaced two sibling sandbox-blocked verbs plus misleading `NI-5` remediation (`RC-4`).**
   - `hq offer stage` (`internal/offer/offer.go:213-220`) calls `connector.InspectThread` **live** inside the quarantined worker to fetch `HeadItemID` and `AuthenticatedParticipants` — even though `connector.QuarantinedThread` already carries identical fields from the exact same driver path.
   - `hq watch query` (`internal/watcher/watcher.go:1246-1262`, e.g., `gcalendar` `freebusy`) calls `connector.QueryContext` **live** inside the sandbox, and `gcalendar` additionally sets `requires_desktop_session: true`.
   - `noPromptBypassDenial` (`internal/hooks/noprompt.go:157-160`) emits hardcoded `sleep-consolidate` advice (`hq memory verify-transcript <id>` and `hq memory commit --verification=skipped`) to *all* profiles, including `quarantined_reader` sessions that are strictly forbidden from calling `hq memory commit`.

---

## 2. Empirical Incident Telemetry (`2026-11-17` → `2026-12-08`, UTC)

Configuration verified in the audited Vault's `config.yaml`:

- `approvals.interactive_preset: low_friction`
- `approvals.interactive_gate_mode: native_force_ask`
- `approvals.host_preset_bridge: true`

### 2.1 Watcher Event Archive Transition (`connector:gmail`, account `work`)

| Window / UTC Date | `done` | `dropped` | Total | Failure Rate | Notes |
|---|---:|---:|---:|---:|---|
| `2026-11-17` → `2026-12-01` | 1,052 | 0 | 1,052 | `0.0%` | Healthy steady state |
| `2026-12-02` | 53 | 0 | 53 | `0.0%` | Pre-`NI-5` rollout |
| `2026-12-03` | 41 | 0 | 41 | `0.0%` | RFC-0033 commits landed (`6ed049c`, `6f06977`, `9a91953`) |
| `2026-12-04` | 101 | 0 | 101 | `0.0%` | Last `done` at `2026-12-04T23:31:00Z` |
| `2026-12-05` | 0 | 21 | 21 | **`100.0%`** | First `dropped` at `2026-12-05T00:17:18Z` |
| `2026-12-06` *(Sun)* | 0 | 0 | 0 | — | Trigger cron runs weekdays `Mon–Fri` |
| `2026-12-07` | 0 | 33 | 33 | **`100.0%`** | 100% exhausted `attemptCount = 5` |
| `2026-12-08` *(partial)* | 0 | 11 | 11 | **`100.0%`** | Snapshot as of `06:59Z` (`last_polled: 04:45:27Z`) |
| **Total outage (`12-05`..`12-08`)** | **0** | **65** | **65** | **`100.0%`** | **62 unique threads; 50 `routine` tier** |

Every single one of the `65` dropped events recorded:

- `attemptCount: 5` (`events.DefaultMaxAttempts`)
- `lastError: "worker exited without acknowledging item (\`hq watch ack\`)"` (`internal/events/events.go:1313`)
- Added monotonically to `local/memory/watcher/state.json` → `accounts["gmail:work"].poisoned_items` (`poisoned = 65`, `acked = 1024`, `last_status = "ok"`).

### 2.2 Tainted Journal Turns, Wasted Spawns & Outbox Noise

| UTC Date | `watch:gmail:work` Task Attempts | Tainted Journal Turns | Turns with `toolErrorCount > 0` | Error-Turn Ratio |
|---|---:|---:|---:|---:|
| `2026-12-04` *(before cutoff)* | 39 | 44 | 26 | `59.1%` *(recovered via `BypassSandbox`)* |
| `2026-12-05` | 56 | 58 | 58 | **`100.0%`** |
| `2026-12-07` | 99 | 100 | 100 | **`100.0%`** |
| `2026-12-08` *(partial)* | 42 | 42 | 42 | **`100.0%`** |
| **Outage subtotal (`12-05`..`12-08`)** | **197** | **200** | **200** | **`100.0%`** |

- **Coalesced task footprint (`tasks.json`):** `42` archived `[Auto] Channel Triage` tasks since `2026-12-05`, carrying `155` entries in `supersededConversationIds` (`42 + 155 = 197` spawned conversations; batching via `MaxBatchEvents = 8` coalesced `65` items into `42` distinct tasks, averaging `4.69` attempts/task).
- **Outbox footprint (`sourceSkill == "inbox-triage"`, since `2026-12-05`):**
  - `932` `silent_ledger` items (`920` of which were healthy 0-token `"Automated gmail update"` rollups emitted by `hq daemon`'s unsandboxed `RunPrecheck`, proving daemon network access works continuously).
  - `68` `brief_rollup` items (`65` dead-letter notices from `watcher.RecordPoisonedDrops`, `internal/watcher/watcher.go:1404-1412`).
  - `32` `interrupt` items (workers alerting `[HQ] Front Desk` that triage was blocked on final attempt).
  - Error-signature counts across `inbox-triage` outbox cards: `bypass_sandbox_blocked = 47`, `dns_127_0_0_1_53 = 44`, `http_502 = 16`, `dead_letter_notice = 65`.

The `2026-12-04` row (`26/44` turns had tool errors while `101/101` events still succeeded) explains the sharp step function at `2026-12-05T00:17Z`: the host sandbox was **already** blocking live outbound reads on `2026-12-04`, and workers were transparently escaping it via single-command `BypassSandbox: true` auto-approval until RFC-0033 `NI-5` sealed that bypass.

---

## 3. Root-Cause Analysis (Code-Level)

### 3.1 `RC-1` — `DispatchPendingEvents` + `authz.BuildQuarantinedReader` Enforce Network-Isolated Sandbox

In [`internal/kernel/events_dispatch.go`](../../internal/kernel/events_dispatch.go#L492-L511), `bindSpawnedConv` executes during `OnCascadeCreated` (and again idempotently post-spawn):

1. `authz.BindSessionFromEvents` ([`internal/authz/authz.go`](../../internal/authz/authz.go#L628-L733)) reads `ev.TaintOnSpawn == true` (set by `watcher.RunPrecheck` at [`internal/watcher/watcher.go`](../../internal/watcher/watcher.go#L855)) and writes a v1 `taint.Record` (`Grant == nil`).
2. `authz.Resolve` resolves `Grant == nil` to `BuildQuarantinedReader` ([`internal/authz/authz.go`](../../internal/authz/authz.go#L305-L340)), which sets:
   - `HostPreset: HostPresetRequestReview` (`AGENT_PERMISSION_PRESET_REQUEST_REVIEW`, lines `62` & `71-72`)
   - `Exec.Mode: ExecStrictHQOnly`
   - `Exec.PreToolAutoApproveHQ: true`
   - `Exec.AllowSandboxBypass: false` (default zero value, enforced by `NI-5` at lines `242-245`).
3. When `approvals.host_preset_bridge` or `interactive_gate_mode == native_force_ask` is active (`events_dispatch.go:507-510`), `SyncConversationPermissionPreset` ([`internal/kernel/sidebar_sync.go`](../../internal/kernel/sidebar_sync.go#L521-L531)) pushes `AGENT_PERMISSION_PRESET_REQUEST_REVIEW` onto the new conversation. The host executes sandboxed `run_command` processes inside a namespace with no outbound DNS/network (loopback resolver `127.0.0.1:53` refuses connections; proxied HTTPS fails with `HTTP 502`).

**Important security observation:** Keeping `HostPresetRequestReview` and `AllowSandboxBypass: false` is **desirable** — a quarantined reader processes adversarial untrusted content and is the very last profile that should hold outbound network access inside its shell sandbox ([RFC-0026 §3.7](../design/0026-declarative-scoped-delegates.md)).

### 3.2 `RC-2` — `RunPrecheck` Persists Opaque IDs Only; `ReadItems` Fetches Live

- `watcher.RunPrecheck` ([`internal/watcher/watcher.go`](../../internal/watcher/watcher.go#L830-L868)) intentionally writes **zero** sender, subject, or body text into `events.json` (`Title` and `Prompt` carry only `connID`, `acct`, `itemID`, `threadKey`, and boolean urgency signal labels).
- Unlike `internal/delegates` ([`internal/delegates/state.go`](../../internal/delegates/state.go#L42-L58), writing raw request bodies to `<vault>/private/delegates/requests/<reqID>.json` at poll time) and `sleep-consolidate` ([`internal/kernel/events_dispatch.go`](../../internal/kernel/events_dispatch.go#L192-L244), invoking `RegisteredDreamPrestage` before spawn), `watcher` has **no** pre-staging store.
- Consequently, `watcher.ReadItems` ([`internal/watcher/watcher.go`](../../internal/watcher/watcher.go#L1213-L1241)) persists `taint.Mark` (which succeeds because `<vault>/private/taint/` is inside the mounted workspace Vault) and immediately calls:
  ```go
  qt, rErr := connector.ReadQuarantined(ctx, vaultDir, rc.FQID, account, tk, allowDesktop)
  ```
  For CLI-transport Gmail connectors (`templates/connectors/gmail/connector.json:19`), this runs the pinned CLI binary's `get_thread` verb (`readonly get-thread --json -- <thread_key>`) inside the network-isolated sandbox, hitting `127.0.0.1:53: connection refused` or `HTTP 502` on every invocation. Direct OAuth REST connectors (`internal/connector/builtin_drivers.go:1005-1062`) fail identically.
- Because the worker cannot read the thread, it obeys `.agents/plugins/agy-hq/skills/inbox-triage/SKILL.md` and does **not** call `hq watch ack`. On `Stop`, `FinalizeByConversation` ([`internal/events/events.go`](../../internal/events/events.go#L1297-L1322)) increments `AttemptCount` and requeues (`5s`, `30s`, `2m`, `10m`) until `AttemptCount == 5`, then transitions the event to `StatusDropped` and `RecordPoisonedDrops` appends the item to `PoisonedItems`.

### 3.3 `RC-3` — `NI-5` Blocks `BypassSandbox` Without Daemon Pre-Staging

In [`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go#L337-L340), `noPromptBypassDenial` ([`internal/hooks/noprompt.go`](../../internal/hooks/noprompt.go#L146-L161)) runs ahead of `run_command` auto-approval and denies any truthy `BypassSandbox` argument (camel/snake/kebab, recursive depth ≤ 4) whenever `!authzPol.Exec.AllowSandboxBypass || ctx.isUnattendedOrDescendant()`.

RFC-0033 intentionally closed `BypassSandbox` across *every* unattended and tainted profile, preventing prompt stalls and unauthorized sandbox escapes, and shipped `RegisteredDreamPrestage` so `sleep-consolidate` remained functional without leaving the sandbox. `inbox-triage` (`ProfileQuarantinedReader`) had no equivalent pre-staging seam.

### 3.4 `RC-4` — Complete Audit of All 12 `ProfileQuarantinedReader` Verbs

Auditing every verb in `quarantinedReaderVerbs` ([`internal/authz/authz.go`](../../internal/authz/authz.go#L157-L170)) against a network-isolated terminal sandbox:

| # | Allowed `hq` Verb | Implementation | Touches Network / Outside Vault? | Sandbox Status Today |
|---|---|---|---|---|
| 1 | `watch read` | `watcher.ReadItems` (`watcher.go:1113`) | **Yes** — `connector.ReadQuarantined` | **BROKEN** (primary outage) |
| 2 | `watch query` | `watcher.Query` (`watcher.go:1246`) | **Yes** — `connector.QueryContext` (e.g. `freebusy`) | **BROKEN** (plus `gcalendar` needs desktop scope) |
| 3 | `offer stage` | `offer.StageOffer` (`offer.go:213-220`) | **Yes** — `connector.InspectThread` | **BROKEN** (latent blocker right after `watch read`!) |
| 4 | `watch ack` | `watcher.Ack` (`watcher.go:1266`) | No (`events.json`, `watcher/state.json`) | OK |
| 5 | `outbox add` | `outbox.Add` | No (`memory/outbox/items.jsonl`) | OK |
| 6 | `timers set` | `timers.Add` | No (`memory/timers.json`) | OK |
| 7 | `goals mark-replied` | `proactive_cli.go:536` | No (`memory/goals.json`) | OK |
| 8 | `memory lookup` | `vault.LookupEntity` | No (`memory/entities/`) | OK |
| 9 | `brief format-quarantined` | `extensions_cli.go` | No (stdin JSON only under taint) | OK |
| 10–11 | `gchat read-quarantined` / `read` | `gchat.ReadQuarantinedThread` (`gchat.go:822`) | **Yes** — legacy `gchat` transport | Out of scope for v1 (legacy path; `gchat` connector uses `watch read`) |
| 12 | `gchat triage-result` | `messaging_helpers.go` | No (local JSON write) | OK |

#### Critical Sibling Discovery: `hq offer stage` (`internal/offer/offer.go:213-220`)

Every connector with `capabilities.inspect_thread.enabled == true` (including both `gmail` and `gchat`, `templates/connectors/*/connector.json`) triggers a **second live network call** inside `offer.StageOffer`:

```go
// internal/offer/offer.go:213-220
if threadKey != "" && rc.Manifest.Capabilities.InspectThread != nil && rc.Manifest.Capabilities.InspectThread.Enabled {
    insp, iErr := connector.InspectThread(ctx, vaultDir, rc.FQID, acct, threadKey, "", allowDesktop)
    if iErr != nil {
        return approvals.Proposal{}, fmt.Errorf("failed to inspect thread %q on %s: %w", threadKey, rc.ID, iErr)
    }
    expectedHeadItemID = strings.TrimSpace(insp.HeadItemID)
    authParticipants = insp.AuthenticatedParticipants
}
```

Crucially, `evalBuiltinGmail` ([`internal/connector/builtin_drivers.go`](../../internal/connector/builtin_drivers.go#L1270-L1347)) and `evalBuiltinGChat` ([`internal/connector/builtin_drivers.go`](../../internal/connector/builtin_drivers.go#L1435-L1452)) handle `inspect_thread` and `read_quarantined` in the **same branch**, populating the **exact same** `HeadItemID` and `AuthenticatedParticipants` on `connector.QuarantinedThread` ([`internal/connector/jsonmap.go`](../../internal/connector/jsonmap.go#L82-L90)). Meanwhile, `offer.RegisterPreconditions` ([`internal/offer/offer.go`](../../internal/offer/offer.go#L25-L61)) runs live `connector.InspectThread` again at **`hq approve`** time — outside the quarantined sandbox, under interactive human presence — verifying that remote head state has not advanced before sending.

Therefore, serving `StageOffer`'s inspection fields from the daemon-staged `QuarantinedThread` when `isTainted` fixes reply staging inside the sandbox with **zero** weakening of RFC 5322 `participant_lock` or apply-time stale-head checks.

#### Secondary Defect: Hardcoded `sleep-consolidate` Text in `noprompt.go`

[`internal/hooks/noprompt.go`](../../internal/hooks/noprompt.go#L157-L160) returns a single fixed string across every non-interactive profile:

> `...use the staged copy (\`hq memory verify-transcript <id>\`) or record the step as unavailable (\`hq memory commit --verification=skipped\`).`

When a `quarantined_reader` (`inbox-triage`), `scoped_delegate`, `classifier`, or generic `unattended_auto` worker attempts `BypassSandbox: true`, the hook tells it to invoke `sleep-consolidate` verbs that its own `EvalHQArgv` allowlist forbids.

---

## 4. Existing In-Repo Patterns to Reuse

| Pattern | Source Location | Key Properties Reused by RFC-0036 |
|---|---|---|
| **In-process daemon pre-stage hook** | `kernel.RegisteredDreamPrestage` (`internal/kernel/events_dispatch.go:192-244`) | Runs inside unsandboxed `hq daemon` immediately before spawn; persists status metadata via `events.RecordEventMetadata`; swappable `var` seam for deterministic tests. Note: `internal/kernel` already imports `internal/watcher` (`events_dispatch.go:22`), so zero import-cycle workaround is needed. |
| **LLM-invisible `private/` request store** | `private/delegates/requests/<reqID>.json` (`internal/delegates/state.go:42-58, 200-260`) | `0700` dirs / `0600` files, `store.WriteAtomic`, `os.Lstat` symlink/non-regular refusal, TTL reaper, zero raw prose in `events.json`. |
| **Path containment & bounded staging** | `internal/vault/dream_packet.go:140-153, 566-583, 724-743` | Canonical `EvalSymlinks` containment, strict per-file and total byte caps, non-symlink directory checks, additive Vault `.gitignore` rule via schema migration. |
| **Ring-0 `protectedPrivateSubs` guard** | `internal/hooks/pre_tool.go:23-26, 220-222, 364-380, 647-649` | Single slice automatically guards `read_file`, `write_file`, `edit_file`, `grep_search`, `find_by_name`, AND shell token/regex matching across **all** profiles (`⊥..⊤`, RFC-0026 `NI-4`). |
| **Hook-piggybacked desktop-SSO polling** | `watcher.MaybeLaunchDesktopPiggyback` (`internal/watcher/desktop_piggyback.go:80-156`) | Detached (`Setsid: true`) `hq watch precheck --desktop-only` holding `ANTIGRAVITY_CREDENTIAL_SCOPE` strictly in process memory with zero disk persistence. |
| **Existing lock hierarchy (`internal/store`)** | `RankWatcher = 30`, `RankEvents = 40`, `RankTaint = 70` (`internal/store/store.go:29-47`) | Per-thread atomic files require **no new lock rank**; cleanup queries active `events.json` outside `RankWatcher` so lock ordering is never violated. |

---

## 5. Desktop-Session Credential Scope Edge Case

Connectors where `rc.EffectiveRequiresDesktopSession(vaultDir, acct) == true` ([`internal/connector/builtin_drivers.go`](../../internal/connector/builtin_drivers.go#L443-L466), including `gcalendar` and CLI Gmail without explicit standalone binary/OAuth token) expose an asymmetry between `RunPrecheck` and `DispatchPendingEvents`:

- During **`Stop` hook piggyback** (`internal/hooks/stop.go:491` → `desktop_piggyback.go:143`), `hq watch precheck --desktop-only` inherits `ANTIGRAVITY_CREDENTIAL_SCOPE` in memory (its `.desktop_piggyback_stamp` writes only an RFC3339 timestamp).
- Later, **`hq daemon`** calls `DispatchPendingEvents` in a background process that only has desktop plugin scope if `<vault>/private/runtime/ls_session.json` (written separately by `kernel.RecordLiveLSSession`, `ls_client.go:270,301`) points to a currently TCP-reachable Language Server (`connector.HasActiveDesktopPluginScope`, `builtin_drivers.go:342-348`).

If thread staging occurred *only* inside `DispatchPendingEvents`, a `requires_desktop_session` account polled by a piggyback child would fail to stage whenever the daemon lacked live LS credential scope (e.g., immediately after the user closed the desktop app). Staging desktop-scoped threads **during `RunPrecheck`** (while `allowDesktop == true` is live in memory) and **reusing** fresh staged files inside `DispatchPendingEvents` solves both paths cleanly without writing any credential material into staged envelopes or piggyback stamps.

---

## 6. Post-Outage Recovery Mechanics (`PollCursor` Check)

Inspecting `evalBuiltinGmail` ([`internal/connector/builtin_drivers.go`](../../internal/connector/builtin_drivers.go#L1209-L1268)) confirms:

- Gmail's `poll_cursor` (a 16-hex message ID in the audited Vault) is recorded as `nextCur = id`, **not** sent as a `historyId` filter to `loadGmailRawMessages`. Instead, `poll` runs `DefaultQuery` (`label:INBOX is:unread -category:promotions -category:social -category:forums`).
- `watcher.ResetPoisoned` ([`internal/watcher/watcher.go`](../../internal/watcher/watcher.go#L1419-L1475)) clears `PoisonedItems` and transient counters under `RankWatcher`, then calls `events.ClearDroppedWatcherEvents` ([`internal/events/events.go`](../../internal/events/events.go#L1693-L1757)) under `RankEvents` to remove matching `StatusDropped` rows from `events.json` and `events_archive.jsonl` (unblocking `DedupIncludesDropped: true`).
- Therefore, for `gmail:work`, running `hq watch reset-poisoned --connector=gmail --account=work` followed by `hq watch precheck` re-enqueues **only** those poisoned items still unread in `INBOX` (~`8` coalesced batches at `MaxBatchEvents = 8`, not `65` separate worker spawns), skipping items the user already read/archived manually during the outage.
- For **cursor-advancing connectors** (e.g., external `hq-connector-protocol/v1` drivers that honor `req.Cursor`), `ResetPoisoned` intentionally preserves `PollCursor` to avoid re-polling beyond `MaxAckedHistory = 1024`; operators must be advised of this difference in the recovery runbook.

---

## 7. Design Requirements Handed Off to RFC-0036

1. **Zero sandbox weakening:** Keep `HostPresetRequestReview` (`AGENT_PERMISSION_PRESET_REQUEST_REVIEW`) and `NI-5` (`AllowSandboxBypass: false`) on `ProfileQuarantinedReader`.
2. **Ring-0 protected staging store:** Store bounded thread and low-sensitivity query snapshots under `<vault>/private/watch_stage/` (`0700`/`0600`), git-ignored (Vault schema `v13 → v14`), covered by `protectedPrivateSubs` (`NI-4`), with `Lstat` + `EvalSymlinks` containment and envelope identity verification.
3. **Preserve strict taint-before-read & read-time sanitization:** `watcher.ReadItems` must call `taint.Mark` *before* opening any staged file and always apply `SanitizeBoundedSubject`, `SanitizeUntrustedBody`, and fresh-nonce `renderQuarantinedThreadFence` at read time.
4. **Close sibling sandbox-blocked verbs:** Support staged inspection in `offer.StageOffer` (keeping live `InspectThread` at `hq approve` time) and staged low-sensitivity `freebusy` snapshots + loud `WATCH_QUERY_UNAVAILABLE` degradation in `watcher.Query`.
5. **Dual-path desktop-session support:** Stage `requires_desktop_session` accounts inside `RunPrecheck` (including `desktop_piggyback.go`) while `allowDesktop == true`, reuse in `DispatchPendingEvents`, and defer without poisoning when desktop scope is temporarily unavailable.
6. **Deterministic zero-leak cleanup:** Reclaim staged files across `ack` (bounded grace), conversation finalization (`CompleteConversationEvents`, `ReconcileAutoTasks`), drops (`RecordPoisonedDrops`), `PruneBacklog`, `ResetPoisoned`, and TTL reaping (`72h` threads / `20m` queries) without deleting files still referenced by another active event.
7. **Avoid doomed worker spawns:** When host preset bridge is active and `0/N` threads can be staged, defer the batch in Go (`0` LLM tokens) instead of spawning a worker certain to fail.
8. **Profile-aware `NI-5` remediation:** Dispatch remediation messages in `internal/hooks/noprompt.go` by resolved `authz.ProfileKind` (+ `IsSleepConsolidateAutoAttempt`), keeping `sleep-consolidate` text verbatim for `CUJ-56` compatibility.
9. **Pure Go stdlib, zero new lock rank, strict `H5-F` compliance:** Keep `go.mod` dependency-free (`H4-A`), place staging logic in a new `internal/watcher/stage.go`, and respect all monolith LOC ceilings (`H5-F`).
