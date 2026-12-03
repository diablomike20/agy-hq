# RFC-0033: Nightly Consolidation Hardening — Fenced Leases, No-Prompt `[Auto]` Execution, Single-Committer Dream Runs & Sandbox-Clean Transcript Digests

- **Status:** Implemented (Phase 2A–2D complete; CUJ-56–CUJ-59 verified)
- **Authors:** `agy-hq` Architecture
- **Related Research:** [Research 28 — Nightly Consolidation Cascade, `[Auto]` Sandbox Approval Stalls, Lease Reaping Without Fencing & Dream-Cursor Drift](../research/28_nightly_consolidation_cascade_and_auto_sandbox_lease_audit.md)
- **Builds On:** [RFC-0006](0006-memory-engine-upgrade.md), [RFC-0018](0018-always-on-agent-runtime-hardening.md), [RFC-0024](0024-memory-v2-prediction-and-eval.md), [RFC-0026](0026-declarative-scoped-delegates.md), [RFC-0029](0029-rsi-v2-trace-eval-and-heldout-ratchet.md)

---

## 1. One-Page Summary

On `2026-12-02` one nightly `sleep-consolidate` event became four overlapping `[Auto]` workers. Three waited more than eight hours on a host approval prompt, then woke together and wrote to the Vault from stale plans.

**Root-cause chain ([Research 28](../research/28_nightly_consolidation_cascade_and_auto_sandbox_lease_audit.md) §3):**

1. **Sandbox hides sibling transcripts:** The kernel places `[Auto]` workers in the host `default_sandbox` preset (`events_dispatch.go`, `authz.BuildUnattendedAuto`), which hides other conversations' brain directories, so `hq memory verify-transcript` fails with `ENOENT`.
2. **Compound `BypassSandbox` call blocks on a human:** Because `verify-transcript` dumps whole conversations (`~160 KB`), workers pipe or loop it (`bash -c` / `| jq`) and set `BypassSandbox: true`. `PreToolUse` (`pre_tool.go:511-520`) ignores `BypassSandbox` and emits `auto_approve` only for a single unpiped `hq` command (`isSingleHQCommand`), so compound calls fall through to plain `allow` and pause on an interactive host approval prompt.
3. **Timer-only lease reaping spawns unfenced duplicates:** Leases (`DefaultLeaseTTL = 15m`) renew only on `PreToolUse` tool calls. A prompt-blocked worker makes none, so the reaper re-queues the event every `~15m` and spawns a new worker without revoking the old one (attempts 1–3 stalled; attempt 4 only finished because it piped without `BypassSandbox`, silently skipping verification).
4. **No single-committer guard on wake-up:** When the pending prompts were cleared ~8.5–9 hours later, attempts 1–3 resumed with full `[Auto]` write rights and concurrently mutated `MEMORY.md`, `facts.jsonl`, outbox, and Vault git.

The audit also surfaced three related defects — `hq memory commit` advances `dream_cursor.json` for *any* caller (so the Morning Brief skips ~8h of journals daily), `hq rsi mine` degrades silently inside the sandbox, and `triggers.yaml` is outside the `[Auto]` self-tamper guard. This RFC fixes all seven with four small pillars, each reusing a mechanism the kernel already has.

| # | Problem today | What RFC-0033 proposes | LLM tokens |
|---|---|---|---|
| **A. Zombie workers** | A lease expires after `15m` without a tool call. The event is re-queued and a duplicate is spawned while the original stays alive with full `[Auto]` rights. | **Fence before respawn.** Reaping a lease (on TTL expiry or `max_runtime`) marks the old conversation and its subagent descendants `fail_closed` strictly before a replacement can start. Every tool call and every `hq` verb from it is then denied by code paths that exist today. *(Optional host LS RPC liveness probing is deferred to a follow-up PR.)* | `0` |
| **A′. Many committers** | Any `[Auto]` conversation titled `sleep-consolidate` can add facts, rewrite `MEMORY.md`, and commit. Every `hq memory commit`, including the Morning Brief's, moves the dream cursor to wall-clock `now`. | **One dream run, one commit.** A run record names the single conversation allowed to mutate memory for this plan. `hq memory commit` becomes compare-and-set against the cursor the plan was built on, and sets the cursor to the plan's snapshot time. Commits by anyone else leave the cursor alone. | `0` |
| **B. Unattended prompts** | A compound command with `BypassSandbox: true` gets `allow` from the hook, and the host then waits for a human who is asleep. | **No-Prompt invariant + `strict_hq_only`.** In sessions with no human present, any sandbox-bypass request is denied in milliseconds with a remediation message, and `[Auto]` `sleep-consolidate` restricts `run_command` to single unpiped `hq` verbs with pinned `ANTIGRAVITY_CONVERSATION_ID`. | `0` |
| **C. Verifier blind in the sandbox** | `hq memory verify-transcript` reads other conversations' transcripts, which the worker's sandbox hides. Its output is unbounded, so workers pipe it and lose `auto_approve`. `hq rsi mine` silently mines nothing. | **Dream packet.** The daemon, which already runs outside the sandbox, stages bounded per-conversation delta digests in-process (`RegisteredDreamPrestage`) into the Vault before spawning the worker. `verify-transcript` serves the staged copy (`<= 8 KB` compact JSON). Host-wide readers run during staging and report `SANDBOX_DEGRADED` loudly if run where they cannot see. | `0` |
| **D. "Silent" is advisory** | One night produced at least 8 outbox items and 4 chat replies from a workflow whose contract is zero output. | **Silent delivery enforced in Go.** Tier ceiling and per-run coalescing in `hq outbox add`, plus a structured run-status field that the Morning Brief renders, so the worker has nothing to say in chat. | `0` |

**What does not change:** `[Auto]` workers stay in `default_sandbox`. The `.system_generated` integrity hook stays. `go.mod` stays dependency-free. No new lock rank is introduced.

---

## 2. Goals, Non-Goals, Invariants

### 2.1 Goals

1. One scheduled consolidation event yields at most one worker that can write, and at most one consolidation commit.
2. An unattended session never blocks on a human.
3. The nightly worker can do ground-truth verification entirely inside its sandbox, in single unpiped `hq` commands whose output fits in one tool result.
4. The dream cursor moves only when consolidation commits, and never skips journals.
5. A stalled or crashed attempt is detected, fenced, and retried within minutes, with a bounded retry budget.

### 2.2 Non-Goals

- Changing the host sandbox, or asking the host to expose more paths to it.
- Killing host conversations. The kernel has no cancel RPC wired, and fencing makes one unnecessary.
- Redesigning the event store, or general distributed locking beyond the consolidation run.
- Changing what consolidation writes or how RSI scores observations.

### 2.3 Invariants (enforced in Go, covered by CI)

| ID | Invariant |
|---|---|
| **NI-5 No-Prompt** | For any session where no human is guaranteed present (`unattended_auto`, every tainted profile, and descendants of either), no `PreToolUse` decision may leave a tool call waiting on host UI. A call that would is denied. |
| **NI-6 Fence-Before-Respawn** | A lease is never re-granted while the conversation that last held it is unfenced. |
| **DC-1 Single Committer** | Memory-mutating consolidation verbs and direct edits to `MEMORY.md`, `memory/topics/`, and `memory/entities/` from an `[Auto]` session succeed only for the holder of the active dream run. |
| **DC-2 Cursor = Plan Snapshot** | `dream_cursor.json` changes only inside a successful dream-run commit, and is set to that run's `planGeneratedAt`. |
| **DC-3 Sandbox-Clean Verification** | No step of the `sleep-consolidate` skill requires reading outside the Vault and the worker's own conversation directory. |
| **SD-1 Silent Ceiling** | A worker spawned from a `delivery: silent_ledger` schedule cannot create an outbox item above `brief_rollup`. |

`NI-5` and `NI-6` extend the `NI-1`–`NI-4` lattice invariants of [RFC-0026](0026-declarative-scoped-delegates.md).

---

## 3. Design

### 3.1 Pillar A — Fenced Leases and Liveness-Aware Reaping

#### 3.1.1 Fencing reuses the fail-closed profile

`HandlePreToolUse` already denies every tool for `authz.ProfileFailClosed`, and `authz.ResolveAt` already returns that profile for any conversation whose taint record source starts with `fail_closed:`. Fencing is one write:

```go
// internal/kernel/fence.go (new)
// FenceAutoAttempt revokes all tool and hq access for a superseded [Auto] attempt.
// Refuses to fence the Front Desk or any conversation that is not an [Auto] attempt.
func FenceAutoAttempt(vaultDir, convID, reason string, now time.Time) error {
    // taint.MarkSession(vaultDir, convID, "fail_closed:superseded:"+reason)
    // + AppendActivity{Kind: "auto_attempt_fenced"} + ActiveTask.FencedAt
}
```

- **Where it is called.** `events.LeaseNextBatches` gains an additional return value, `reaped []ReapedLease{EventID, LeaseID, ConvID}`. `DispatchPendingEvents` fences every reaped conversation *before* its spawn loop. A reaped event cannot be re-leased in the same call (its `AvailableAt` is at least `5s` out), so the order holds by construction, and a unit test pins it.
- **Tool layer.** The fenced worker's next tool call is denied with: *"This attempt was superseded (`<reason>`). Stop now. Do not write files, run commands, or reply."*
- **CLI layer.** `hq` checks the caller's conversation (from the environment) at entry and refuses a fail-closed caller for every verb except `hq hook …`, which the host itself invokes. Many verbs already refuse tainted callers one by one (`memory`, `rsi`, `propose`, `events`); `outbox add` and most of `goals` do not. This covers a command that was already queued when the fence landed.
- **Lock order.** `RankEvents (40)` is released before `RankTaint (70)` is taken. No new rank.
- **Permanence.** A fence is never lifted. `[Auto]` attempts are disposable, and the fenced attempt's `Stop` already skips event completion (`attemptSuperseded`).

Residual window: one shell command already executing when the fence lands can finish. With `NI-5` in place no command sits behind a prompt, so that window is the length of one command.

#### 3.1.2 Hard `max_runtime` reaping (host liveness prober deferred)

`events.LeaseNextBatchesWithReaped` enforces two deterministic reaping criteria on background `[Auto]` events (`SessionID == ""`):

1. **Lease TTL expiry (`lease_expired`):** reaped when `now > LeaseExpiresAt` (renewed non-blockingly on valid unfenced `PreToolUse` tool calls).
2. **Hard runtime ceiling (`max_runtime`):** reaped once `now - LeasedAt >= max_runtime` (default `45m`, honoring custom per-schedule values such as `90m`), even if tool calls keep renewing the short lease TTL.

`DispatchPendingEvents` verifies and fences every reaped conversation (and its subagent descendants) **before** `SpawnTaskWithOptions`, deferring the batch fail-closed if fencing itself fails.

> **Deferred to a follow-up PR:** Direct host Language Server RPC liveness probing (`GetAllCascadeTrajectories` `interactive_wait` stall watchdog) is deferred so this RFC ships zero new LS RPC coupling; `NI-5` prevents unattended prompt stalls up front, and `max_runtime` + `NI-6` fence-before-respawn contain any residual stall.

#### 3.1.3 Bounded retries

Two optional schedule keys in `triggers.yaml` (defaulted in Go for `sleep-consolidate` when omitted):

| Key | Default | Core `sleep-consolidate` template / fallback |
|---|---|---|
| `max_attempts` | `5` (unchanged) | `2` |
| `max_runtime` | `45m` | `45m` |

A retry's prompt gets one kernel-written line: `Attempt 2 of 2. The previous attempt was fenced: <reason>.` The retry then does not repeat the same move.

### 3.2 Pillar A′ — Single-Committer Dream Runs

A small record, `<vault>/memory/dream/run.json`, written under the existing `RankMemory` lock:

```go
// internal/vault/dream_run.go (new)
type DreamRun struct {
    RunID           string `json:"runId"`
    Epoch           int    `json:"epoch"`           // increments on takeover
    HolderConvID    string `json:"holderConvId"`
    EventID         string `json:"eventId,omitempty"`
    PlanGeneratedAt string `json:"planGeneratedAt"`
    BaseCursor      string `json:"baseCursor"`      // cursor.LastCommittedAt at begin
    PacketDir       string `json:"packetDir,omitempty"`
    State           string `json:"state"`           // active | committed
    HeartbeatAt     string `json:"heartbeatAt"`
    Verification    string `json:"verification,omitempty"` // full | partial | skipped
    Note            string `json:"note,omitempty"`
}
```

| Verb | Behaviour |
|---|---|
| `hq memory dream begin --json` | Creates the run for the caller and returns the compact plan and packet manifest. Refused while another run is `active`, its holder is unfenced, and its heartbeat is under `20m` old. A stale or fenced holder is taken over (`Epoch++`). |
| `add-fact`, `prune-fact`, `add-entity`, `profile set`, `compact`, `rsi stage-nightly`, `rsi hypothesize`, `rsi record-probe` | From an `[Auto]` caller: allowed only if the caller is the holder. Otherwise exit `4`, `DREAM_NOT_HOLDER`. Each call refreshes the heartbeat. Replaces the title-substring check in `memory_cli.go`. |
| `write_file` / `edit_file` on `MEMORY.md`, `memory/topics/**`, `memory/entities/**` | From an `[Auto]` session: denied by `PreToolUse` unless the caller is the holder. |
| `hq memory commit` (holder) | Compare-and-set: if `cursor.LastCommittedAt != run.BaseCursor`, exit `5`, `DREAM_STALE_PLAN`, with no git commit and no cursor change. Otherwise set the cursor to `run.PlanGeneratedAt`, commit, mark the run `committed`. Accepts `--verification=<full\|partial\|skipped>` and `--note`. |
| `hq memory commit` (anyone else) | Commits the Vault. **Does not touch the dream cursor.** This is what stops the Morning Brief from moving it. |

Interactive sessions are not forced through `dream begin` to edit memory. They need it only for a commit that should advance the cursor, which is what a manual `/sleep-consolidate` wants.

Replaying the incident against this design: the three stalled attempts are fenced at their lease expiry, so they never reach these checks. If fencing were somehow missed, each would still fail `DREAM_NOT_HOLDER` on its first mutation and `DREAM_STALE_PLAN` on commit.

### 3.3 Pillar B — The No-Prompt Invariant

The rule lives in the lattice rather than at the call site:

```go
// internal/authz/authz.go — ExecPolicy
AllowSandboxBypass bool // true only for interactive_task, front_desk, and interactive subagents
```

`HandlePreToolUse`, before any other `run_command` handling:

```go
if !authzPol.Exec.AllowSandboxBypass && truthy(payload.ToolCall.Args["BypassSandbox"]) {
    return writePreToolDeny(w, "Blocked by agy-hq Unattended No-Prompt policy: background sessions "+
        "cannot request BypassSandbox (it would wait for a human). Re-run inside the sandbox. "+
        "If the data lives outside it, use the staged copy (`hq memory verify-transcript <id>`) "+
        "or record the step as unavailable (`hq memory commit --verification=skipped`).")
}
```

- The check inspects arguments recursively (depth ≤ 4, normalizing `_`/`-`), so no quoting, nesting, or wrapping of the command text changes the outcome.
- It applies to every tool that carries the argument, not only `run_command`, and checks `NI-5` in `authz.ValidateProfile`.
- A subagent with an `[Auto]` or tainted ancestor inherits all unattended restrictions (`isUnattendedOrDescendant`).
- **`strict_hq_only` on `[Auto]` `sleep-consolidate`:** `run_command` for `[Auto]` `sleep-consolidate` attempts accepts only a single unpiped `hq` argv (parsed via `strictArgv`, rewritten with scrubbed env + pinned `ANTIGRAVITY_CONVERSATION_ID`), blocking shell-write bypasses (`echo ... > MEMORY.md`, `git commit`, `python`), pipes, env unsets, and control-plane verbs (`adopt`, `spawn`, `subagent`, `events`, `exec-sandboxed`, `claim-desk`, `approve`).
- Non-dream `[Auto]` sessions also cannot run `hq adopt`, non-subagent `hq spawn`, `hq events drop`, cross-session `events enqueue`/`timers set`, or `ANTIGRAVITY_CONVERSATION_ID` shell mutation.
- `[Auto]` and tainted sessions cannot modify `<vault>/triggers.yaml` (same guard as `config.yaml`, for file tools and shell redirects), and `ParseTriggersFile` uses `O_NOFOLLOW`.
- `wrapScrubbedAutoShellCommand` prepends the directory of the trusted `hq` executable to `PATH` so bare `hq …` commands never need `export PATH=…;` prefixes.

### 3.4 Pillar C — The Dream Packet

#### 3.4.1 In-process pre-stage hook in the daemon

Rather than introducing a new YAML subprocess runner (`prestage_cmd`), `DispatchPendingEvents` invokes an in-process callback (`kernel.RegisteredDreamPrestage`, wired at startup in `cmd/hq/dream_cli.go`, matching `RegisteredPulsePrecheck`) for `sleep-consolidate` gatekeeper events:

```yaml
  - id: sleep-consolidate
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]
    max_attempts: 2
    max_runtime: 45m
    delivery: silent_ledger
    skill: sleep-consolidate
```

- `DispatchPendingEvents` runs `RegisteredDreamPrestage` immediately before the first spawn. Retries reuse the persisted `packet_dir` / `packet_status` metadata; the packet is immutable per event, so every attempt sees the same snapshot (and `dream begin` pins `planNow` to `manifest.StagedAt`).
- If pre-staging fails, the worker is still spawned, with `Packet: unavailable (<reason>)` in its prompt and a `brief_rollup` health note (`IncidentKey: event.ID`). It consolidates from journals and commits with `--verification=skipped`.
- `hq memory dream-stage` remains available as an explicit CLI command for operators and tests, refused for `[Auto]` and tainted callers.

#### 3.4.2 What `StageDreamPacket` writes

```
<vault>/memory/dream/packets/<eventId>/
  manifest.json            # plan snapshot, per-conversation entries, byte counts
  digests/<convId>.json    # bounded delta digest
```

| Property | Value |
|---|---|
| Which conversations | The plan's salient set. `BuildDreamPlan` excludes tainted (including cold-archived tainted journals) and ephemeral conversations up front. |
| Delta bound | Steps from the first turn journaled after the cursor (`stepStartIdx`), never leaking pre-cursor `FinalResponse`. |
| Per-digest caps | Newest 30 user inputs (303 runes each), newest 40 errors, newest 60 commands, 60 files, final response, discrepancy warnings, and `truncated` counters. Strictly `<= 16 KB` JSON. |
| Packet cap | `128 KB`. |
| Scrubbing | `internal/redact` secret patterns and invisible-Unicode stripping on every text field (including `FilesModified`). |
| Host-wide readers | `StageDreamPacket` also runs subagent attribution reconcile and RSI mining since the watermark, recording their counts in the manifest. |
| Permissions | Directories `0700`, files `0600`, symlink-safe path containment under `DreamPacketsRoot`. |
| Git | `memory/dream/packets/` is added to the Vault `.gitignore`. Packets are derived data. |
| Retention | `hq memory compact` removes packets older than 7 days. |
| Tamper protection | `memory/dream/` joins `protectedStores`, so no LLM session can write the packet or the run record directly. |

#### 3.4.3 A verifier that is safe to call unpiped

`hq memory verify-transcript <convId> [--max-bytes=N] [--full]` (built on the unified `vault.BuildTranscriptDigest` engine, also backing `hooks.VerifyTranscript`):

Resolution order:

1. **Interactive callers (live transcript readable):** compute the bounded delta digest live (strictly `<= maxBytes` JSON, default `8 KB`). `--full` restores unbounded output.
2. **`[Auto]` callers (strict holder-only):** must hold the active dream run (`DREAM_NOT_HOLDER` exit `4`), may pass only a conversation ID (no raw paths, no `--full`), refuse tainted/ephemeral conversations, and read strictly from the active `run.PacketDir` (no fallback to unrelated older packets). Output carries `"source": "staged"` and `stagedAt`.
3. **Neither available:** exit `3` with one line: `VERIFY_UNAVAILABLE: transcript not readable from this session and no staged digest; do not retry with BypassSandbox; continue and commit with --verification=partial`.

`hq memory dream-plan --json` becomes compact by default (`filesModifiedCount` instead of the path list); `--full` keeps the full list.

#### 3.4.4 Loud degradation instead of silent

`hq rsi mine`, `hq rsi context`, and `hq obs reconcile` detect unreadable sibling transcripts (`os.Stat` / open errors), print `SANDBOX_DEGRADED: <n> transcript(s) not readable from this session`, and set `"degraded": true` in JSON output. `mineTranscript` counts unreadable transcripts instead of returning silently.

### 3.5 Pillar D — Silent Delivery Enforced

- **Tier ceiling (`SD-1`).** The schedule's `delivery` value is copied into event metadata. When `hq outbox add` is called by an `[Auto]` worker whose leased event has `delivery=silent_ledger`, the tier is clamped to `silent_ledger`. `--critical` raises it to `brief_rollup` and no further. The item records `downgradedBy: "silent_delivery_ceiling"`.
- **Per-run coalescing.** The same call sets `incident-key` to the event ID when the worker did not, so repeated notes from one run fold into one item through the existing burst coalescer.
- **A sanctioned place to report.** The winning worker on `2026-12-02` broke silence to say verification was skipped. `hq memory commit --verification=… --note=…` records that on the run. The Morning Brief health block renders it in Go, for example: `Nightly consolidation: committed 23:36 · verification 6/7 staged · attempts 1`.
- **Measure what cannot be blocked.** A hook cannot stop a model from emitting a final reply. For a silent-delivery task the `Stop` hook stores the reply in the ledger only, and increments a `silentViolations` counter on the run that the same health line shows when it is non-zero.
- **Fenced attempts** write nothing, by `NI-6`.

### 3.6 `sleep-consolidate` `SKILL.md` Changes

| Stage | Today | After |
|---|---|---|
| 0 | `hq dispatch resolve …` | Unchanged, then `hq memory dream begin --json`. On `DREAM_NOT_HOLDER` or a refused begin: stop with no output. |
| 1 | `hq obs reconcile`, `hq memory dream-plan --json` | The plan and packet manifest come back from `dream begin`. Reconcile and RSI mining are already done by pre-stage; run them only if the manifest says they were not. |
| 2 | `hq memory verify-transcript <id>` | Same verb (`<= 8 KB` JSON). One command per call under `strict_hq_only`, never piped, never with `BypassSandbox`. On `VERIFY_UNAVAILABLE`, mark the claim unverified and move on. |
| 3 | Mutations | Unchanged. |
| 4 | `hq memory commit --message=…` | Add `--verification=<full\|partial\|skipped>`. On `DREAM_STALE_PLAN`: stop with no output. |

### 3.7 End-to-End Flow

```mermaid
sequenceDiagram
    participant D as hq daemon (unsandboxed)
    participant E as events.json
    participant W1 as Auto attempt 1 (sandboxed)
    participant W2 as Auto attempt 2 (sandboxed)
    participant V as Vault memory

    D->>E: precheck says delta, enqueue event
    D->>V: RegisteredDreamPrestage writes dream packet
    D->>W1: lease + spawn
    W1->>V: hq memory dream begin (run holder = W1)
    W1->>V: verify-transcript (served from packet)
    Note over W1: stalls (TTL or max_runtime)
    D->>W1: FENCE (fail_closed + descendants) before re-lease
    D->>W2: lease + spawn (attempt 2 of 2)
    W2->>V: dream begin (takeover, epoch 2)
    W2->>V: mutate, commit (CAS on base cursor)
    V-->>W2: cursor = planGeneratedAt
    W1--xV: any later tool call or hq verb is denied
```

---

## 4. Alternatives Considered

| Alternative | Why not |
|---|---|
| **Auto-approve the bypass** for commands that contain `hq memory verify-transcript` | Any compound command would then run unsandboxed with no human in the loop. This removes the containment [RFC-0026 §3.7](0026-declarative-scoped-delegates.md) added. |
| **Run `sleep-consolidate` outside the sandbox** (`auto` preset for this one skill) | It is the unattended worker with the most memory-write authority, and it reads text derived from many other sessions. It is the last worker that should lose OS containment. |
| **Ask the host to expose the conversation root** to sandboxed workers | Outside this project's control, and it would let every `[Auto]` worker read every transcript in full. The packet exposes bounded, scrubbed digests of a chosen set. |
| **Extract digests on the write side**, in each conversation's own `Stop` hook | Needs no cross-conversation read at all, which is attractive. It adds work to a hot path, grows every journal entry, and misses conversations whose `Stop` never fired. Worth revisiting if pre-staging proves too slow. |
| **Raise `DefaultLeaseTTL`** to several hours | Hides the duplicate spawn but leaves a crashed worker undetected for the same hours, and does nothing about writes from a stale worker. |
| **Rewrite `BypassSandbox` to `false`** silently instead of denying | The command then fails again with the same `ENOENT` and no explanation. A deny with a remediation line is a better signal. |
| **Fencing token threaded through every CLI call** | Depends on the model passing a token correctly on every call. Identity from the conversation ID in the environment cannot be forgotten. |
| **Cancel the old conversation through the host** | No cancel RPC is wired in the kernel client. Fencing gives the same guarantee for writes with code that already exists. |

---

## 5. Security and Privacy

- **Fencing cannot be triggered by content.** Only the dispatcher calls `FenceAutoAttempt`, and it refuses any conversation that is not an `[Auto]` attempt. An injected instruction cannot fence the Front Desk.
- **`NI-5` narrows authority.** It removes a path by which an unattended session could obtain unsandboxed execution through a tired click on a morning prompt.
- **The packet narrows read exposure.** Today `verify-transcript` will digest any conversation ID for any untainted caller. After this RFC an `[Auto]` caller gets only staged digests for the plan's untainted conversations.
- **Residual risk: untrusted text inside digests.** Error summaries and command lines can contain text that originated outside the owner. That exposure exists today. The packet caps and scrubs it and excludes tainted sessions; it does not eliminate it. The consolidation worker's existing rule against codifying behavioural overrides remains the control.
- **Packets hold excerpts of private conversations.** They live only in the private Vault, are git-ignored, are `0600`, and expire in 7 days. Nothing from them enters this repository; CI gates `P1`–`P6` are unaffected.
- **In-process dream staging** replaces any YAML `prestage_cmd` subprocess runner (`RegisteredDreamPrestage` in `cmd/hq/dream_cli.go`), avoiding an extra subprocess-launch surface while §3.3 closes `[Auto]`/tainted `triggers.yaml` self-tampering (`O_NOFOLLOW` + write/shell guards).

---

## 6. Migration and Compatibility

Vault schema `v12 → v13`, all additive:

1. Merge `memory/dream/packets/` into the Vault `.gitignore`; create `memory/dream/` (`0700`).
2. Leave existing `triggers.yaml` untouched (zero YAML surgery); the gatekeeper defaults `sleep-consolidate` to `max_attempts: 2` and `max_runtime: 45m` when unset, and new Vaults receive both keys from `templates/triggers.yaml`.
3. Leave `dream_cursor.json` as it is. The first run under the new rules covers from the current cursor.

Compatibility:

- New event fields (`leasedAt`, `delivery` metadata) are optional. An older binary ignores them.
- A skill that never calls `dream begin` can still add facts from an interactive session.
- `verify-transcript --full` and `dream-plan --full` keep today's output for interactive scripts.
- `hq triggers` shows both layers when they differ, for example `[enabled] core/sleep-consolidate (override; declared: disabled)`. This is the confusion behind the "migration paused it" report.
- [RFC-0018](0018-always-on-agent-runtime-hardening.md) is corrected to the implemented backoff (`5s`, `30s`, `2m`, `10m`).

---

## 7. Implementation Plan

Shipped as three focused, independently compilable commits so increment `2A` alone contains the incident. All new logic respects the `H5-F` monolith ceilings.

| Commit | Priority | Scope | Key files |
|---|---|---|---|
| **2A — Contain & Fence** | `P0` | `NI-5` (`AllowSandboxBypass` + recursive map/slice check), `strict_hq_only` positive allowlist & tool confinement for `[Auto]` `sleep-consolidate`, `NI-6` pre-spawn fence-before-respawn + transitive child fencing + `max_runtime` reaping, canonical case-insensitive `taint.Check` & UUID matching, `hq adopt`/`spawn`/`claim-desk`/`release-desk` & `ANTIGRAVITY_CONVERSATION_ID` confinement, CLI-wide fail-closed gate, `PATH` fix, kernel-ledger & `triggers.yaml` tamper guards | `internal/authz/authz.go`, `internal/taint/taint.go`, `internal/events/reap.go`, `internal/kernel/fence.go`, `internal/kernel/events_dispatch.go`, `internal/hooks/noprompt.go`, `internal/hooks/pre_tool.go`, `cmd/hq/main.go`, `cmd/hq/cli_helpers.go`, `cmd/hq/tasks_cli.go` |
| **2B+2C — Single Committer & Dream Packet** | `P0`/`P1` | `DreamRun` record, `dream begin` (sleep-consolidate top-level `[Auto]` only, env-first caller ID, stale-manifest check), holder checks on all memory/RSI mutators, `PreToolUse` `dream_guard` + write confinement, monotonic CAS `CommitDreamRunCAS` with conditional rollback, cursor = `planGeneratedAt`, in-process `RegisteredDreamPrestage`, unified `BuildTranscriptDigest` (`<= 8 KB` JSON, holder-only staged verify, `VERIFY_UNAVAILABLE` exit `3`, foreign-conv & quarantined-cmd exclusion), `SANDBOX_DEGRADED` telemetry, single-source `FormatDreamRunHealth`, schema `v13` | `internal/vault/dream_run.go`, `internal/vault/dream_packet.go`, `internal/hooks/dream_guard.go`, `internal/hooks/transcript.go`, `internal/kernel/health_summary.go`, `internal/brief/brief.go`, `internal/rsi/miner.go`, `internal/vault/migrate.go`, `cmd/hq/dream_cli.go`, `cmd/hq/memory_cli.go`, `cmd/hq/rsi_cli.go`, `cmd/hq/ops_cli.go` |
| **2D — Silent Delivery, Skills & E2E** | `P1` | Generic `delivery: silent_ledger` tier ceiling (`SD-1`) across ancestors & post-`Stop`, `events`/`timers`/`triggers`/`channel`/`ideas --spawn` `[Auto]` containment, `Stop` auto-only violation metric, `hq triggers` two-layer display, `SKILL.md` updates, CI pipe guard, `CUJ-56`–`CUJ-59` | `internal/outbox/ceiling.go`, `internal/outbox/outbox.go`, `internal/hooks/stop.go`, `cmd/hq/proactive_cli.go`, `cmd/hq/channel_cli.go`, `internal/ci/harness.go`, `internal/e2e/cuj56_nightly_consolidation_hardening_test.go` |

---

## 8. Test Plan

Unit tests accompany each increment. Four new end-to-end journeys are added to [PRD-0003](../product/0003-critical-user-journeys.md):

| CUJ | Scenario | Pass condition |
|---|---|---|
| **CUJ-56 No-Prompt** | `PreToolUse` for `run_command` with `BypassSandbox: true` across all profiles: `[Auto]`, each tainted profile, a subagent under `[Auto]`, an interactive task | Deny with the remediation text for every non-interactive profile, for single and compound commands alike; unchanged for interactive. |
| **CUJ-57 Incident replay** | Lease an event to worker `W1`. Advance the clock past TTL with no renewal. Dispatch. Then replay `W1`'s post-wake calls: `add-fact`, `write_file MEMORY.md`, `outbox add`, `memory commit`. | `W1` is fenced before `W2` is leased. Every replayed call is denied at hook or CLI. Exactly one consolidation commit and one cursor change exist, both from `W2`. With `max_attempts: 2`, a second stall drops the event and fences `W2`. |
| **CUJ-58 Dream packet** | Run `dream-stage` over a fixture Vault with five conversations (one tainted, one ephemeral, one with a 3,000-step transcript). Then call `verify-transcript` with the conversation root hidden. | Packet excludes the tainted and ephemeral conversations. Every digest is at most `16 KB`. The staged read succeeds unpiped in at most `8 KB`. With no packet, exit `3` and `VERIFY_UNAVAILABLE`. `rsi mine` reports `SANDBOX_DEGRADED`. A failed pre-stage still spawns the worker with `Packet: unavailable`. |
| **CUJ-59 Cursor and silence** | A Morning Brief-style `hq memory commit` from a non-holder; a holder commit on a stale base cursor; a holder commit on a fresh one; `hq outbox add --tier=interrupt` from a silent-delivery worker. | Cursor unchanged; `DREAM_STALE_PLAN` with no git commit; cursor equals `planGeneratedAt`; item stored at `silent_ledger` with `downgradedBy: "silent_delivery_ceiling"`. |

`hq ci pre-push` gains a static check that no `SKILL.md` under the core plugin instructs a pipe after `hq memory verify-transcript`.

---

## 9. Resolved Decisions

1. **Retry budget:** `max_attempts: 2` for `sleep-consolidate` (defaulted in Go when omitted in `triggers.yaml`).
2. **Runtime cap:** `max_runtime: 45m` default for background `[Auto]` attempts, honoring custom per-schedule durations.
3. **Pre-stage failure:** Degrades cleanly to journal-only consolidation with `Packet: unavailable`, a `brief_rollup` health note (`IncidentKey: event.ID`), and `--verification=skipped`.
4. **Interactive subagents:** Retain `AllowSandboxBypass` when their parent is interactive; subagents with an `[Auto]` or tainted ancestor inherit full unattended `NI-5`/`NI-6` containment.
5. **Packet retention:** Seven days (`memory/dream/packets/`, `0700`/`0600`, git-ignored, pruned by `hq memory compact`).
6. **Host LS RPC liveness prober:** Deferred to a follow-up PR; `NI-5` prevents prompt stalls up front and `max_runtime` + `NI-6` fence-before-respawn contain residual stalls.
