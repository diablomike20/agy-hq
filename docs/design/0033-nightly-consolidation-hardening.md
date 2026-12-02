# RFC-0033: Nightly Consolidation Hardening — Fenced Leases, No-Prompt `[Auto]` Execution, Single-Committer Dream Runs & Sandbox-Clean Transcript Digests

- **Status:** Draft — Phase 1 (Research + RFC complete; awaiting approval before any Phase 2 code)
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
| **A. Zombie workers** | A lease expires after `15m` without a tool call. The event is re-queued and a duplicate is spawned while the original stays alive with full `[Auto]` rights. | **Fence before respawn.** Reaping a lease marks the old conversation `fail_closed` before a replacement can start. Every tool call and every `hq` verb from it is then denied by code paths that exist today. The reaper also asks the host whether the worker is still working before it reaps, and a stall watchdog fences a worker stuck on a prompt within minutes. | `0` |
| **A′. Many committers** | Any `[Auto]` conversation titled `sleep-consolidate` can add facts, rewrite `MEMORY.md`, and commit. Every `hq memory commit`, including the Morning Brief's, moves the dream cursor to wall-clock `now`. | **One dream run, one commit.** A run record names the single conversation allowed to mutate memory for this plan. `hq memory commit` becomes compare-and-set against the cursor the plan was built on, and sets the cursor to the plan's snapshot time. Commits by anyone else leave the cursor alone. | `0` |
| **B. Unattended prompts** | A compound command with `BypassSandbox: true` gets `allow` from the hook, and the host then waits for a human who is asleep. | **No-Prompt invariant.** In sessions with no human present, a sandbox-bypass request is denied in milliseconds with a remediation message. | `0` |
| **C. Verifier blind in the sandbox** | `hq memory verify-transcript` reads other conversations' transcripts, which the worker's sandbox hides. Its output is unbounded, so workers pipe it and lose `auto_approve`. `hq rsi mine` silently mines nothing. | **Dream packet.** The daemon, which already runs outside the sandbox, stages bounded per-conversation delta digests into the Vault before it spawns the worker. `verify-transcript` serves the staged copy. Host-wide readers move to the same pre-stage step and report loudly if run where they cannot see. | `0` |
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

#### 3.1.2 The reaper asks the host before it reaps

Lease renewal today is tied to tool-call cadence. A healthy worker inside one long command looks dead; a worker stuck on a prompt looks the same. The dispatcher adds a probe, outside the events lock:

1. `events.ListLeasesExpiringBy(now + tick)` returns the bound conversations.
2. `kernel.ProbeAutoWorkers(convIDs)` reads `GetAllCascadeTrajectories` once and maps each conversation to a verdict.
3. The dispatcher applies the table, then calls `LeaseNextBatches` as today.

| Host state of the bound conversation | Action |
|---|---|
| Working (running, no waiting steps), attempt age below `max_runtime` | Extend the lease by one TTL. No new worker. |
| Waiting on user interaction for longer than `2m` | Fence (`interactive_wait`), count the attempt, re-queue. One `brief_rollup` health note per event. |
| Attempt age at or above `max_runtime` | Fence (`max_runtime`), count the attempt, re-queue. |
| Idle, errored, or unknown to the host | Fence, re-queue (today's path plus the fence). |
| Host unreachable | Today's TTL behaviour plus the fence. |

The waiting-on-user check runs every dispatch tick for all leased `[Auto]` conversations, not only at expiry. It is the catch-all for any host prompt that `NI-5` does not anticipate, and it cuts detection from `15m` to about `2m`.

#### 3.1.3 Bounded retries

Two optional schedule keys in `triggers.yaml`:

| Key | Default | Core `sleep-consolidate` template |
|---|---|---|
| `max_attempts` | `5` (unchanged) | `2` |
| `max_runtime` | `45m` | `45m` |

A retry's prompt gets one kernel-written line: `Attempt 2 of 2. The previous attempt was fenced: interactive_wait.` The retry then does not repeat the same move.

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
    State           string `json:"state"`           // active | committed | abandoned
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

- The check is on the argument, so no quoting or wrapping of the command text changes the outcome. `truthy` accepts `true` and `"true"`.
- It applies to every tool that carries the argument, not only `run_command`.
- A subagent with an `[Auto]` or tainted ancestor inherits the restriction through the existing `hasAutoOrTaintedAncestor` walk.
- Sandboxed compound commands keep working under `allow`, as they do today.
- The same change makes the `[Auto]` branch consult `Exec.PreToolAutoApproveHQ`, which it currently ignores.

Two friction fixes remove the reasons workers reach for compound commands in the first place:

- `wrapScrubbedAutoShellCommand` prepends the directory of the trusted `hq` executable to `PATH`. Bare `hq …` then works, and workers stop writing `export PATH=…;` prefixes that forfeit `auto_approve`.
- `[Auto]` and tainted sessions can no longer modify `<vault>/triggers.yaml` (same guard as `config.yaml`, for file tools and shell redirects). This closes RC-7 without changing what `precheck_cmd` may run. The new `prestage_cmd` (§3.4.1) is stricter from the start: it accepts only the `hq` binary itself or a trust-pinned pack binary.

### 3.4 Pillar C — The Dream Packet

#### 3.4.1 A generic pre-stage step in the daemon

A new optional schedule key, parallel to `precheck_cmd`:

```yaml
  - id: sleep-consolidate
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]
    prestage_cmd: ["hq", "memory", "dream-stage"]   # new
    prestage_timeout_ms: 60000                      # new, default 60s
    max_attempts: 2
    max_runtime: 45m
    delivery: silent_ledger
    skill: sleep-consolidate
```

- `DispatchPendingEvents` runs `prestage_cmd` for a gatekeeper event immediately before the first spawn, with `HQ_EVENT_ID` set, no shell, sanitized environment, and a timeout. Retries reuse the result; the packet is immutable per event, so every attempt sees the same snapshot.
- If pre-staging fails or times out, the worker is still spawned, with `Packet: unavailable (<reason>)` in its prompt and a `brief_rollup` health note. It consolidates from journals and commits with `--verification=skipped`. It does not bypass the sandbox, and `NI-5` would stop it if it tried.
- `hq memory dream-stage` is refused for `[Auto]` and tainted callers. The daemon and interactive owner sessions may run it.

#### 3.4.2 What `hq memory dream-stage` writes

```
<vault>/memory/dream/packets/<eventId>/
  manifest.json            # plan snapshot, per-conversation entries, sha256, byte counts
  digests/<convId>.json    # bounded delta digest
```

| Property | Value |
|---|---|
| Which conversations | The plan's salient set. Tainted and ephemeral conversations are excluded, as `dream-plan` already does. |
| Delta bound | Steps from the first turn journaled after the cursor (`stepStartIdx`), not the whole conversation. |
| Per-digest caps | Newest 30 user inputs (303 runes each), newest 40 errors, newest 60 commands, 60 files, final response, discrepancy warnings, and `truncated` counters. At most `16 KB`. |
| Packet cap | `128 KB`. |
| Scrubbing | `internal/redact` secret patterns and invisible-Unicode stripping on every text field. |
| Host-wide readers | `dream-stage` also runs subagent attribution reconcile and RSI mining since the watermark, and records their counts in the manifest. |
| Permissions | Directories `0700`, files `0600`. |
| Git | `memory/dream/packets/` is added to the Vault `.gitignore`. Packets are derived data. |
| Retention | `hq memory compact` removes packets older than 7 days. |
| Tamper protection | `memory/dream/` joins `protectedStores`, so no LLM session can write the packet or the run record directly. |

#### 3.4.3 A verifier that is safe to call unpiped

`hq memory verify-transcript <convId> [--section=summary|inputs|errors|commands] [--max-bytes=N] [--full]`

Resolution order:

1. **Live transcript readable** (interactive, unsandboxed): compute the same bounded delta digest live. `--full` restores today's unbounded output.
2. **Staged digest**: from the caller's dream-run packet, else the newest packet containing that conversation. The output carries `"source": "staged"` and `stagedAt`.
3. **Neither**: exit `3` with one line: `VERIFY_UNAVAILABLE: transcript not readable from this session and no staged digest; do not retry with BypassSandbox; continue and commit with --verification=partial`.

Default output is at most `8 KB`. Flags are parsed, so `--help` prints usage. For an `[Auto]` caller the verb refuses tainted and ephemeral conversations.

`hq memory dream-plan --json` becomes compact by default: `filesModifiedCount` instead of the path list, plus the packet summary. `--full` keeps the current shape.

#### 3.4.4 Loud degradation instead of silent

`hostpaths` gains a cheap probe for whether the conversation root is visible. `hq rsi mine`, `hq rsi context`, and `hq obs reconcile` use it: when transcripts are not readable they print `SANDBOX_DEGRADED: <n> transcript(s) not readable from this session` and set `"degraded": true` in JSON output. `mineTranscript` stops returning silently on an open error and counts it.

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
| 2 | `hq memory verify-transcript <id>` | Same verb, with `--section` as needed. One command per call, never piped, never with `BypassSandbox`. On `VERIFY_UNAVAILABLE`, mark the claim unverified and move on. |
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
    D->>V: prestage_cmd writes dream packet
    D->>W1: lease + spawn
    W1->>V: hq memory dream begin (run holder = W1)
    W1->>V: verify-transcript (served from packet)
    Note over W1: stalls (any cause)
    D->>D: probe host: waiting or over max_runtime
    D->>W1: FENCE (fail_closed) before re-lease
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
- **`prestage_cmd` runs unsandboxed**, like `precheck_cmd`. Section 3.3 closes the path by which an unattended worker could edit `triggers.yaml` to choose what the daemon runs, and limits `prestage_cmd` to `hq` or a pinned pack binary.

---

## 6. Migration and Compatibility

Vault schema `v12 → v13`, all additive:

1. Merge `memory/dream/packets/` into the Vault `.gitignore`; create `memory/dream/` (`0700`).
2. Add `prestage_cmd`, `max_attempts: 2`, and `max_runtime: 45m` to the core `sleep-consolidate` block **only if that block is unmodified** from a known template. Customized blocks are left alone and `hq doctor` prints the suggested keys.
3. Leave `dream_cursor.json` as it is. The first run under the new rules covers from the current cursor.

Compatibility:

- New event fields (`leasedAt`, `delivery` metadata) are optional. An older binary ignores them.
- A schedule without `prestage_cmd` behaves as today. A skill that never calls `dream begin` can still add facts from an interactive session.
- `verify-transcript --full` and `dream-plan --full` keep today's output for scripts.
- `hq triggers` shows both layers when they differ, for example `[enabled] core/sleep-consolidate (override; declared: disabled)`. This is the confusion behind the "migration paused it" report.
- [RFC-0018](0018-always-on-agent-runtime-hardening.md) is corrected to the implemented backoff (`5s`, `30s`, `2m`, `10m`).

---

## 7. Implementation Plan

Increments are ordered so that the first one alone would have contained the incident. All new logic goes into new files; `events.go`, `pre_tool.go`, `memory_cli.go`, and `kernel.go` stay under their `H5-F` ceilings.

| Increment | Priority | Scope | New or touched files | Est. LOC |
|---|---|---|---|---|
| **2A — Contain** | `P0` | `NI-5` deny and `AllowSandboxBypass`; `NI-6` fence-before-respawn with the CLI-wide fenced-caller gate; `PATH` fix; `triggers.yaml` tamper guard; interim cursor rule (only a `sleep-consolidate` lease holder or an explicit interactive flag advances it) | `internal/kernel/fence.go`, `internal/hooks/noprompt.go`, `internal/authz/authz.go`, `internal/events/reap.go`, `internal/kernel/events_dispatch.go`, `cmd/hq/cli_helpers.go` | `~350` |
| **2B — Single committer** | `P0` | `DreamRun` record, `dream begin`, holder checks on mutating verbs, `PreToolUse` write guard, compare-and-set commit, cursor = plan snapshot | `internal/vault/dream_run.go`, `cmd/hq/dream_cli.go`, `internal/hooks/dream_guard.go` | `~400` |
| **2C — Sandbox-clean verification** | `P1` | `prestage_cmd`, `dream-stage`, packet format, staged and bounded `verify-transcript`, compact `dream-plan`, `SANDBOX_DEGRADED`, `SKILL.md`, schema `v13` | `internal/vault/dream_packet.go`, `internal/kernel/prestage.go`, `internal/hostpaths/visibility.go`, `internal/hooks/transcript.go`, `internal/rsi/miner.go`, `internal/vault/migrate.go`, `templates/triggers.yaml` | `~550` |
| **2D — Liveness and silence** | `P1` | Host liveness probe, stall watchdog, `max_runtime` / `max_attempts`, retry-context line, silent tier ceiling and coalescing, health line, `hq triggers` two-layer display | `internal/kernel/lease_liveness.go`, `internal/outbox/ceiling.go`, `internal/kernel/health_summary.go`, `cmd/hq/proactive_cli.go` | `~400` |

First task of `2A`: capture one real `PreToolUse` payload for a `run_command` carrying `BypassSandbox` and commit it as a test fixture. The design assumes the argument reaches the hook in `toolCall.args` (the transcript records it next to `CommandLine`, and hook overwrites already replace `CommandLine` in that map). If it does not, `2A` falls back to the stall watchdog from `2D` as the primary control and that item moves up.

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

## 9. Open Questions for Review

1. **Retry budget.** Is `max_attempts: 2` right for the nightly run, or should a failed night simply wait for the next one (`1`)?
2. **Runtime cap.** Recent healthy runs took 5 to 7 minutes. Is `45m` a sensible default cap, or should it be tighter?
3. **Pre-stage failure.** The draft degrades to journal-only consolidation marked `skipped`. The alternative is to defer the run until staging succeeds. Which is preferred?
4. **Historical cursor gaps.** The Morning Brief has been moving the cursor daily, so roughly 8 hours of journals per day were never consolidated. Should rollout include a one-time catch-up run with an explicit `--since`, and from what date?
5. **Interactive subagents.** The draft leaves `BypassSandbox` available to subagents of an interactive task, since a human is present. Should subagents be no-prompt too?
6. **Packet retention.** Seven days, git-ignored. Longer would help post-incident forensics; shorter keeps less derived private text on disk.

---

## 10. Interim Operator Mitigation (No Code)

Until increment `2A` ships, the same stall can recur on any night: on `2026-12-02`, three of four workers chose the bypass path. Two options:

- **Pause and run by hand.** `hq triggers pause core/sleep-consolidate`, then run `/sleep-consolidate` from an interactive session that is not sandboxed, where the verifier can read transcripts.
- **Leave it enabled and accept the risk.** If an `[Auto]` consolidation run is found waiting on a prompt in the morning, stop that conversation instead of answering the prompt. Answering it either way is expected to resume the worker against a stale plan.
