# 28 — Forensic Audit: Nightly Consolidation Cascade, `[Auto]` Sandbox Approval Stalls, Lease Reaping Without Fencing & Dream-Cursor Drift

> **Status:** Complete (Phase 1 Research Audit — Feeds [RFC-0033](../design/0033-nightly-consolidation-hardening.md))
> **Scope:** Root-cause audit of the `2026-12-02` nightly `sleep-consolidate` cascade against `origin/main` at `d196c82` (`v0.4.1-dev`, Vault schema `v12`): `internal/events`, `internal/kernel`, `internal/hooks`, `internal/authz`, `internal/vault`, `cmd/hq/memory_cli.go`, and the `sleep-consolidate` `SKILL.md`.
> **Evidence:** One production Vault — the durable event record, the task ledger, the four attempt transcripts, the Vault git history, and 17 nightly runs (`2026-11-17` → `2026-12-02`).
> **Privacy Note:** Conversation IDs are shown as 8-hex prefixes only. No transcript content, names, or Vault memory text is reproduced; only command shapes, timestamps, exit codes, and counts.

---

## 1. Executive Summary

On `2026-12-02` one scheduled event (`evt-20261202-073009-9b8739`, `ScopeKey = gatekeeper:sleep-consolidate`) produced **four overlapping `[Auto]` workers**. Three of them sat on a host approval prompt for **roughly 8¼ to 9 hours**, then all resumed within the same minute and wrote to the Vault concurrently from plans that were almost nine hours stale.

The cascade needed four independent defects to line up. Each is confirmed in code and in the transcripts:

1. **The verifier cannot run inside the worker's sandbox.** `[Auto]` workers are placed in the host `default_sandbox` preset by the kernel itself. That sandbox hides sibling conversation directories, so `hq memory verify-transcript` fails with `ENOENT`.
2. **The `PreToolUse` bridge can turn an unattended tool call into an interactive prompt.** Only a single unpiped `hq` command gets `auto_approve`. Anything compound gets `allow`, and when the worker also sets `BypassSandbox: true` the host asks a human.
3. **Leases are reaped on a timer with no liveness check and no fencing.** The lease is renewed only when the worker makes a tool call. A worker blocked on a prompt makes none, so after `15m` the event is re-queued and a duplicate is spawned while the original is still alive and fully authorized.
4. **Consolidation has no single-writer guard.** Every mutating verb, direct edits to `MEMORY.md`, and `hq memory commit` are open to any `[Auto]` conversation whose task title mentions `sleep-consolidate`, including superseded attempts.

Three further findings came out of the audit and were not part of the original incident report:

5. **The dream cursor drifts every day (pre-existing data-loss bug).** `hq memory commit` advances `dream_cursor.json` to wall-clock `now` for *any* caller. The Morning Brief's commit therefore moves the cursor each morning, and the journals written between the nightly commit and the brief commit (about 8 hours) are never consolidated.
6. **Other transcript readers degrade silently in the same sandbox.** `hq rsi mine` returns without error when a transcript is unreadable, so RSI mining inside a sandboxed nightly run quietly covers nothing outside the worker's own conversation.

7. **`triggers.yaml` is not covered by the unattended self-tamper guard**, although the daemon executes its `precheck_cmd` outside the sandbox (§3.7).

One item in the incident report did **not** reproduce: the `v11 → v12` Vault migration did not pause `sleep-consolidate` (§6).

---

## 2. Incident Timeline (UTC, `2026-12-02`)

Attempts are labelled `A1`–`A4`. `A1` and `A2` were audited step by step from their transcripts. `A3` and `A4` were audited from the task ledger, the event record, and the 0-token transcript digest (command list, files modified, error count).

| Time | Attempt | What happened | Source |
|---|---|---|---|
| `07:30:09` | — | Gatekeeper enqueues the event; dispatcher leases it and spawns `A1` (`ff59c2b6`). | Event record |
| `07:30:22`–`28` | `A1` | First three `hq …` calls exit `127` (`hq: command not found`): the scrubbed `[Auto]` shell wrapper does not put the `hq` binary on `PATH`. Worker switches to an absolute path. | Transcript |
| `07:31:12` | `A1` | Sandboxed loop over 7 conversations: `verify-transcript` exits `1` seven times with `no such file or directory`. | Transcript |
| `07:31:21` | `A1` | `ls` on a sibling `.system_generated/` directory is denied by the integrity hook (as designed). | Transcript |
| `07:31:30` | `A1` | `ls` on a sibling conversation directory returns `ENOENT`: the directory is hidden, not permission-denied. | Transcript |
| `07:31:38` | `A1` | Single canonical `hq memory verify-transcript <id>` with `BypassSandbox: true` runs in under a second (`auto_approve`). The digest is about 160 KB and is truncated in the tool result. | Transcript |
| `07:31:46` | `A1` | `bash -c 'for c in …; hq memory verify-transcript $c > …; jq …'` with `BypassSandbox: true`. The hook returns `allow`; the host raises an approval prompt. **No further tool calls, so no lease renewal.** | Transcript |
| `≈07:46:46` | — | Lease expires. Reaper re-queues (`attemptCount = 1`, backoff `5s`). `A2` (`b55d738b`) is spawned at `07:47`. `A1` is archived in the sidebar as `superseded_by_retry` but stays alive. | Event record, ledger |
| `07:48:11` | `A2` | Sandboxed single `verify-transcript` fails with `ENOENT`. The host appends a hint to *run the command again with `BypassSandbox` set to true to request explicit user permission*. | Transcript |
| `07:49:08` | `A2` | `hq memory verify-transcript <id> \| jq '{…}'` with `BypassSandbox: true` → approval prompt. | Transcript |
| `≈08:04` | — | Second expiry (backoff `30s`). `A3` (`9f0dae47`) spawned; it stalls the same way by `≈08:06:39`. | Event record |
| `08:23:39` | — | Third expiry (backoff `2m`, matches `availableAt`). `A4` (`c0ff051c`) spawned. | Event record |
| `08:24`–`08:28` | `A4` | Runs `verify-transcript <id> \| head -c N` four times **without** `BypassSandbox`; the pipe hides the failure, so verification is effectively skipped. Edits `MEMORY.md`, runs RSI stages, commits the Vault at `08:27:59`. Event marked `done` at `08:28:07`. | Digest, Vault git |
| `16:23:26`–`31` | `A1`–`A3` | The owner clears the pending prompts at the start of the workday. `A2`'s stalled command completes at `16:23:26` (8h34m) and `A1`'s at `16:23:31` (8h52m); `A3` resumes in the same minute. | Transcripts (`A1`, `A2`); `A3` inferred |
| `16:23`–`16:27` | `A1`–`A3` | Concurrent, unfenced writes (§2.1). | Transcripts, digests, Vault git |

Had `A4` also chosen the bypass path, a fifth worker would have been spawned and the event dropped at `MaxAttempts = 5`, leaving five live workers waiting on prompts.

### 2.1 What the superseded workers wrote after waking

Counts are lower bounds: the digest truncates each command at 163 runes, so verbs late in a long compound command are not counted. `A3`'s writes are placed after `16:23Z` on the strength of `A1` observing them appear at `16:24Z`.

| Attempt | Vault mutations after `16:23Z` | Final chat response |
|---|---|---|
| `A1` | `rsi mine`, `add-fact` ×1, `outbox add` ×1, `memory compact`, `memory commit` (second consolidation commit, `16:25:48`) | 209 chars |
| `A2` | `rsi mine`, `prune-fact` ×3, `add-fact` ×3 (a fourth was rejected for length), `outbox add` ×3, one topic page edit, **whole-file overwrite of `MEMORY.md`** from a plan built at `07:47`, `memory compact`, `memory commit` (third consolidation commit, `16:27:28`) | 603 chars |
| `A3` | `outbox add` ×2 | 385 chars |
| `A4` (winner) | `MEMORY.md` edit, `outbox add` ×2, `rsi mine` / `stage-nightly` / `ablate` / `eval`, `memory compact`, `memory commit` (`08:27:59`) | 109 chars |

Totals for one scheduled night: **4 workers, 3 consolidation commits, 3 dream-cursor advances, 2 rewrites of `MEMORY.md` (one a confirmed whole-file overwrite), at least 8 outbox items, and 4 non-empty final responses** from a workflow whose contract is zero chat output. Fact IDs from `A1` and `A2` interleave (`…-056`, `-057` from `A2`; `-058` from `A1`; `-059` from `A2`), which confirms the writes overlapped in time.

Nothing was corrupted this time: the fact store is lock-protected per write, and `A2`'s `MEMORY.md` overwrite happened to be a reasonable reconciliation. That outcome was luck, not design. `A2` did not re-plan after waking, so its overwrite was based on Vault state from before `A4`'s commit.

---

## 3. Root-Cause Analysis

### 3.1 RC-1 — `verify-transcript` needs a cross-conversation read the worker's sandbox forbids

- `events_dispatch.go:375-377` applies `authz.Resolve(…IsAutoWorker).HostPreset` to every spawned `[Auto]` conversation when `approvals.host_preset_bridge` (or `native_force_ask`) is on. `authz.BuildUnattendedAuto` (`authz.go:442`) sets `HostPresetDefaultSandbox`.
- [RFC-0026 §3.7](../design/0026-declarative-scoped-delegates.md) chose that preset deliberately, for free OS-level filesystem and network containment of background workers.
- `hooks.VerifyTranscript` (`internal/hooks/transcript.go:366`) opens the *target* conversation's `transcript_full.jsonl` under the host app-data brain directory (`<appDataDir>/brain/<conversationId>/.system_generated/logs/`). Inside the sandbox that path does not exist.
- The preset has been on in the audited Vault since `2026-11-21`. No sandboxed `ENOENT` on the verifier is recorded before `2026-12-02`, though the two earlier real invocations were piped, which hides the exit status. The first recorded failure came about six hours after a host restart at `01:28Z`. A host-side change is the likely trigger, but that is an inference: the audit has no host-side evidence for it.

Two properties of the verifier pushed the workers toward compound commands, which is what made RC-2 reachable:

- **The digest is unbounded and whole-conversation.** It lists every user input, error, and command since the conversation began, not since the dream cursor. For a long-lived conversation it was about 160 KB, far more than a tool result returns inline, so the result was truncated. Before the incident, every recorded nightly invocation other than `--help` piped the output (`| python3 -c …`, `| tail -n 80`); during it the workers used `| head -c 7000` and `| jq …`.
- **There is no flag parsing.** `verify-transcript --help` treats `--help` as a conversation ID and fails with a confusing path error (seen on `2026-12-01` and `2026-12-02`).

### 3.2 RC-2 — the hook bridge lets an unattended call become interactive

The untainted `[Auto]` branch of `HandlePreToolUse` (`pre_tool.go:511-520`):

```go
if payload.ToolCall.Name == "run_command" && ctx.isAuto() {
    cmdLine, _ := payload.ToolCall.Args["CommandLine"].(string)
    scrubbed := map[string]interface{}{"CommandLine": wrapScrubbedAutoShellCommand(cmdLine)}
    if isSingleHQCommand(cmdLine) {
        if apprPol, _, _ := approvals.LoadPolicy(vaultDir); apprPol.HostPresetBridge {
            return writePreToolAutoApproveOverwrite(w, scrubbed)
        }
    }
    return writePreToolAllowOverwrite(w, scrubbed)
}
```

- `isSingleHQCommand` (`propose_guards.go:30-48`) rejects any command containing `\n`, `\r`, `;`, `|`, `&`, or a backtick. A pipe to `jq`, a `bash -c` loop, or an `export PATH=…` prefix all fall through to plain `allow`.
- Under `allow`, the host applies its own permission rules. For `BypassSandbox: true` in `default_sandbox`, that rule is "ask the user".
- The hook never reads `BypassSandbox`. A repository-wide search finds no reference to that argument in any Go source.
- `ask_question` is already denied for `[Auto]` sessions (`pre_tool.go:405-408`) on exactly this reasoning: background sessions cannot prompt. `run_command` has no equivalent rule.
- `ExecPolicy.PreToolAutoApproveHQ` (set to `true` by `BuildUnattendedAuto`) is not consulted on this branch. The lattice field and the enforcement site have drifted apart.

The single-command bypass at `07:31:38` and the compound bypass at `07:31:46` are a clean A/B: same worker, same flag, eight seconds apart, sub-second versus 8h52m.

### 3.3 RC-3 — leases expire on a timer; nothing checks or stops the old worker

- `DefaultLeaseTTL = 15 * time.Minute` (`events.go:34`), one global value for every scope.
- Renewal happens only in the `PreToolUse` hook (`pre_tool.go:317-319` → `TryRenewLeaseByConversation`). A worker inside one long tool call, a long model turn, or a host prompt does not renew.
- The reaper (`events.go:592-626`) compares `now` to `LeaseExpiresAt` and nothing else. It increments `AttemptCount`, clears the lease, and re-queues with `retryBackoff` (`5s`, `30s`, `2m`, `10m`). [RFC-0018](../design/0018-always-on-agent-runtime-hardening.md) documents the backoff as `30s`, `2m`, `10m`; the code has an extra `5s` first step.
- The host exposes what is needed for a liveness check: `LSTrajectorySummary` (`sidebar_sync.go:58-69`) carries `Status`, `WaitingSteps`, and `NotFullyIdle`. `ReconcileAutoTasks` already queries the host for trajectory state for a different purpose. The dispatcher does not consult it before reaping.
- On retry the dispatcher records the previous conversation in `SupersededConversationIDs` and queues a sidebar archive (`events_dispatch.go:437-445`). It revokes nothing. `isAutoConversation` still returns `true` for a superseded attempt (`FindTaskAttemptAnywhere` matches superseded IDs), so the old worker keeps the full `[Auto]` profile.
- The `Stop` hook does know about supersession (`stop.go:154-178`, `390-391` skip event completion and auto-adopt for a superseded attempt). The knowledge exists; it is applied only after the worker has finished writing.

Per-scope serialization (one leased batch per `ScopeKey`) is therefore a property of the *ledger*, not of the running processes.

### 3.4 RC-4 — consolidation has no single-writer guard

- `hq memory add-fact` allows any `[Auto]` caller whose task slug or title contains `sleep-consolidate` (`memory_cli.go:298-306`). The lookup (`FindTaskByConversationID`, `kernel.go:578`) matches only the current conversation ID in the hot ledger, so a superseded or already-archived attempt is not found and the guard is skipped entirely.
- `MEMORY.md` and `memory/topics/*.md` are edited with ordinary file tools. `handlePreToolProtectedWrites` protects ledgers and stores, not these files.
- `vault.CommitVault` (`vault.go:489-511`) runs `git add -A` and commits whatever is in the working tree, for any caller.
- Nothing compares the plan a worker is acting on with the current state of the Vault. `A2` committed at `16:27` against a plan generated at `07:47`.

### 3.5 RC-5 — the dream cursor is advanced by every commit, to wall-clock time

`memory_cli.go:672-673` calls `vault.AdvanceDreamCursor(vaultDir, <caller>, time.Now())` unconditionally inside `hq memory commit`. The code comment in `dream.go:83` says this must only happen after Stage 4 of consolidation, but nothing enforces it.

Vault git history for `dream_cursor.json`:

| Commit time (UTC) | Commit | `lastRunConvId` belongs to |
|---|---|---|
| `2026-11-30 09:43:44` | config sync | another conversation (not a consolidation run) |
| `2026-11-30 15:32:33` | Morning Brief | Front Desk |
| `2026-12-01 07:35:09` | nightly consolidation | nightly worker |
| `2026-12-01 15:33:02` | Morning Brief | Front Desk |
| `2026-12-02 08:27:57` | nightly consolidation | `A4` |
| `2026-12-02 16:25:47` | consolidation follow-up | `A1` (superseded) |
| `2026-12-02 16:27:28` | consolidation follow-up | `A2` (superseded) |
| `2026-12-02 16:28:56` | Morning Brief | Front Desk |

Consequences:

- **Daily coverage gap.** On `2026-12-02` every attempt's plan reported `since = 2026-12-01T15:33:02Z`, the previous Morning Brief commit. Journals from `07:35Z` to `15:33Z` on `2026-12-01` were never in any consolidation window. The same gap recurs every day the brief commits.
- **Plan-to-commit gap.** The cursor is set to commit time, not to the plan's `generatedAt`. Turns journaled while a consolidation run is in progress are skipped by the next run. For `A2` that window was 8h40m.

### 3.6 RC-6 — silent degradation of other transcript readers

`rsi.mineTranscript` (`internal/rsi/miner.go:972-975`) returns with no error and no counter when `transcript.ParseSteps` fails. Inside the sandbox every sibling transcript fails to open, so `hq rsi mine` reports success while mining nothing new. `hq obs reconcile` and `hq rsi context` read the same paths. The nightly skill runs all of them from inside the sandboxed worker.

### 3.7 RC-7 — `triggers.yaml` is outside the unattended self-tamper guard (found while scoping the fix)

This did not contribute to the incident. It matters because the proposed fix moves more work into daemon-run commands.

- The `[Auto]` self-tamper guard covers `config.yaml` and `hq-extension.json` only (`pre_tool.go:571-582`, `675-679`). `<vault>/triggers.yaml` is not in `protectedStores` either.
- For a core (non-pack) schedule, the gatekeeper executes `precheck_cmd[0]` as written (`gatekeeper.go:452-513`). Pack schedules are held to SHA-256-pinned binaries; core schedules are not.
- The daemon runs outside the conversation sandbox. An unattended worker that can write `triggers.yaml` can therefore arrange for a command of its choosing to run unsandboxed on the next tick.

Reaching this requires an already-subverted unattended worker, which is exactly the case the sandbox exists for.

---

## 4. Secondary Friction (Recurring, Lower Severity)

| # | Observation | Frequency | Effect |
|---|---|---|---|
| S1 | `hq` is not on `PATH` inside `wrapScrubbedAutoShellCommand`'s `sh -c` | Every `[Auto]` run that calls bare `hq` (3 wasted calls in `A1`) | Workers prepend `export PATH=…;`, which breaks `isSingleHQCommand` and forfeits `auto_approve` |
| S2 | `hq memory dream-plan --json` is truncated in the tool result because `filesModified` is listed in full (141 paths for one conversation) | Most nights with a delta | Workers reach for files under `.system_generated/` and are denied by the integrity hook. A denial is recorded on 5 of the 10 delta-bearing nights since `2026-11-20`; in `A2` the cause was reading the truncated output file |
| S3 | `verify-transcript` has no `--help`, `--since`, or size cap | `--help` attempted on the last 2 delta-bearing nights | Wasted steps; forces pipes |
| S4 | Declared and effective trigger state disagree with no indication | Permanent in the audited Vault (§6) | Misread as "paused" during incident triage |
| S5 | Deep-tier duplicate runs are expensive | 4 runs for 1 event | Roughly 4× the token cost of a normal night, plus post-wake turns at a cold cache |

---

## 5. How Often Does Stage 2 Verification Actually Run?

Across the 8 nights with a consolidation delta between `2026-11-22` and `2026-12-02`, the transcript digests show a `verify-transcript` invocation on only 4. One of those was only `--help`, and before the incident the other two were piped. This is a lower bound (commands are truncated at 163 runes), but the direction is clear: ground-truth verification, the core promise of [RFC-0006](../design/0006-memory-engine-upgrade.md), is exercised far less than the skill text implies, and its output is too large to use when it is.

---

## 6. Claim Not Reproduced: "`v11 → v12` paused `sleep-consolidate`"

- `upgradeV12MorningBriefCompactTrigger` (`migrate.go:675`) edits only the `morning-brief` block. The uncommitted Vault diff after the upgrade is exactly one inserted line, `compact_before_run: true`.
- `enabled: false` under `sleep-consolidate` in the audited `triggers.yaml` dates from the Vault's initial setup on `2026-11-14`, together with a header comment saying consolidation is paused until a scheduler is chosen.
- The schedule has been effectively **enabled** since `2026-11-16` through a runtime override in `extensions.json` (`LoadEffectiveTriggers`, `daemon.go:427-477`). `hq triggers` reports `[enabled] core/sleep-consolidate` after the `v12` migration.
- The migration ran at `21:09Z`, about 13 hours after the incident.

The real defect is S4: the declared file says "disabled", the override says "enabled", and no surface shows both.

---

## 7. What Already Works and Should Be Kept

- **The fail-closed lattice profile.** `HandlePreToolUse` denies every tool for `ProfileFailClosed` (`pre_tool.go:323-325`), and `denyIfCallerTainted` blocks `hq memory *` at the CLI. A `fail_closed:*` taint record is a ready-made fencing mechanism.
- **Supersession bookkeeping.** `SupersededConversationIDs` and `FindTaskAttemptAnywhere` identify stale attempts precisely.
- **`default_sandbox` for unattended workers.** The sandbox did its job; the fix is to stop the nightly skill from needing to leave it.
- **The daemon runs outside the conversation sandbox** and already executes a 0-token `precheck_cmd` (`hq memory dream-plan --precheck`) before enqueueing. It is the natural place for any host-wide read.
- **The `.system_generated` integrity hook.** It correctly blocked every attempt to read transcripts through the shell.

---

## 8. Requirements Handed to RFC-0033

| ID | Requirement | Addresses |
|---|---|---|
| R1 | An unattended session never waits on a human. Every `PreToolUse` outcome that could raise a host prompt becomes a fast `deny` with a remediation message. | RC-2 |
| R2 | A superseded or timed-out worker loses all tool and `hq` write access **before** its replacement starts. | RC-3, RC-4 |
| R3 | A lease is not reaped while the bound conversation is demonstrably still working; an attempt has a hard wall-clock cap. | RC-3 |
| R4 | At most one consolidation run can commit per plan; the dream cursor moves only on that commit, and to the plan's snapshot time. | RC-4, RC-5 |
| R5 | Ground-truth digests are available to the sandboxed worker without any cross-conversation read, are bounded to the delta since the cursor, and fit in one tool result. | RC-1, §5 |
| R6 | Host-wide transcript readers either run outside the sandbox or fail loudly inside it. | RC-6 |
| R7 | Silent delivery is enforced mechanically: tier ceiling, per-run coalescing, and a structured channel for run status so the worker has no reason to speak in chat. | §2.1 |
| R8 | Remove the friction that steers workers into compound commands (`PATH`, output size, missing flags) and show effective trigger state. | §4 |
| R9 | Unattended and tainted sessions cannot modify `triggers.yaml`; any new daemon-run schedule command is limited to the `hq` binary itself or a trust-pinned pack binary. | RC-7 |
