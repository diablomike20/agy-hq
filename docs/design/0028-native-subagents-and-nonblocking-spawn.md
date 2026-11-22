# RFC-0028: Native Antigravity Subagents & Non-Blocking `hq spawn --bg`

- **Status:** Implemented
- **Date:** 2026-11-22
- **Scope:** `cmd/hq`, `internal/kernel`, `internal/hooks`, `internal/ci`, `.agents/plugins/agy-hq/rules/AGENTS.md`

---

## TL;DR

**Problem:**
1. **Duplicate subagent machinery:** `agy-hq` maintains its own `hq subagent` launcher (`kernel.SpawnSubagent`) by calling internal Antigravity Language Server RPCs (`StartCascade` with `parentConversationId` + `subagentDescriptor`). In practice, Front Desk ran `0` `hq subagent` calls vs. `46+` native `invoke_subagent` calls, while carrying parallel CLI, workspace, and RPC code that can drift whenever Antigravity updates its subagent runtime.
2. **Semi-blocking Front Desk UX:** When Front Desk uses native `invoke_subagent` for background work, Antigravity both prints inline `CortexStepInvokeSubagent` tool-call cards directly in Front Desk **and** keeps Front Desk non-idle (`fullyIdle = false`). In Antigravity's queueing mode, any follow-up message the user sends gets queued behind the running subagent instead of executing immediately.

**Solution:**
1. **Delete `hq subagent` completely** (`hq subagent`, `hq spawn --subagent`, and `kernel.SpawnSubagent`). All subagents—inside Task Conversations and for specialized built-ins like `browser` and `image-generator`—use Antigravity's native `invoke_subagent` and `manage_subagents`.
2. **Add fire-and-forget async mode to `hq spawn` (`--bg`)** for single-round background work from `[HQ] Front Desk`. Because `hq spawn --bg` launches an independent conversation and returns in ~1 second, Front Desk immediately becomes `fullyIdle = true` (user messages are never queued and zero inline tool-call cards appear). When that single round completes cleanly and is idle, the `Stop` hook deterministically marks the task done, auto-archives the thread from the sidebar, and delivers one concise takeaway back to Front Desk in `0` extra LLM tokens.

---

## 1. Before & After

### Example A: "Fix a bug in this repo and push" (from Front Desk)
- **Before:** Front Desk called `invoke_subagent` (or could choose between `invoke_subagent` and `hq subagent`). Antigravity printed intermediate edit/test widgets inline in Front Desk, and follow-up messages sent while tests ran were queued behind the subagent.
- **After:** Front Desk runs `hq spawn --bg --repo=. --task=fix-foo --prompt="..."` and immediately returns to `fullyIdle = true`. You can keep chatting right away. When the worker finishes its single turn (including any internal `invoke_subagent` helpers it spawned), `Stop` delivers a 1-paragraph takeaway + conversation link back to Front Desk and hides the finished thread from the sidebar.

### Example B: "Research how X works across 3 services" (from Front Desk)
- **Before:** Native `invoke_subagent` blocked Front Desk's message queue and expanded tool-call widgets in the main chat.
- **After:** Front Desk runs `hq spawn --bg --task=research-x --tier=standard --prompt="..."`. Zero queue blocking, zero inline widget clutter, automatic takeaway delivered when idle.

### Example C: "Design RFC-0029" or multi-turn coding (from Front Desk)
- **Before & After (unchanged):** Front Desk runs `hq spawn --repo=. --task=rfc-0029 --tier=deep --prompt="..."` (no `--bg`). It stays open as a multi-turn sidebar conversation and never spams Front Desk on turn boundaries.

### Example D: Browser automation, image generation, or parallel helpers inside a task
- **After:** Always uses Antigravity's native `invoke_subagent` (`browser`, `image-generator`, `research`, `self`) and `manage_subagents`. Inside a workspace-owning Task Conversation (`--workspace=<provider>`), native child subagents already inherit the parent's writer lease via `kernel.ResolveOwningTask` walking `nested_conversations.json`.

---

## 2. What Gets Removed (Slimming `agy-hq`)

To eliminate duplicate subagent plumbing and avoid depending on private subagent RPC fields, we remove:

| Component | Removed Surface |
| :--- | :--- |
| `cmd/hq/main.go` | Top-level `case "subagent":` CLI command and help text. |
| `cmd/hq/tasks_cli.go` | `runSubagentCLI`, `runSubagentSpawnCLI`, and `--subagent` / `--role` / `--parent` flags on `hq spawn`. |
| `cmd/hq/workspace_cli.go` | `workspaceSubagentRequest`, `runWorkspaceSubagentSpawn`, and `spawnSubagentFn` (keeping `hq spawn --workspace` intact). |
| `internal/kernel/spawn.go` | `SpawnSubagent` and `recordFrontDeskSubagentQuota`. |
| `internal/kernel/ls_client.go` | `parentConvID` / `role` parameters and the `parentConversationId` / `subagentDescriptor` / `agentScriptItem` branch in `buildCascadeRequestBody`. |
| `internal/ci/harness.go` | `"subagent"` from the allowlisted `hq` subcommand set. |
| Plugin rules & prompts | Dual-path `hq subagent` instructions in `.agents/plugins/agy-hq/rules/AGENTS.md` and `internal/hooks/session_start.go`. |

**What we keep (passive observation only):**
- `PreToolUse` tracking on native `invoke_subagent` and `manage_subagents` (`internal/hooks/pre_tool.go`) so `hq_console.md` reflects native subagents.
- `SessionStart` / `Stop` lineage detection (`nested_conversations.json`) so descendant subagents stay out of top-level `tasks.json`, token telemetry stays attributed, and RFC-0025 child writer-lease inheritance (`ResolveOwningTask`) keeps working automatically.

**Model & workspace boundary after removal:**
- Exact thinking depths and cross-family models (`gemini-4-neon-high`, `gemini-4-carbon-high`, `claude-*`) live on **`hq spawn`** (both interactive and `--bg`).
- Pluggable non-git workspaces (`--workspace=<provider>`) live on **`hq spawn`** (both interactive and `--bg`).
- Native `invoke_subagent` uses Antigravity's built-in `Model` aliases (`inherit`, `flash_lite`, `flash`, `pro`).

---

## 3. Fire-and-Forget Async Execution (`hq spawn --bg`)

### 3.1 CLI & Task State
Add one boolean flag to `hq spawn`:

```sh
hq spawn --bg --task=<slug> [--repo=<repo> | --workspace=<provider>] [--tier=... | --model=... | --depth=...] --prompt="..."
```

Extend `kernel.ActiveTask` (`internal/kernel/kernel.go`) with three backward-compatible (`omitempty`) fields:
- `OneShot bool` (`json:"oneShot,omitempty"`): marks a single-round `--bg` task (implies `Ephemeral: true` for nightly RSI/sleep-consolidate exclusion unless overridden).
- `NotifyConversationID string` (`json:"notifyConversationId,omitempty"`): target conversation to notify on completion (defaults to caller's `ANTIGRAVITY_CONVERSATION_ID`, or active Front Desk if invoked outside a thread).
- `NotifiedAt string` (`json:"notifiedAt,omitempty"`): RFC3339 idempotency guard ensuring at-most-once delivery.

### 3.2 Deterministic `Stop` Hook Completion (0 Extra LLM Tokens)
Multi-turn `hq spawn` conversations (where `OneShot == false`) keep their exact existing behavior: `Stop` leaves status `"active"` and never notifies Front Desk.

For `OneShot == true` (`hq spawn --bg`), `HandleStop` (`internal/hooks/stop.go`) already knows whether the worker is truly done:

1. **Wait for child subagents or pending approvals:** If `awaitingBackgroundTurn` (`!FullyIdle || tm.HasPendingBackgroundTasks`) or `hasPendingResumableApproval` is true, do nothing—stay `"active"` until the final idle `Stop`.
2. **Idempotency check:** If `task.NotifiedAt != ""` (already delivered, or user manually called `hq complete`), do not send a second notification.
3. **Determine outcome & sidebar disposition:**
   - **Clean finish** (`payload.Error == ""`): mark status `"completed"` (or `"archived"` if `!task.Pinned`), release non-git provider writer leases (`ReleaseTaskWorkspaceLeases`), and enqueue `SidebarSync` archive (`DesiredArchived: true`) so one-off runs do not clutter the sidebar.
   - **Error / interrupted finish** (`payload.Error != ""`): mark status `"completed"` (not archived) and **skip sidebar archiving** so the user can open the thread directly to inspect or retry.
   - **Git worktree safety:** `SidebarSync` only hides the conversation in Antigravity's sidebar; it **never** deletes a git worktree on disk (unmerged commits/branches remain safe until explicit `hq archive` / `hq worktree prune`).
4. **Deliver concise takeaway to Front Desk:** Call existing `kernel.DeliverMessageToSession(vaultDir, task.NotifyConversationID, ...)` with a compact notification containing the task slug, status badge, clickable `[View Thread](conversation://<id>)` link, and a trimmed excerpt of `tm.LastResponse` (bounded to `<= 1,200` chars). Persist `NotifiedAt` before returning.
   - If Front Desk is idle, Antigravity wakes Front Desk immediately to relay the takeaway.
   - If the user is mid-turn in Front Desk, Antigravity queues the incoming completion behind the user's active turn—never blocking the user.
5. **Tainted/quarantined safety:** If `taintedSession` is true on `Stop`, never forward raw `tm.LastResponse`; deliver a redacted notice (`"Background task <slug> completed (tainted session); inspect thread directly."`).

---

## 4. Updated `[HQ] Front Desk` Execution Model

With `hq subagent` removed, Front Desk has three crisp modes (updated in `AGENTS.md` and `internal/hooks/session_start.go`):

| Mode | When to Use | Command / Tool | Front Desk UX |
| :--- | :--- | :--- | :--- |
| **1. Inline (`<= 3` lookups)** | Quick Q&A, status checks, 1-step `hq` actions. | Direct reply / `hq` CLI | Immediate answer. |
| **2. Fire-and-Forget Async** | Bounded coding fixes, worktree changes, multi-step research, or any task taking >5s with no back-and-forth expected. | `hq spawn --bg --task=<slug> [--repo=... \| --workspace=...] --prompt="..."` | **Truly non-blocking** (`fullyIdle = true` in ~1s), zero inline widgets, auto-delivers takeaway on finish, auto-archives from sidebar. |
| **3. Persistent Sidebar Task** | Design reviews, RFCs, complex refactors, or multi-turn iteration. | `hq spawn --task=<slug> [--repo=... \| --workspace=...] --prompt="..."` | Non-blocking, stays open in sidebar, never spams Front Desk. |

Native `invoke_subagent` remains available without mechanical blocks: Front Desk uses it for specialized Antigravity built-ins (`browser`, `image-generator`), and Task Conversations use it freely for internal parallel helpers.

---

## 5. Verification & Rollout Plan

Before merging Phase 2 implementation:
1. **Unit & hook tests:**
   - `hq spawn --bg` sets `OneShot: true`, `Ephemeral: true`, and `NotifyConversationID`.
   - `HandleStop` on `OneShot` task waits while `awaitingBackgroundTurn == true`, then on final idle turn marks status, sets `NotifiedAt`, queues `SidebarSync`, and calls delivery **once** (duplicate `Stop` does not re-notify).
   - `HandleStop` on `OneShot` task with `payload.Error != ""` notifies Front Desk with the error and skips sidebar archiving.
   - `HandleStop` on multi-turn `hq spawn` (`OneShot == false`) never auto-notifies or auto-archives.
   - `HandleStop` on tainted `OneShot` task redacts raw response body.
   - Existing `workspace_surfaces_test.go` confirms native child subagents inherit parent workspace writer leases via `ResolveOwningTask`.
2. **Deletion hygiene:** Remove obsolete `hq subagent` tests and verify zero broken references across CLI help, CI gates (`./bin/hq ci pre-push`), and `agy plugin validate --strict .agents/plugins/agy-hq`.
3. **Sync local binary & plugin:** Run `hq upgrade` after merging to `main`.
