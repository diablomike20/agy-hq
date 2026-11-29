# PRD-0001: Core Product Vision & Day-in-the-Life UX

- **Status:** Approved
- **Related Docs:** [architecture.md](../architecture.md), [RFC-0001](../design/0001-vault-and-task-isolation.md), [ADR-0004](../decisions/0004-remote-control-first-pluggable-channels.md), [ADR-0006](../decisions/0006-general-agent-and-skills-over-packs.md)

---

## 1. Product Vision

The newest generation of personal agents—Meta Muse, Manus, OpenAI `dots`, Anthropic Claude Duet/Cowork, OpenClaw, and Nous Hermes—all share six product pillars:
1. **Always-On Presence** (continues working when your laptop lid is closed).
2. **Silent-by-Default Heartbeat** (monitors in the background, interrupts only when high-value and urgent).
3. **Event-Driven Reactions** (file drops, new SEC filings, urgent emails, CI failures).
4. **Pocket Access & 1-Tap Approvals** (read briefs, delegate tasks, and approve actions from your phone).
5. **Consolidated Long-Term Memory** (never starts from a blank slate).
6. **Compounding Skills** (distills repeated workflows into verified skills).

`agy-hq` delivers all six pillars on top of an always-on Mac or Linux workstation running Google Antigravity, while keeping 100% of personal data inside a git-ignored private `Vault` (`local/`).

---

## 2. The Four User Touchpoints (Day-in-the-Life UX)

### Touchpoint 1: Mobile & Remote Web (`Antigravity Remote Control` PWA First, Chat Apps Later)
By piggybacking on Antigravity's built-in **Remote Control (`antigravity.google`)**, you install the web app to your phone's home screen on Day 1 with zero external bot setup:
- **07:30 AM Morning Brief:** A single push notification links to a structured Morning Brief artifact summarizing:
  - **Life Admin:** Today's calendar + quarantined inbox triage highlights (with drafted replies staged for approval).
  - **Investments:** Overnight 10-K/10-Q/8-K filing alerts and thesis impact summaries with page citations.
  - **Side Projects:** Repo CI status, open PR checks, and background branch progress.
- **Silent All Day:** Every 30 minutes, `hq daemon` runs 0-token Go pre-checks. If nothing crosses your urgency threshold, zero LLM sessions are spawned and your phone stays quiet.
- **On-the-Go Delegation & Approvals:** Start or resume any `agy-hq` conversation from your phone's browser, invoke opt-in starter skills (e.g., `/thesis-check` or `/swe-pulse` once installed via `hq skill add`), and tap native **Approve / Proceed** buttons on staged actions.
- **Chat & Channel Bridges:** Enable direct Google Chat (`hq gchat`) or any vendor-neutral `hq-channel-bridge/v1` companion pack (`hq channel`) to mirror interrupts, desk replies, and 1-tap approval callbacks.

### Touchpoint 2: At Your Desk (`Antigravity App` + Right-Hand `HQ Console`)
- **Left Conversation Sidebar:** Every scheduled and event-triggered run appears in your normal Antigravity history. Always pin your `[HQ] Front Desk` conversation to the sidebar so it stays anchored at the very top.
- **Center Chat Canvas:** `hq hook session-start` automatically injects your `local/USER.md` profile, `local/MEMORY.md` Roadmap Index, and Topic Wiki pointers; `hq hook stop` captures a 0-token turn log when you finish.
- **Right Auxiliary Side Pane (`[Open HQ Console](sidecar://agy-hq-console/)`) & Mobile Artifact (`hq_console_live.html`):** A unified 5-tab local web panel inside Antigravity's side pane (standalone at `http://127.0.0.1:4242` via `hq webui`, and offline snapshot in the Artifact Pane on mobile) covering:
  - **Needs Me:** Pending SHA-256 approvals (1-click `[Approve]` / `[Reject]`), 1-tap Decision Cards, expired proposals, and proactive Ideas.
  - **Work:** Live Task Board, parallel git worktrees / provider workspaces, Goals, and interactive Living Spaces.
  - **Memory:** Privacy-safe 4-layer Memory inspector (`MEMORY.md` budget, verified facts with TTL pruning, Topic Wiki playbooks, and entity dossiers).
  - **Tokens & Ops:** Per-turn model/cost/cache-hit observability, Front Desk context watermark, active watchers/monitors, daily quota meter, and `hq doctor` health.

### Touchpoint 3: Zero-Prompt Drop Folder (`local/inbox/`)
Drag any bank CSV, PDF receipt, W-2, 10-K, or notes file into `local/inbox/`:
- `hq daemon` detects the file via its 15-second Go ticker, matches it against `local/triggers.yaml` (or passes it to a general triage prompt if unmatched), and automatically dispatches the task.

### Touchpoint 4: Nightly "Sleep-Time" Consolidation (11:30 PM)
While you sleep, the automated `sleep-consolidate` workflow runs 100% silently in the background (zero Front Desk chat messages), auditing memory against ground-truth session transcripts:
- Applies incremental delta updates to `local/MEMORY.md` (`<= 40-line` / `2,200-byte` Active Priorities index) and `local/memory/facts.jsonl`.
- Distills deep operational and architectural knowledge into Topic Wiki pages (`local/memory/topics/*.md`).
- Mines friction traces and stages verified recursive self-improvement (`./bin/hq rsi`) proposals for 1-tap approval.
- Commits the private `local/` Vault to git, rolling all findings cleanly into the 7:30 AM Morning Brief (`/morning-brief`).
