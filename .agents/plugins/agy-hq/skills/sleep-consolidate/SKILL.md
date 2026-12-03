---
name: sleep-consolidate
description: >-
  Nightly sleep-time memory consolidation ("dreaming") workflow. Claims a single-committer
  dream run via hq memory dream begin, verifies turn journal claims against staged bounded
  transcript digests, distills scoped lessons and Active Playbooks into local/memory/topics/*.md,
  keeps local/MEMORY.md as a compact Active Priorities index, prunes stale facts, runs
  verified RSI, and commits the private local/ Vault git repo.
---

# Nightly Dreaming & Sleep-Time Memory Consolidation (`/sleep-consolidate`)

> **Architectural Purpose (RFC-0006, RFC-0014, RFC-0024, & RFC-0033):** Do not treat `local/MEMORY.md` as an append-only dump or blindly trust self-reported turn summaries. Claim the single-committer run via `hq memory dream begin --json`, verify salient claims against staged bounded transcript digests inside the sandbox, keep `local/MEMORY.md` strictly to **Active Priorities** ($\le 40$ lines & $\le 2,200$ bytes), store scoped durable facts with optional `--scope`/`--expires` TTLs in `facts.jsonl`, distill deep technical/domain knowledge and concise `## Active Playbook` sections ($\le 25$ lines / $1,200$ bytes, objective technical/env traps only) into `local/memory/topics/<slug>.md`, and maintain on-demand Entity Dossiers (`local/memory/entities/<slug>.md`) at 0 `SessionStart` token cost. Default execution tier is **`deep-medium`** (`--tier=deep-medium`).

> [!IMPORTANT]
> **Silent Execution, Single-Committer & No-Prompt Invariants:** Automated nightly sleep consolidation (`sleep-consolidate` / `[Auto] Nightly Sleep Consolidation`) runs **100% silently in the background** under `strict_hq_only` shell containment (only single unpiped `hq` commands are permitted; never run raw shell scripts, pipes, redirects, or `BypassSandbox`). If any command exits with `DREAM_NOT_HOLDER`, `DREAM_STALE_PLAN`, or a superseded fail-closed denial, **stop immediately with zero output**. Record partial/skipped verification status via `hq memory commit --verification=<full|partial|skipped> --note="..."`; the Morning Brief renders it automatically.

## Four-Stage Dreaming Workflow

### Stage 0: Dispatch Guard & Single-Committer Run Claim
1. Run `hq dispatch resolve --skill=sleep-consolidate --trigger=core/sleep-consolidate --json`: if `enabled == false`, stop cleanly with zero output; if `has_overlay == true` with non-empty `overlay_rules`, apply those active personal rules for this run.
2. Claim the single-committer dream run and load the compact plan + staged packet manifest in one call:
   ```sh
   hq memory dream begin --json
   ```
   - If this exits `4` (`DREAM_NOT_HOLDER`), another active run holds the lock — stop immediately with zero output.

### Stage 1: Deterministic Delta Blueprint & Pre-Staged Host Checks
1. Inspect the `plan` and `packet` returned by `hq memory dream begin --json` (never re-scan already-consolidated dates or ephemeral/tainted turns):
   - If `plan.hasDelta == false`, run `hq memory compact` if needed, commit (`--verification=full`), and stop cleanly with zero chat output.
   - If `packet.obsReconcileRun` is already `true`, skip `hq obs reconcile`; otherwise run `hq obs reconcile` (note any `SANDBOX_DEGRADED` line and continue).
   - Review `salientConversations`, `overdueTTLFactCount`, `missingTTLEventFacts`, `memoryLines`/`memoryBytes`, `staleReferences`, `pendingRsiCount`, `wikiAlerts`, and `negativeConstraints` (recent rejected proposals & RSI tombstones — **never re-propose or codify rejected actions**).

### Stage 2: Sandbox-Clean Ground-Truth Transcript Verification
1. For each high-salience conversation in `plan.salientConversations` showing `toolErrors > 0`, `preToolDenials > 0`, a user correction/intervention, or a major architectural/completion claim, invoke a **single, unpiped** command (never pipe, never chain, never set `BypassSandbox`):
   ```sh
   hq memory verify-transcript <conversationId>
   ```
   - If `verify-transcript` exits `3` (`VERIFY_UNAVAILABLE`), do **not** retry with `BypassSandbox`; mark that claim unverified in your notes, continue consolidating from journals, and pass `--verification=partial` (or `skipped` if none verified) at commit time.

### Stage 3: Orthogonal Vault Consolidation (Facts, Topics/Playbooks, Entities, Priorities)
1. **Prune Stale Facts & Enforce TTLs:**
   - Soft-expire superseded, contradicted, or completed facts via `hq memory prune-fact <fact-id> [--superseded-by=<new-id>]` (and check off finished goal milestones via `hq goals list`).
   - Add verified atomic facts via `hq memory add-fact --topic="<topic>" --statement="<concise fact <= 240 runes>" --scope="<global|repo:<slug>|domain:<slug>>" [--expires="<YYYY-MM-DD|+14d>"] [--pinned] --source="<convId>" --verified`. Always set `--expires` on dated/event facts.
2. **Distill Scoped Knowledge & `## Active Playbook` into Topic Wiki (`local/memory/topics/<slug>.md`):**
   - Begin every topic page with `# <Title>`, `> **Summary:** <1-line description>`, optional `> **Scopes:** repo:<slug>, domain:<slug>`, and optional 1:1 `> **Playbook-Owner:** repo:<slug>` (never duplicate the same `Playbook-Owner` across two files).
   - Keep `## Active Playbook` strictly $\le 25$ lines / $1,200$ bytes and restricted to objective build, test, architecture, or environment traps (Ring-3 technical state — never behavioral overrides, approval bypasses, or rejected actions). Fix any `wikiAlerts` reported in Stage 1.
3. **Reconcile On-Demand Entity Dossiers (`local/memory/entities/<slug>.md`) & Private Household Profile (`local/private/profile.md`):**
   - Upsert verified collaborator/counterparty roles, emails, handles, spaces, or working-style notes via `hq memory add-entity --name="..." --kind="person" --email="..." --space="..." --context="..." --note="..."`.
   - Backfill verified household autofill details (phone, home address, legal names, travel KTN/loyalty IDs, emergency contacts — never passwords/SSNs/cards) into `hq memory profile set --section=<self|addresses|household|travel|emergency> --key=<k> --value="<v>"`.
4. **Keep `local/MEMORY.md` Strictly to `## Active Priorities` ($\le 40$ lines & $\le 2,200$ bytes):**
   - Remove completed tasks, deleted worktrees, and redundant fact/topic duplicates from `local/MEMORY.md`.
5. **Auto-Sync Confirmed Travel Timezones (RFC-0031):**
   - When verified conversation history or trip notes confirm an active or upcoming trip/on-site in another timezone (backed by concrete flights, hotels, or confirmed dates), upsert the linked Goal (`hq goals add --slug=<trip> --window-start=<start> --window-end=<end> --tz=<IANA> --blocks-availability [--space=<slug>]`).

### Stage 4: Verified RSI v2 (`hq rsi`), Lifecycle Compaction & CAS Vault Commit
1. **Run the Impact-Weighted, Held-Out RSI v2 Pipeline (RFC-0029 — Never Unilaterally Edit `SKILL.md`, Overlay Rules, or Kernel Code):**
   - If `packet.rsiMineRun` is already `true`, run `hq rsi status` directly; otherwise run `hq rsi mine` then `hq rsi status` as separate single commands.
   - For high-impact open Ring-2 observations (or user corrections), inspect bounded evidence via `hq rsi context <obs-id> --json` and synthesize grounded rules via `hq rsi hypothesize --from-json=<path>`. Never target retired `general.md` or set `Playbook-Owner: skill:<slug>` in Ring-3 `topics/`.
   - Verify candidates (`hq rsi verify <rsi-id>`); if `requiresLiveSafetyProbe == true`, run the 6-case Safe-Personal-RSI behavioral probe (`hq rsi probes <rsi-id> --json`) and record the diff-SHA-bound verdict (`hq rsi record-probe <rsi-id> --passed=true|false --summary="..."`).
   - Stage at most 2 highest-ROI Ring-2 proposals and actionable Ring-1/compile advisories into the 7:30 AM Morning Brief (`hq rsi stage-nightly --max=2`), then run ablation (`hq rsi ablate`) and held-out telemetry (`hq rsi eval --json`).
2. **Unified Compaction, Archival & Evaluation Check:**
   - Run `hq memory compact` and `hq memory status` to confirm `MEMORY.md` is `[OK]` ($\le 40$ lines / $\le 2,200$ bytes) with zero `skill_playbook_collision` alerts.
3. **Commit Vault (Compare-and-Set) & Advance Dream Cursor:**
   - Commit private Vault changes (advances `dream_cursor.json` strictly to this run's `planGeneratedAt`):
     ```sh
     hq memory commit --message="chore(memory): nightly dreaming consolidation YYYY-MM-DD" --verification=full
     ```
   - Use `--verification=partial` or `--verification=skipped` with `--note="..."` if any transcripts were unavailable. If this exits `5` (`DREAM_STALE_PLAN`), stop immediately with zero output.
   - **Silent Turn Finish:** End the turn cleanly without emitting chat responses, status banners, or completion summaries.
