---
name: swe-pulse
description: >-
  Single-entry-point software engineering orchestrator. Manages isolated git
  worktrees in local/worktrees/<repo>-<task>/, routes interactive /boost & /swarm vs.
  headless 3-wave hq subagent builds, checks CI/PRs, and stages merges via hq propose.
---

# Single-Entry-Point Engineering Pulse (`/swe-pulse`)

Coordinate multi-repo engineering cleanly across interactive sidebar chats and unattended `[HQ] Front Desk` dispatches while keeping `deep` (`Carbon`) quota protected.

## Steps

0. **Extension Dispatch & Overlay Check:** Run `hq dispatch resolve --skill=swe-pulse --json`; if `overridden == true`, activate `skill_path` and stop following this file; if `has_overlay == true` with non-empty `overlay_rules`, apply those active personal rules for this run.
1. **Isolate Workspace First (`hq worktree` / `hq workspace`):**
   - Never dirty a repository's primary checkout. Create or inspect isolated git worktrees (`hq worktree add <repo-path-or-github-slug> <task-name>`, `hq worktree list`), or pass `--workspace=<provider-fqid>` for trusted workspace provider packs (`hq workspace providers`, `hq workspace list`; stage forced removals via `hq propose`).
2. **Choose Execution Mode by Context & Scope (`hq models` inspects active tier bindings):**
   - **Mode 1 — Fast Path (`1–3` known files):** Execute directly on `standard` (`Neon-Medium`, `0` plugins, `0` subagent overhead).
   - **Mode 2 — Interactive Hard Bug, Race Analysis, or RFC Critique (`/boost`):** In a Direct `Neon` (`orchestrator` / `heavy`) sidebar session, run `/boost` (`0` `deep` burn; reserve `deep` for Phase 1 RFCs, Ring-0 security/concurrency audits, or `KC-1`). Never stack `/boost`, `/swarm`, or `/teamwork` on top of dual-model `Orchestrator (...)` sessions by default.
   - **Mode 3 — Interactive `3–10` Disjoint Slices (`/swarm`):** Inside an isolated `hq worktree` on Direct `Neon`, run `/swarm <goal>` homogeneously (`0` copy-paste boilerplate; optional per-role model phrasing in the user prompt only for `8+`-worker runs). Assign disjoint file ownership per `workspace:"share"` author, **cherry-pick/merge every author's commits into the `hq worktree` before calling `swarm{action:"kill"}`** (killing a `share` worker deletes its checkout), then run full pre-push verification.
   - **Mode 4 — Unattended / Front-Desk 3-Wave Coordinator (`hq spawn --orchestrator`):** When no human is driving slash commands:
     1. *Wave 1 (Scouts):* Spawn `1–3` read-only scouts (`hq subagent --tier=quick --role="[quick] <scope>: Scout" --prompt="..."`), then checkpoint via `hq progress save --task=<slug> --goal="..." --done="Wave 1 complete" --next="Wave 2 slices"`.
     2. *Wave 2 (Parallel Builders):* Spawn isolated slice builders (`hq subagent --repo=<repo> --task=<slug>-s1 --tier=standard --role="[standard] <scope>: Slice 1" --prompt="..."`) with strict disjoint file fences; merge cleanly and run `hq progress save`.
     3. *Wave 3 (Fresh Challenger + CI Gate):* Run the repository's build/lint/test suite + `hq subagent --tier=heavy --role="[heavy] <scope>: Challenger" --prompt="Review diff against main..."` before merging.
3. **Verification, CI & PR Gate:**
   - Verify build, lint, and tests pass `100%` and `git status -s` is completely clean.
   - Inspect `gh pr status` / `gh pr checks`; stage third-party PR merges, pushes, or releases via `hq propose --type=pr_merge --summary="..." --cmd="gh pr merge ..."` unless repository policy exempts owned-repo pushes.
