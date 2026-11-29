---
name: swe-pulse
description: >-
  Single-entry-point software engineering orchestrator. Manages isolated git
  worktrees in local/worktrees/<repo>-<task>/, delegates multi-file coding cleanly,
  checks CI/PRs, and stages merges via hq propose.
---

# Single-Entry-Point Engineering Pulse (`/swe-pulse`)

Work across local or remote GitHub repositories in parallel while keeping primary checkouts clean and `deep` (`Carbon`) quota protected.

## Steps

0. **Extension Dispatch & Overlay Check:** Run `hq dispatch resolve --skill=swe-pulse --json`; if `overridden == true`, activate `skill_path` and stop following this file; if `has_overlay == true` with non-empty `overlay_rules`, apply those active personal rules for this run.
1. **Isolate Workspace (`hq worktree` / `hq workspace`):**
   - Create or inspect isolated git worktrees (`hq worktree add <repo-path-or-github-slug> <task-name>`, `hq worktree list`), or pass `--workspace=<provider-fqid>` for trusted workspace provider packs (`hq workspace providers`, `hq workspace list`; stage forced removals via `hq propose`).
2. **Execute & Delegate Cleanly (`standard` vs. `heavy`):**
   - **Routine Coding (`1–3` files):** Run directly on `standard` (`Neon-Medium`, `0` subagent overhead).
   - **Multi-Module Refactor or Audit (`heavy` = `Neon-High`):** Spawn with `--tier=heavy --repo=<repo>` and delegate disjoint slices via `invoke_subagent` (`Model="inherit"`) or `hq subagent --repo=<repo> --tier=standard`, saving checkpoints between waves via `hq progress save`. Reserve `deep` strictly for Phase 1 RFCs and security/concurrency audits.
   - **Interactive Power Tools (Direct `Neon` Only):** Never stack multi-agent plugins on dual-model `Orchestrator (...)` threads. On a Direct `Neon` thread, use `/boost` for hard single-tree bugs/reviews, or `/swarm` inside an `hq worktree` for `3–10` disjoint `workspace:"share"` slices (**cherry-pick every author's commits into the `hq worktree` before calling `swarm{action:"kill"}`**).
3. **Verification, CI & PR Gate:**
   - Run the repository's build, lint, and test checks until `100%` green and verify `git status -s` is clean.
   - Inspect `gh pr status` and `gh pr checks`; stage third-party PR merges, pushes, or releases via `hq propose --type=pr_merge --summary="..." --cmd="gh pr merge ..."` unless repository policy exempts owned-repo pushes.
