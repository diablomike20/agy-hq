# RFC-0032: Model-Agnostic Orchestrator Mode — `2 × 3` Workload Routing, Unified `ParseModelID`, `/swarm` Lineage, Subagent Parity & Dynamic Throttling

- **Status:** Implemented (Rev 6 — Streamlined: `orchestrator` consolidated into `heavy` to eliminate naming collision with Antigravity's `Orchestrator` model)
- **Created:** 2026-11-29
- **Builds On:** [ADR-0001 (Hybrid Option 1.5)](../decisions/0001-option-1.5-hybrid-on-antigravity.md), [RFC-0009 (Scalable Task Board)](./0009-task-board-redesign.md), [RFC-0012 (Token Observability)](./0012-token-observability.md), [RFC-0018 (Progress Checkpoints)](./0018-always-on-agent-runtime-hardening.md), [RFC-0025 (Pluggable Workspaces)](./0025-pluggable-workspace-providers.md), [RFC-0030 (Token Calibration)](./0030-console-ux-token-audit.md)
- **Research:** [27 — Empirical `2 × 3` Audit (`{Neon, Orchestrator} × {/boost, /swarm, /teamwork}`), Subagent Parity & Future-Model Compatibility](../research/27_neon_orchestrator_mode_audit.md)

---

## 1. One-Page Summary (TL;DR)

Auditing `656` Vault conversations across `{Gemini 4 Neon, Orchestrator (Neon)} × {/boost, /swarm, /teamwork}`, followed by an adversarial review on `claude-opus-5-5-high` and interactive `/grill-me` design alignment, resolved five clean architectural pillars:

| Problem Today | Approved Design |
| :--- | :--- |
| **1. `7` duplicate model classifiers misbill `Orchestrator (Neon)` as `Carbon` (`deep`), step `neon-high` *up* to `carbon-medium` on fallback, and freeze Vaults on `hq init` pins** | **Single Pure `routing.ParseModelID` + Commented-Out Overrides + `hq models`:** Replace all `7` duplicate string switches across `obs`, `routing`, `kernel`, and `ls_client` with one per-vendor `ParseModelID` (`Kind: standard \| composite \| opaque`). Drop `carbon-medium` from the `neon` fallback ladder, add Day-0 `*-<family>-<depth>` live LS suffix matching + snapshot `models_catalog.json`, comment out built-in `routing` defaults in `templates/config.yaml` (matching `approvals.rules`), and add `hq models [list \| pin \| unpin]`. |
| **2. Stacking `Orchestrator (Neon)` + plugins thrashes `300k` KV cache (`69.2%` CHR), while `/swarm` leaks orphan `<SYSTEM_MESSAGE>` tasks with `0` worker hooks** | **Context-Split `2 × 3` Playbook + Coordinator-Side `/swarm` Lineage:** Interactive sidebar sessions use **Direct `Neon` + `/boost`** (`1–3` files / hard bugs / RFCs) and zero-friction homogeneous **Direct `Neon` + `/swarm`** (`3–10` parallel `workspace:"share"` slices); unattended / Front-Desk runs use **headless 3-wave `hq subagent`** (`swe-pulse`). Link `/swarm` workers from the **coordinator side** (`PreToolUse` `swarm{action:"add"}` queue + LS `SourceMetadata` + `obs/dag.go` `@<name> <brief>` matching) and strip `<SYSTEM_MESSAGE>` / `<swarm_worker>` titles. |
| **3. `AGENTS.md` tells agents `standard = flash` (routing `18/18` `invoke_subagent` calls to `Hydrogen`), `SpawnSubagent` lacks `429` retry, and coordinators lack a pre-`100%` throttle** | **`heavy` Coordinator Consolidation + Explicit Rule/CLI Subagent Parity + `80%/95%` `StepDown`:** Route both multi-file refactors and multi-agent coordinators cleanly on `heavy` (`gemini-4-neon-high`, keeping `--orchestrator` strictly as a silent alias so it never collides with Antigravity's native `Orchestrator` model), fix `AGENTS.md` (`inherit` = keep caller family; `flash`/`flash_lite` = `Hydrogen`; `hq subagent --tier=...` = cross-family; zero hidden `PreToolUse` `Model` mutation), add `hq subagent --model=inherit` + symmetric `429` retry, and add `80%/95%` soft `routing.StepDown` + fractional `60%` context nudge with automatic `Stop`-hook `hq progress` snapshots. |

---

## 2. What It Looks Like in Practice (Before vs. After)

### Example A — `ParseModelID`, Day-0 Models & `config.yaml` Overrides
- **Today:** `gemini-pro-orchestrator-neon` matches `"pro"` before `"neon"` in `7` switches (billing against the `30M` `Carbon` cap), `--model=xenon --depth=high` misses live LS lookup, and `hq init` stamps `6` concrete `gemini-4-*` pins into `config.yaml`.
- **With RFC-0032:**
  - `ParseModelID("gemini-pro-orchestrator-neon")` returns `{Vendor:"gemini", Family:"orchestrator-neon", Kind:"composite"}` (`standard` Neon pricing, never `Carbon` `deep`). `ParseModelID("claude-opus-5-5-high")` returns `{Vendor:"claude", Family:"opus", Gen:"5.5", Depth:"high", Kind:"standard"}`.
  - `templates/config.yaml` comments out built-in `routing` defaults (just like `approvals.rules`), so built-in upgrades flow automatically. `hq models` shows live LS models, `7d` cache hit rates, and active pins; `hq models pin heavy <model>` or `hq spawn --model=xenon --depth=high` opts into new models on **Day 0**; `hq models unpin --all` clears legacy starter pins cleanly.

### Example B — Context-Split Multi-Agent Execution (`/boost`, `/swarm`, `swe-pulse`)
- **Interactive Sidebar (`[Task:...]` on Direct `Neon`):**
  - Hard single-tree bugs, race analysis, or RFC stress-testing → type **`/boost`** (`~490k` uncached, `~$0.82`, `~7m`).
  - `3–10` parallel slices → type **`/swarm <goal>`** directly (`0` copy-paste boilerplate; homogeneous `Neon` across members with `0` `deep` burn; authors use `workspace:"share"` and cherry-pick commits into the `hq worktree` before `swarm{action:"kill"}`). Coordinator `PreToolUse` queues `PendingSwarmMember` on `swarm{action:"add"}` (backed by Turn-1 `SYSTEM_MESSAGE` parsing) so `obs/dag.go` nests all workers cleanly even when `0` worker hooks fire.
- **Unattended / Front-Desk Dispatched (`swe-pulse`):**
  - `hq spawn --tier=heavy --repo=. --task=<slug> --prompt="..."` runs Wave 1 `quick` scouts → `hq progress save` → Wave 2 isolated `hq subagent --repo --tier=standard` builders → Wave 3 `ci pre-push` + fresh `heavy` challenger.

### Example C — Explicit Subagent Routing (`0` Magic Hook Rewrites)
- **Today:** `AGENTS.md` lists `standard (gemini-4-neon-medium / flash)`, tricking `Neon` sessions into calling `invoke_subagent(Model="flash")` → `gemini-4-hydrogen-tiered-high` (`18/18` times).
- **With RFC-0032:** `AGENTS.md` states the exact truth: omit `Model` / pass `Model="inherit"` to keep the caller's family (`Neon` → `Neon`), pass `flash` / `flash_lite` only when requesting `Hydrogen` (`routine` / `quick`), and call `hq subagent --tier=<tier>` whenever crossing families (e.g., from `Hydrogen` `[HQ] Front Desk` to `Neon` or `Claude`) or pinning exact thinking depth (`hq subagent --model=inherit` and `429` step-down retry supported).

---

## 3. Technical Specification

### Pillar 1: Unified `routing.ParseModelID`, Live Suffix Match & `hq models`
1. **Canonical Classifier (`internal/routing/model_id.go`):**
   - Pure, zero-I/O `ParseModelID(raw string) ParsedModel` (`Vendor`, `Gen`, `Family`, `Variant`, `Depth`, `Kind: standard | composite | opaque`) handling `gemini-<gen>-<family>[-<variant>]-<depth>` (parsing decimal generations like `4.5` before slugging and variants like `hydrogen-tiered`), `claude-<family>-<maj>-<min>-<depth>`, `gpt-oss-<size>-<depth>`, and composite IDs (`*orchestrator*`, `*-worker-*`).
   - `composite` and `opaque` IDs never have `-<depth>` appended in `applyExplicitDepth`.
   - Replaces all **7 duplicate switches** (`obs.ModelCanonicalTier`, `obs.ModelFamily`, `obs.ModelRatesPerMillion`, `kernel.inferTierFromModel`, `routing.inferSubagentAlias`, `routing.CustomFallbackCandidates`, and `ls_client.selectLiveFallbackModelConfig`), and drops `gemini-4-carbon-medium` from the `neon` fallback ladder in `ls_client.go`.
2. **Day-0 Live LS Matching, Snapshot Catalog & `hq models` (`internal/kernel/ls_client.go`, `cmd/hq/models_cli.go`):**
   - Keep `ResolveBuiltin` `100%` disk-free (`Gate H3`). Add `*-<family>-<depth>` suffix matching in `matchLiveModelConfig` and gracefully fall back via `selectLiveFallbackModelConfig` only when a configured model is absent/retired from live `clientModelConfigs`.
   - Passively snapshot `private/runtime/models_catalog.json` (`store.WriteAtomic`, skipped when `LSEnvIsolationReason != ""` or inside hooks) on `GetCascadeModelConfigData` calls for cold/offline enum resolution.
   - Comment out built-in `routing` defaults in `templates/config.yaml` and add comment-preserving `hq models [list] [--json]`, `hq models pin <tier|front_desk_model|fallback_on_429> <model>`, and `hq models unpin <target|--all>`.

### Pillar 2: Coordinator-Side `/swarm` Lineage & 4-Mode `swe-pulse`
1. **`/swarm` Lineage & Title Hygiene (`internal/hooks/orchestrator_hooks.go`, `internal/obs/dag.go`, `internal/kernel/kernel.go`):**
   - Strip `<SYSTEM_MESSAGE>...</SYSTEM_MESSAGE>`, `<swarm_worker>...</swarm_worker>`, and leading `@<name>` prefixes in `SanitizeTaskTitle`; guard `shouldAutoClaimVacantFrontDesk` against `<swarm_worker>` payloads.
   - On coordinator `PreToolUse` `swarm` (`action == "add"`), enqueue `PendingSwarmMember{CoordinatorConvID, Name, BriefPrefix, CreatedAt}` under `RankSubagentQueue` (expanding `n` and `tasks` into `<name>-1..k`).
   - Link `/swarm` workers in `obs/dag.go` (and `SessionStart`/`Stop` when hooks run) via LS `SourceMetadata` first, then `@<name> <brief>` prefix + timestamp matching → `Kind: "nested_subagent"` under `CoordinatorConvID`.
2. **4-Mode `swe-pulse` (`templates/skills/swe-pulse/SKILL.md` `<= 95 / 150` lines):**
   - Covers (1) Solo `standard` fast path (`1–3` files), (2) Interactive `Direct Neon + /boost`, (3) Interactive zero-friction `Direct Neon + /swarm` (`workspace:"share"`, cherry-pick into `hq worktree` before `swarm{action:"kill"}`), and (4) Unattended 3-wave `hq subagent` orchestration.

### Pillar 3: `heavy` Coordinator Consolidation, Subagent CLI Parity & Throttling
1. **`heavy` Tier Consolidation & `reDeepTask` Phase-2 Guard (`internal/routing/routing.go`, `cmd/hq/tasks_cli.go`):**
   - Consolidate `orchestrator` / `coordinator` / `--orchestrator` as silent backward-compatible aliases for `heavy` (`gemini-4-neon-high`, `CanonicalTier: "standard"`, `SubagentModel: "inherit"`), avoiding naming collision with Antigravity's native `Orchestrator (Neon)` model.
   - Add narrow Phase-2 negative guard on `reDeepTask` so `"Implement Phase 2 of RFC-NNNN"` routes to `standard`/`heavy` while `"Phase 1 RFC: Orchestrator Mode"` stays `deep`.
2. **Subagent CLI Parity (`internal/kernel/spawn.go`, `.agents/plugins/agy-hq/rules/AGENTS.md`):**
   - Support `hq subagent --model=inherit` (resolving caller's live `ModelName` from journal/task state), share `429` fallback retry across `SpawnTask` and `SpawnSubagent`, and update `AGENTS.md` routing rules.
3. **Pure `routing.StepDown` & Fractional `60%` Context Protection (`internal/routing/model_id.go`, `internal/hooks/orchestrator_hooks.go`):**
   - Pure `routing.StepDown(res Result, dailyPct, deepPct float64) Result` steps unpinned inferred spawns down at `80%` (`deep -> heavy`, `heavy -> standard`) and `95%` (`-> routine`) with a stderr notice (`--tier`, `--model`, `--orchestrator`, and `--force` always honored).
   - Replace the fixed `120k` task compaction nudge with **`60%` of `EffectiveContextCeiling()`** (`~307k` on `512k`, resetting across `CHECKPOINT` compactions) and auto-snapshot baseline `hq progress` state on `Stop` at `>= 60%`.

---

## 4. Implementation Plan (`Gate H5-F` Safe)

- **New Dedicated Files:** `internal/routing/model_id.go`, `internal/kernel/orchestrator.go`, `internal/hooks/orchestrator_hooks.go`, `cmd/hq/models_cli.go`, and `internal/e2e/cuj54_orchestrator_mode_test.go` (keeping `hooks.go`, `workspace_lifecycle.go`, `cmd/hq/main.go`, and `kernel.go` safely below `Gate H5-F` ceilings).
- **Increment 2A:** `ParseModelID` across all `7` sites, live LS suffix match + `models_catalog.json` + `hq models` + `templates/config.yaml`, `orchestrator` tier + `--orchestrator`, Phase-2 `reDeepTask` guard, `AGENTS.md` fix, `hq subagent --model=inherit`, and symmetric `SpawnSubagent` `429` retry.
- **Increment 2B:** Live `/swarm` LS trajectory check, coordinator-side `PendingSwarmMember` + `obs/dag.go` linker + `<swarm_worker>` title/desk guards, 4-mode `swe-pulse/SKILL.md`, `80%/95%` `routing.StepDown`, `60%` context nudge + `Stop`-hook auto `hq progress` snapshot, and **`CUJ-54`** E2E test.
