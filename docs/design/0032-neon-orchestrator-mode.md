# RFC-0032: Model-Agnostic Orchestrator Mode — `2 × 3` Workload Routing, Unified `ParseModelID`, `/swarm` Lineage, Subagent Parity & Dynamic Throttling

- **Status:** Proposed (Phase 1 RFC — Rev 4, Post-Opus 5.5 Review)
- **Created:** 2026-11-29
- **Builds On:** [ADR-0001 (Hybrid Option 1.5)](../decisions/0001-option-1.5-hybrid-on-antigravity.md), [RFC-0009 (Scalable Task Board)](./0009-task-board-redesign.md), [RFC-0012 (Token Observability)](./0012-token-observability.md), [RFC-0018 (Progress Checkpoints)](./0018-always-on-agent-runtime-hardening.md), [RFC-0025 (Pluggable Workspaces)](./0025-pluggable-workspace-providers.md), [RFC-0030 (Token Calibration)](./0030-console-ux-token-audit.md)
- **Research:** [27 — Empirical `2 × 3` Audit (`{Neon, Orchestrator} × {/boost, /swarm, /teamwork}`), Subagent Parity & Future-Model Compatibility](../research/27_neon_orchestrator_mode_audit.md)

---

## 1. One-Page Summary (TL;DR)

Auditing `656` Vault conversations across `{Gemini 4 Neon, Orchestrator (Neon)} × {/boost, /swarm, /teamwork}`, followed by an adversarial review on `claude-opus-5-5-high`, identified both our optimal multi-agent workflow choices and **seven hardcoded model chokepoints** causing multi-file churn and `deep`-quota leaks on every upstream model rollout. We propose **three cleanly staged engineering increments (`PR A` -> `Phase-0 Probe` -> `PR B` -> `PR C`)**:

| Problem Today | What We Propose |
| :--- | :--- |
| **1. `7` duplicate model classifiers misbill `Orchestrator (Neon)` as `Carbon` (`deep`), step `neon-high` *up* to `carbon-medium` on fallback, and break on new model families** | **Single Pure `routing.ParseModelID` + Day-0 Suffix Match + Staged `model: auto`:** Replace all `7` duplicate string switches across `obs`, `routing`, `kernel`, and `ls_client` with one per-vendor `ParseModelID` (`Kind: standard \| composite \| opaque`). Remove `carbon-medium` from the `neon` fallback ladder, change `deep_routine` `subagent_model` from `pro` to `flash`, match `--model=<new-family> --depth=high` against live LS configs on Day 0 (`0` disk reads in `ResolveBuiltin`), cache snapshot-only `private/runtime/models_catalog.json` (`hq models`), and stage `model: auto` + `# hq-template: routing` provenance hashes safely across two releases. |
| **2. Stacking `Orchestrator (Neon)` + plugins thrashes `300k` KV cache (`69.2%` CHR), while `/swarm` leaks orphan `<SYSTEM_MESSAGE>` tasks with `0` worker hooks** | **Evidence-Backed `2 × 3` Playbook + Coordinator-Side `/swarm` Lineage:** Adopt **Direct `orchestrator`-tier + `/boost`** (`~$0.82`/`7m`, measured `n=2`) now, and pair `/swarm` (`workspace:"share"`) with **Direct `orchestrator`-tier** (never dual-model `Orchestrator`) using user-voiced prompt templates aligned with `native_swarm/SKILL.md`. Link `/swarm` workers from the **coordinator side** (`PreToolUse` `swarm{action:"add"}` queue + LS `SourceMetadata` + `obs/dag.go` `@<name> <brief>` matching) so lineage works even when `0` worker hooks fire, and strip `<SYSTEM_MESSAGE>` / `<swarm_worker>` from task titles. |
| **3. Native `invoke_subagent("flash")` runs `Hydrogen` (`18/18`), `SpawnSubagent` has no `429` retry, and Phase-2 prompts get hijacked onto `Carbon`** | **Explicit `--orchestrator` Policy Label + Safe Subagent Bridge + Pure `StepDown` Throttling:** Add explicit `--orchestrator` on `hq spawn` / `hq subagent` (plus a narrow Phase-2 negative guard on `reDeepTask`), add `hq subagent --model=inherit` and symmetric tier-graph `429` retry to `SpawnSubagent`, bridge `invoke_subagent` safely when `SameModelFamily(caller, target)` (`Kind == standard` only), and add pure `80%/95%` `routing.StepDown` + fractional `40%/60%/75%` non-blocking context watermarks. |

---

## 2. What It Looks Like in Practice (Before vs. After)

### Example A — `ParseModelID`, Day-0 New Models & Staged `model: auto`
- **Today:** `gemini-pro-orchestrator-neon` matches `"pro"` before `"neon"` in `7` separate switches and bills against the `30M` `Carbon` deep cap; `hq spawn --model=xenon --depth=high` produces `xenon-high`, misses LS lookup, and silently falls back to `neon-medium`; and untouched `gemini-4-*` strings in `<vault>/config.yaml` block future default upgrades.
- **With RFC-0032:**
  - `ParseModelID("gemini-pro-orchestrator-neon")` returns `{Vendor:"gemini", Family:"orchestrator-neon", Kind:"composite"}` (priced accurately, never treated as `Carbon` `deep`, and never given `inherit`). `ParseModelID("claude-opus-5-5-high")` returns `{Vendor:"claude", Family:"opus", Gen:"5.5", Depth:"high", Kind:"standard"}` (never colliding with `sonnet`).
  - `hq spawn --model=xenon --depth=high` suffix-matches `*-xenon-high` in live `GetCascadeModelConfigData` on **Day 0** (or fails loudly with available models instead of silently running the wrong family).
  - Unmodified `<vault>/config.yaml` blocks carrying `# hq-template: routing v1 sha256:<hash>` resolve as `auto` in memory (`hq models` shows live bindings; `hq models adopt-auto` opts legacy Vaults in explicitly without `hq migrate` ever clobbering comments).

### Example B — Running `/boost` & `/swarm` from `swe-pulse` Without Orphan Tasks or CI Breaks
- **Today:** Running `Orchestrator (Neon)` + `/swarm` bounces coordinator turns onto `gemini-flash-worker-agy` (`250k–309k` cold-cache spikes) and leaks `6` top-level `[Task:general] The following is a <SYSTEM_MESSAGE>...` rows into `tasks.json` because worker `Stop` hooks never fire and `SWARM_DIR` only exists on `narrator`. Meanwhile, `native_swarm/SKILL.md` ignores system-injected model hints unless phrased by the user.
- **With RFC-0032:**
  1. Launch an isolated coordinator worktree: `hq spawn --orchestrator --repo=. --task=yaml-cleanup --prompt="..."` (`gemini-4-neon-high`, `0` `deep` burn).
  2. For hard single-worktree bugs or RFC stress-testing, run **`/boost`** directly (`~490k` uncached, `~$0.82`, `~7m`).
  3. For `3–8` parallel file slices, `hq models --swarm-prompt` prints a ready-to-paste `/swarm` user prompt (honoring `native_swarm`'s homogeneous default, or including explicit user-worded per-role model pins when desired) with mandatory cherry-pick-before-`kill` rules for `workspace:"share"` authors.
  4. When the coordinator calls `swarm{action:"add"}`, `PreToolUse` queues `PendingSwarmMember{coordConvID, name, briefPrefix}` so `obs/dag.go` binds all workers as `nested_subagent` children under `yaml-cleanup` even when `0` worker hooks run!

### Example C — Safe `invoke_subagent` Parity & `[HQ] Front Desk` Guidance
- **Today:** A `gemini-4-neon-high` task calling `invoke_subagent(TypeName="self", Role="[standard] agy-hq: Test Fixer", Model="flash")` silently runs `gemini-4-hydrogen-tiered-high` (`18/18` in live logs), and `PendingSubagent` stamps `"flash"` over the child's real `ModelName`.
- **With RFC-0032:** When caller `Kind == "standard"` (`gemini-4-neon-high`), `TypeName` is not `browser`/`image-generator`, `LastUserInput` contains no explicit model request, and `[<tier>]` resolves to the same family (`SameModelFamily == true`), `PreToolUse` copies all `Args` with `Model: "inherit"` (noting `inherit` preserves parent `high` depth) and records the post-rewrite model. From `[HQ] Front Desk` (`Hydrogen`), `SameModelFamily(hydrogen, neon)` is `false`, so `AGENTS.md` / `swe-pulse` explicitly routes `standard`/`heavy` Front Desk coding to **`hq subagent --tier=standard --repo=...`**.

---

## 3. Pillar 1: Unified `routing.ParseModelID`, Catalog Snapshot & Staged `model: auto`

1. **One Canonical Classifier (`internal/routing/model_id.go`):**
   - Implement pure, zero-I/O `ParseModelID(raw string) ParsedModel` (`Vendor`, `Gen`, `Family`, `Variant`, `Depth`, `Kind: standard | composite | opaque`) with per-vendor grammars:
     - `gemini-<gen>-<family>[-<variant>]-<depth>` (e.g., `gemini-4.5-xenon-high` parsed *before* dot-to-dash slugging; `gemini-4-hydrogen-tiered-high` -> `Family:"hydrogen", Variant:"tiered"`).
     - `claude-<family>-<maj>-<min>-<depth>` (`Family:"opus"` vs. `"sonnet"`).
     - `gpt-oss-<size>-<depth>` (`Family:"gpt-oss-120b"`).
     - `*orchestrator*` and `*-worker-*` -> `Kind:"composite"` (`gemini-pro-orchestrator-neon` -> Neon `standard` pricing, `gemini-flash-worker-agy` -> Hydrogen `standard` pricing; `composite` and `opaque` IDs **never** have `-<depth>` appended by `applyExplicitDepth` and **never** satisfy `SameModelFamily`).
   - Replace all **7 duplicate switches** (`obs.ModelCanonicalTier`, `obs.ModelFamily`, `obs.ModelRatesPerMillion`, `kernel.inferTierFromModel`, `routing.inferSubagentAlias`, `routing.CustomFallbackCandidates`, and `ls_client.selectLiveFallbackModelConfig`) with `ParseModelID`.
   - Fix the remaining `deep`-cap leaks: set `deep_routine` `subagent_model` to `"flash"` (preserving `CanonicalTier: "deep"` for `Gate H3` compatibility) and drop `gemini-4-carbon-medium` from the `neon` fallback list in `ls_client.go`.
2. **Day-0 Suffix Match & Snapshot-Only `models_catalog.json` (`internal/kernel/ls_client.go`, `cmd/hq/models_cli.go`):**
   - Keep `ResolveBuiltin` `100%` disk-free (`Gate H3`) and keep `rePromptModelHint` closed. In `matchLiveModelConfig`, add `*-<family>-<depth>` suffix matching against live `clientModelConfigs` and fail with an explicit error (listing valid live IDs) when an explicit `--model` matches nothing.
   - Passively write snapshot-only `private/runtime/models_catalog.json` (`store.WriteAtomic`, no RMW lock rank required, skipped whenever `LSEnvIsolationReason != ""` or inside `15s` hooks) when `GetCascadeModelConfigData` runs, replacing static `MODEL_PLACEHOLDER_*` on cold fallback. Add `hq models [--json] [--swarm-prompt]` (distinguished clearly from Antigravity's `swarm{action:"models"}` tool) computing `7d` CHR on demand from `obs`.
3. **Skew-Safe `model: auto` & Template Provenance (`internal/routing/routing.go`):**
   - Normalize `model: auto` to empty (`Auto: true`) inside `ParseVaultRoutingContent` so `"auto"` never leaks into `CustomFallbackCandidates`, `inferSubagentAlias`, or `StartCascade` (precedence: `explicit concrete pin > opted-in pack > builtin`).
   - **2-Release Rollout:** Ship `"auto"` parser support + `# hq-template: routing v1 sha256:<hash>` in-memory template detection + explicit `hq models adopt-auto` in **Release `N`** (never rewriting `config.yaml` in `hq migrate`); switch `templates/config.yaml` to `auto` in **Release `N+1`**.

---

## 4. Pillar 2: `2 × 3` Workload Modes & Coordinator-Side `/swarm` Lineage

1. **Coordinator-Side `/swarm` Lineage & Title Hygiene (`internal/hooks/orchestrator_hooks.go`, `internal/obs/dag.go`, `internal/kernel/kernel.go`):**
   - Update `SanitizeTaskTitle` to strip `<SYSTEM_MESSAGE>...</SYSTEM_MESSAGE>`, `<swarm_worker>...</swarm_worker>`, and leading `@<name>` brief prefixes. Guard `shouldAutoClaimVacantFrontDesk` so `<swarm_worker>` sessions never claim a vacant Front Desk.
   - In `PreToolUse` on `swarm` (`action == "add"`): enqueue `PendingSwarmMember{CoordinatorConvID, Name, BriefPrefix, CreatedAt}` under `RankSubagentQueue` (expanding `n` and `tasks` into `<name>-1..k` and handling `fork`).
   - Link `/swarm` workers in `obs/dag.go` (and `SessionStart`/`Stop` when hooks do run) via: **(1)** LS `SourceMetadata.Tool.ConversationID` when populated, else **(2)** matching transcript first-prompt `@<name> <brief>` + timestamp window against `PendingSwarmMember` -> `Kind: "nested_subagent"` under `CoordinatorConvID`.
2. **4-Mode `swe-pulse` Playbook (`templates/skills/swe-pulse/SKILL.md` `<= 95 / 150` lines):**
   - **Fast Path (`1–3` files):** Single `hq worktree`, direct `standard` tier (`0` plugins).
   - **Hard Bug / Research / RFC Critique (`/boost`):** Direct `orchestrator` tier + `/boost` (`deep` tier only for Ring-0 `authz`/`taint` or `KC-1`).
   - **Parallel `3–10` Slices (`/swarm`):** Launch inside `hq spawn --orchestrator --repo=<repo> --task=<slug>` ( guarding Vault resolution via global `roots.json` pointer); authors use `workspace:"share"` with disjoint file ownership and **must cherry-pick/merge commits into the `hq worktree` before `swarm{action:"kill"}`** (which deletes the `share` checkout), followed by `./bin/hq ci pre-push` and clean `git status -s`.
   - **Headless 3-Wave CLI (`0` UI Slash Cmd):** Wave 1 `hq subagent --tier=quick` scouts -> `hq progress save` -> Wave 2 parallel `hq subagent --repo --tier=standard` builders -> `hq progress save` -> Wave 3 `./bin/hq ci pre-push` + `1` fresh `--tier=heavy` challenger.

---

## 5. Pillar 3: `--orchestrator` Policy Label, Subagent Bridge & Pure `StepDown` Throttling

1. **Explicit `--orchestrator` Label & `reDeepTask` Guard (`cmd/hq/tasks_cli.go`, `internal/routing/routing.go`):**
   - Keep `--orchestrator` **explicit-flag only** on `hq spawn` and `hq subagent`: resolves `routing.tiers.orchestrator` if configured, otherwise falls through to `heavy` (`gemini-4-neon-high`, or `neon-medium` with `--depth=medium`) while setting `ActiveTask.LogicalTier = "orchestrator"`.
   - Keep `reOrchestratorTask` out of prompt regexes (so `"Phase 1 RFC: Orchestrator Mode"` stays `deep`); add a narrow negative guard on `reDeepTask` so `"Implement Phase 2 of RFC-NNNN"` routes to `standard`/`heavy` instead of `Carbon`.
2. **Safe `invoke_subagent` Parity & Symmetric `SpawnSubagent` `429` Retry:**
   - Support `hq subagent --model=inherit` and align coarse `--model=flash` with `standard` (`routine` when `--tier=routine`).
   - Share the tier-graph `429` step-down ladder (`deep -> orchestrator/heavy -> standard -> fallback_on_429 -> quick`) across **both** `SpawnTask` and `SpawnSubagent`.
   - After Phase-0 verification, enable the `PreToolUse` `invoke_subagent` `Model` overwrite (copying **all** `Args` keys, recording post-rewrite `Model` in `PendingSubagent`, preferring child `payload.ModelName` in `SessionStart`, acting only on `[<tier>]` Role tags when `Kind == "standard"`, skipping `browser`/`image-generator` and explicit user model prompts, and auto-disabling if journal telemetry detects host alias shifts).
3. **Import-Safe `routing.StepDown` & Fractional Context Watermarks:**
   - Add pure `routing.StepDown(res Result, dailyPct, deepPct float64) Result` (called from `internal/kernel/spawn.go` using `SyncDailyBudgetCircuitBreaker` percentages; `0` `obs`/`kernel` imports in `routing`; `--force`, explicit `--model`/`--tier`, and `--orchestrator` exempt; logs stderr warning + `Source: "throttle"`).
   - Add non-blocking coordinator context watermarks at **`40% / 60% / 75%` of `EffectiveContextCeiling()`** (`~205k / 307k / 384k` on `512k`, resetting on `CHECKPOINT`), auto-saving `hq progress save` on `Stop` at `>= 60%` without hard-blocking mid-merge reads.

---

## 6. Staged Delivery Plan & Open Sign-Off Questions

- **Monolith Headrooms (`Gate H5-F` on `8676255`):** `hooks.go` (`405/415`), `workspace_lifecycle.go` (`1,056/1,075`), `cmd/hq/main.go` (`577/615`), and `kernel.go` (`1,949/2,015`) stay untouched by placing code in `internal/routing/model_id.go`, `internal/kernel/orchestrator.go`, `internal/hooks/orchestrator_hooks.go`, and `cmd/hq/models_cli.go`.

| Increment | Scope | Gate |
| :--- | :--- | :--- |
| **PR A (Core Foundation — Ready Now)** | `routing.ParseModelID` across all `7` sites (`"pro"`/composite fix), drop `carbon-medium` from `neon` ladder, `deep_routine` `subagent_model: flash`, `<SYSTEM_MESSAGE>`/`<swarm_worker>` title strip, `hq subagent --model=inherit`, symmetric `SpawnSubagent` `429` retry, & Phase-2 `reDeepTask` guard. | Unit tests across `routing`, `obs`, `kernel` + `100%` `hq ci pre-push`. |
| **Phase-0 Spike (`~15m` Empirical Probe)** | Check LS `GetCascadeTrajectory` on `/swarm` worker UUIDs, run 2-worker `workspace:"share"` `/swarm` + A/B vs. `Orchestrator`, & verify host `PreToolUse` `invoke_subagent` `Model` overwrite. | Ground-truth probe log recorded in `Research 27` Appendix. |
| **PR B (`/swarm` Lineage, Bridge & `swe-pulse`)** | Coordinator-side `PendingSwarmMember` queue + `obs/dag.go` linker, vacant-desk `<swarm_worker>` guard, verified `invoke_subagent` bridge, & 4-mode `templates/skills/swe-pulse/SKILL.md` (`hq skill sync`). | Unit tests + `Gate H1`/`H2-B`. |
| **PR C (`auto` Provenance, `hq models` & Throttling)** | `model: auto` parser + `# hq-template` provenance hash + `hq models` (`models_catalog.json`), `--orchestrator` flag, pure `routing.StepDown`, fractional `40%/60%/75%` watermarks, & **`CUJ-54`** E2E test. | `TestCUJ54_ModelAgnosticOrchestratorSwarmLineageAndRollout` + `100%` `hq ci pre-push`. |

### Open Questions for Sign-Off
1. **Staged PR Split (`PR A -> Phase-0 Spike -> PR B -> PR C`):** Approve shipping **PR A** immediately right after sign-off, running the `15m` **Phase-0 empirical `/swarm` + overwrite probe** before **PR B**, and staging `model: auto` parser/provenance in **PR C** (flipping `templates/config.yaml` one release later for version-skew safety)?
2. **`2 × 3` Default Policy:** Confirm adopting **Direct `orchestrator`-tier + `/boost`** now for hard bugs/research/RFCs, and running the 1-task controlled A/B (`Direct Neon + /swarm` vs. `Orchestrator + /swarm`) during Phase 0 before locking `/swarm` defaults in `swe-pulse`?
3. **Fractional Context Guard (`Non-Blocking` at `60%/75%`):** Confirm using **non-blocking nudges + automatic `hq progress save` on `Stop`** at `60% / 75%` of `EffectiveContextCeiling()` (avoiding mid-merge read deadlocks)?
