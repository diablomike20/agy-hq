# 27 — Empirical `2 × 3` Audit (`{Neon, Orchestrator} × {/boost, /swarm, /teamwork}`), Subagent Parity & Future-Model Compatibility

- **Date:** 2026-11-29 (Rev 5 — Post-Opus 5.5 Review & `/grill-me` Alignment)
- **Task Scope:** `[Task:agy-hq] Neon Orchestrator Mode RFC` (`hq/neon-orchestrator-mode`)
- **Companion Specification:** [RFC-0032: Model-Agnostic Orchestrator Mode — `2 × 3` Workload Routing, Unified `ParseModelID`, `/swarm` Lineage, Subagent Parity & Dynamic Throttling](../design/0032-neon-orchestrator-mode.md)
- **Related Documents:** [08 — Empirical Token Telemetry Audit](08_token_observability_and_telemetry.md), [25 — Forensic Audit of Token Math & Console UX](25_console_ux_and_token_observability_audit.md), [ADR-0001 (Hybrid Option 1.5)](../decisions/0001-option-1.5-hybrid-on-antigravity.md), [RFC-0009 (Scalable Task Board)](../design/0009-task-board-redesign.md), [RFC-0012 (Token Observability)](../design/0012-token-observability.md), [RFC-0025 (Pluggable Workspaces)](../design/0025-pluggable-workspace-providers.md), [RFC-0030 (Token Calibration)](../design/0030-console-ux-token-audit.md)

---

## 1. Executive Summary

In the three weeks between `2026-11-08` and `2026-11-27`, Antigravity rolled through `gemini-3.5-flash-lite` / `3.8-flash` / `4-argon` → `4-hydrogen` / `4-carbon` → `4-neon` + `Orchestrator`, alongside three built-in multi-agent harnesses (**`/boost`**, **`/swarm`**, **`/teamwork`**). Auditing `656` Vault conversations (`3,060` turns, `308.44M` uncached / `3.19B` gross tokens), `.agents/teamwork/` (`87` folders), builtin `/swarm` skills (`native_swarm`, `swarm_monitor`, `swarm_narrator`), an adversarial review by `claude-opus-5-5-high`, and `/grill-me` design alignment established **five core findings**:

1. **Why Host `Orchestrator (Neon)` Conflicts with Multi-Agent Plugins Today (`n=53` turns measured):**
   - `Orchestrator (Neon)` (`gemini-pro-orchestrator-neon`) is already an **intra-session** dual-model router alternating `gemini-pro-orchestrator-neon` planner turns with `gemini-flash-worker-agy` executor turns inside **one** transcript.
   - Stacking `/boost`, `/swarm`, or `/teamwork` on top caused: (a) **KV prefix-cache ping-pong** (`249k–309k` uncached tokens per switch once context reached `~300k`; **`69.2%` planner CHR** vs. **`91.4%–95.9%`** on direct `Gemini 4 Neon`), (b) coordinator merges executing on `flash-worker-agy` (pushing a Go 1.24 `gofmt -s` CI break in Round 2 `/swarm`), and (c) child agents inheriting `gemini-4-hydrogen-tiered-high` (`85/85` agents in Round 3 `/teamwork`).
   - Giving `orchestrator` its own independently pinnable routing tier (defaulting to `gemini-4-neon-high` today) lets us switch coordinators onto a future upstream `Orchestrator` model in one command (`hq models pin orchestrator ...`) if KV-cache sharing improves later, without affecting solo `heavy` coding tasks.
2. **Context-Split `2 × 3` Workflow Fit (§2):**
   - **`Direct Neon + /boost` (`n=2` measured runs in `tk-rsi-v2`):** `3` nested subagents/boost (`DeepInvestigator` → `WorkerL0` + `ImprovementWorker`), **`486k–491k` uncached (`~$0.82`, `~7m`, `90.3%` tree CHR)**, `100%` faithful `neon-high` inheritance, `0` cron turns, `0` `deep` burn. First-choice interactive tool for hard logic bugs, deep research, and RFC critique.
   - **`Direct Neon + /swarm` (projected from Round 2's `n=6` `neon-medium` worker profile + `Neon` coordinator CHR):** `native_swarm/SKILL.md` (`L67-69`, `97`, `114`, `226-234`) runs all members homogeneously on the coordinator's model unless the user's own prompt requests per-role models. Running zero-friction homogeneous `/swarm <goal>` on `Direct Neon` avoids copy-paste prompt boilerplate while spending `$0` of `deep` (`Carbon`) quota.
   - **Headless 3-Wave `hq subagent` (`swe-pulse`):** Covers unattended / `[HQ] Front Desk`-spawned multi-file builds where no human invokes UI slash commands.
3. **Why `/swarm` Workers Leaked Orphan Tasks & Had `0` Journal Files (`P0-3` Discovery):**
   - All `6` Round 2 `/swarm` workers (`sw-worker-1..6`) had **`0` journal files** in `<vault>/memory/journal/` and appeared in `obs/index.json` (`Parent: ""`, `Title: "[Task:general] The following is a <SYSTEM_MESSAGE>..."`) solely via transcript discovery, while `SWARM_DIR` in `native_swarm/SKILL.md:89-93` is passed **only to `narrator`**. `/swarm` lineage must therefore link from **LS `SourceMetadata` + coordinator-side `PreToolUse` (`swarm{action:"add"}`) queueing + `obs/dag.go` `@<name> <brief>` prefix matching**.
4. **Root Cause of `invoke_subagent(Model="flash")` Downgrades (`n=91` Edges):**
   - `invoke_subagent(Model="flash")` resolved **`18/18` times** to `gemini-4-hydrogen-tiered-high` because `.agents/plugins/agy-hq/rules/AGENTS.md` (`L43`) explicitly equated `standard` and `heavy` (`Neon`) with `flash`! Fixing `AGENTS.md` (`Model="inherit"` for same-family subagents, `flash`/`flash_lite` for `Hydrogen`, `hq subagent --tier=...` for cross-family spawns) eliminates the downgrade cleanly with zero hidden `PreToolUse` `Model` mutation.
5. **True `deep`-Budget Leaks & Rollout Chokepoints (§4):**
   - `obs.ModelCanonicalTier` already maps `gemini-4-neon-high` to `"standard"`. The real leaks and rollout chokepoints are: (a) **`7` duplicate string switches** matching `"pro"` before `"neon"` (`gemini-pro-orchestrator-neon` billed as `Carbon`/`deep`), (b) `gemini-4-carbon-medium` inside `neon-high`'s fallback ladder in `ls_client.go:752`, (c) concrete `gemini-4-*` pins stamped uncommented into `config.yaml` on `hq init` (unlike `approvals.rules`), and (d) static `MODEL_PLACEHOLDER_*` maps in `ls_client.go`.

---

## 2. Empirical & Projected `2 × 3` Matrix (`2026-11-19` – `2026-11-26`)

| Base Model × Harness | Evidence Basis (`n`, Date) | Agents | Uncached Burn | Time & CHR | Approved Role in `agy-hq` |
| :--- | :--- | ---: | ---: | :---: | :--- |
| **`Direct Neon` + `/boost`** | **Measured (`n=2`, Nov 25–26, `tk-rsi-v2`)** | `3` / boost | **`486k–491k`** (`~$0.82`) | `~7m` · `90.3%` CHR | **🏆 Interactive Default (`1–3` files / bugs / RFCs):** Fast, `0` `deep` burn. |
| **`Direct Neon` + `/swarm`** | **Projected** *(Round 2 `n=6` `neon-medium` workers + `Neon` coord)* | `4–8` | `~4.0M–5.5M` *(homogeneous `Neon`)* | `~28m` · `96.2%` worker CHR | **🏆 Interactive Default (`3–10` parallel `workspace:"share"` slices):** Zero-friction `/swarm <goal>`. |
| **`Direct Neon` + `/teamwork`** | **Projected** *(from Round 3 `n=1` `85`-agent trace minus `1.8M` relay)* | `~85` | `~21M` | `2–3h+` (serial 1-tree) | **🟡 Niche Only:** Unattended overnight `100+`-file sweeps inside an `hq worktree`. |
| **`Orchestrator (Neon)` + `/boost`** | **Measured coord physics (`n=53` turns)** | `3` / boost | `+250k–309k` / switch | `69.2%` planner CHR | **❌ Avoid by Default:** Double orchestration; busts `300k` KV cache. |
| **`Orchestrator (Neon)` + `/swarm`** | **Measured (`n=1`, Nov 19–20, Round 2 `tk-audit`)** | `6` + coord | `3.97M` workers + coord spikes | `~28m` · `49–69%` switches | **❌ Avoid by Default:** Coord ran on `flash-worker-agy`, pushed Go 1.24 CI break (`8d0db20`). |
| **`Orchestrator (Neon)` + `/teamwork`** | **Measured (`n=1`, Nov 22–23, Round 3 `tk-audit`)** | `85` | **`24.6M+`** (`~$38`) | `3h10m` · `76+` cron turns | **❌ Avoid by Default:** Downgraded `85/85` agents to `hydrogen-tiered-high` + `87` repo folders. |
| *(Unattended CLI)* **3-Wave `hq subagent`** | **Deterministic `hq` worktree waves** | `3–6` | Per-slice `standard` | Parallel worktrees | **✅ Unattended / Front-Desk Default:** Full hook coverage & per-worker model routing. |
| *(Solo Baseline)* **Solo `standard` (`Neon-Med`)** | **Measured (`n=14`, Nov 20–26)** | `1` (`0` subs) | `~264k` P50/conv | **`95.9%` CHR** | **✅ Fast Path (`1–3` known files):** Lowest latency and zero subagent overhead. |

---

## 3. Native `invoke_subagent(Model=...)` vs. `hq subagent` Audit (`n=91` Post-Nov-19 Edges)

- `invoke_subagent(Model="flash")` (`n=18`) resolved **`18/18` times (`100%`)** to `gemini-4-hydrogen-tiered-high`—never `Neon`.
- `invoke_subagent(Model="flash_lite")` (`n=12`) resolved **`12/12` times** to legacy `gemini-3.5-flash-lite` (vs. `hq subagent --tier=quick` → `gemini-4-hydrogen-low`).
- `invoke_subagent(Model="inherit" | omitted)` (`n=6` on `Neon-High` parents) preserved `gemini-4-neon-high` **`6/6` times**.
- `[HQ] Front Desk` (`Hydrogen`) cannot reach `Neon` via native `invoke_subagent`, making `hq subagent --tier=standard` mandatory for cross-family Front Desk coding delegation.

---

## 4. Seven Rollout Chokepoints & Simplified Resolutions

| Chokepoint Today | Pitfall Avoided | Resolution in [RFC-0032](../design/0032-neon-orchestrator-mode.md) |
| :--- | :--- | :--- |
| **1. `7` Duplicate Model Classifiers** (`obs.go` ×3, `subagents_lineage.go:33`, `routing.go:91,503`, `ls_client.go:716`) | Naive hyphen splitting breaks `claude-opus-5-5-high`, `gemini-4-hydrogen-tiered-high`, `gpt-oss-120b-medium`, and `gemini-pro-orchestrator-neon`. | Single pure per-vendor **`routing.ParseModelID`** (`Kind: standard \| composite \| opaque`); drop `carbon-medium` from `neon` fallback ladder. |
| **2. `ResolveBuiltin` Purity (`Gate H3`)** | Disk I/O inside `ResolveBuiltin` breaks `Gate H3` / `CUJ-4`. | Keep `ResolveBuiltin` `100%` disk-free; add Day-0 `*-<family>-<depth>` suffix matching in `matchLiveModelConfig`. |
| **3. Concrete Pins in `templates/config.yaml`** | `model: auto` + `# sha256` template hashes add version-skew and parser complexity. | Comment out built-in `routing` defaults in `templates/config.yaml` (matching `approvals.rules`) + comment-preserving `hq models [list \| pin \| unpin]`. |
| **4. Static `MODEL_PLACEHOLDER_*` Map (`ls_client.go:24`)** | RMW catalog state would require a new `store` lock rank (`Gate H5-C`). | Snapshot-only `private/runtime/models_catalog.json` (`store.WriteAtomic`, honoring `LSEnvIsolationReason`, never written in hooks). |
| **5. `obs -> kernel -> routing` Import Cycle** | Reading `budget.json` in `internal/routing` creates a Go package cycle. | Pure `routing.StepDown(res, dailyPct, deepPct)` called from `internal/kernel/spawn.go`. |
| **6. `reOrchestratorTask` & Fixed `120k` Nudge** | Prompt regex `orchestrat\w*` hijacks `"Phase 1 RFC: Orchestrator Mode"` out of `deep`; `120k` is `23%` of `512k`. | Explicit `--orchestrator` tier/flag + narrow Phase-2 guard on `reDeepTask`; `60%` (`EffectiveContextCeiling()`) nudge + auto `Stop`-hook `hq progress` snapshot. |
| **7. Monolith LOC Ceilings (`Gate H5-F`)** | `hooks.go` (`405/415`), `workspace_lifecycle.go` (`1,056/1,075`), `cmd/hq/main.go` (`577/615`), `kernel.go` (`1,949/2,015`). | Place new logic in `model_id.go`, `orchestrator.go`, `orchestrator_hooks.go`, and `models_cli.go`. |
