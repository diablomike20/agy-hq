# 27 — Empirical `2 × 3` Audit (`{Neon, Orchestrator} × {/boost, /swarm, /teamwork}`), Subagent Parity & Future-Model Compatibility

- **Date:** 2026-11-29 (Rev 4 — Post-Opus 5.5 Adversarial Review, Rebased onto `8676255`)
- **Task Scope:** `[Task:agy-hq] Neon Orchestrator Mode RFC` (`hq/neon-orchestrator-mode`)
- **Companion Specification:** [RFC-0032: Model-Agnostic Orchestrator Mode — `2 × 3` Workload Routing, Unified `ParseModelID`, `/swarm` Lineage, Subagent Parity & Dynamic Throttling](../design/0032-neon-orchestrator-mode.md)
- **Related Documents:** [08 — Empirical Token Telemetry Audit](08_token_observability_and_telemetry.md), [25 — Forensic Audit of Token Math & Console UX](25_console_ux_and_token_observability_audit.md), [ADR-0001 (Hybrid Option 1.5)](../decisions/0001-option-1.5-hybrid-on-antigravity.md), [RFC-0009 (Scalable Task Board)](../design/0009-task-board-redesign.md), [RFC-0012 (Token Observability)](../design/0012-token-observability.md), [RFC-0025 (Pluggable Workspaces)](../design/0025-pluggable-workspace-providers.md), [RFC-0030 (Token Calibration)](../design/0030-console-ux-token-audit.md)

---

## 1. Executive Summary

In the three weeks between `2026-11-08` and `2026-11-27`, Antigravity rolled through `gemini-3.5-flash-lite` / `3.8-flash` / `4-argon` → `4-hydrogen` / `4-carbon` → `4-neon` + `Orchestrator`, alongside three built-in multi-agent harnesses (**`/boost`**, **`/swarm`**, **`/teamwork`**). Auditing `656` Vault conversations (`3,060` turns, `308.44M` uncached / `3.19B` gross tokens), `.agents/teamwork/` (`87` folders), builtin `/swarm` skills (`native_swarm`, `swarm_monitor`, `swarm_narrator`), and an independent adversarial review by `claude-opus-5-5-high` surfaced **five grounded findings**:

1. **Why Host `Orchestrator (Neon)` Conflicts with Multi-Agent Plugins Today (`n=53` turns measured):**
   - `Orchestrator (Neon)` (`gemini-pro-orchestrator-neon`) is already an **intra-session** dual-model router alternating `gemini-pro-orchestrator-neon` planner turns with `gemini-flash-worker-agy` executor turns inside **one** transcript.
   - Stacking `/boost`, `/swarm`, or `/teamwork` on top caused three observed regressions in `tk-audit` (`2026-11-19`–`2026-11-22`): (a) **KV prefix-cache ping-pong** (`249k–309k` uncached tokens per switch once context reached `~300k`; **`69.2%` planner CHR** vs. **`91.4%–95.9%`** on direct `Gemini 4 Neon`), (b) coordinator merges executing on `flash-worker-agy` (pushing a Go 1.24 `gofmt -s` CI break in Round 2 `/swarm`), and (c) child agents inheriting `gemini-4-hydrogen-tiered-high` (`85/85` agents in Round 3 `/teamwork`).
2. **Measured vs. Projected Cells in the `2 × 3` Matrix (§2):**
   - **`Direct Neon + /boost` (`n=2` measured runs in `tk-rsi-v2`):** `3` nested subagents/boost (`DeepInvestigator` → `WorkerL0` + `ImprovementWorker`), **`486k–491k` uncached (`~$0.82`, `~7m`, `90.3%` tree CHR)**, `100%` faithful `neon-high` inheritance, `0` cron turns, `0` repo clutter. Ready as our default for hard logic bugs, deep research, and RFC critique.
   - **`Direct Neon + /swarm` (projected from Round 2's `n=6` `neon-medium` worker profile + `Neon` coordinator CHR; pending controlled 1-slice-set A/B):** `native_swarm/SKILL.md` (`L67-69`, `97`, `114`, `226-234`) explicitly forbids coordinators from picking different worker models on their own initiative—honoring **only explicit user prompt wording**. Therefore, default `/swarm` runs all members (`narrator` and `3m`-cron `monitor` included) homogeneously on the coordinator's model unless the user's own prompt requests per-role models.
   - **`Direct Neon + /teamwork` (projected from Round 3's `n=1` `85`-agent trace):** Avoids parent `flash-worker-agy` relay wakeups (`1.8M` uncached) and `Hydrogen` worker downgrade, but retains sequential single-checkout execution (`2–3h+`), `10m` internal polling crons, and `87` `.agents/teamwork/` directories—niche for unattended overnight `100+`-file sweeps only.
3. **Why `/swarm` Workers Leaked Orphan Tasks & Had `0` Journal Files (`P0-3` Discovery):**
   - All `6` Round 2 `/swarm` workers (`sw-worker-1..6`) had **`0` journal files** in `<vault>/memory/journal/` and appeared in `obs/index.json` (`Parent: ""`, `Title: "[Task:general] The following is a <SYSTEM_MESSAGE>..."`) solely via transcript discovery. Because `agy-hq` is project-scoped on this host (and `SWARM_DIR` in `native_swarm/SKILL.md:89-93` is passed **only to `narrator`**, never to authors or verifiers), `/swarm` lineage **cannot** rely on worker-side hooks or `SWARM_DIR`—it must link from **LS `SourceMetadata` + coordinator-side `PreToolUse` (`swarm{action:"add"}`) queueing + `obs/dag.go` `@<name> <brief>` prefix matching**.
4. **The Three True `deep`-Budget Leaks (`P0-5` Correction):**
   - `obs.ModelCanonicalTier` ([`obs.go:306`](../../internal/obs/obs.go)) already maps `gemini-4-neon-high` to `"standard"`, so `deep_routine`'s `routing.CanonicalTier` only affects task titles/stats, not `DailyDeepUncachedBudget`. The **three actual `deep`-cap leaks** are: (a) **7 duplicate model classifiers** matching `"pro"` before `"neon"` (billing `gemini-pro-orchestrator-neon` as `Carbon`/`deep`), (b) `deep_routine` setting `subagent_model: pro` ([`routing.go:97,170`](../../internal/routing/routing.go)), and (c) [`ls_client.go:752`](../../internal/kernel/ls_client.go) including `gemini-4-carbon-medium` in `neon-high`'s fallback ladder (stepping *up* into `deep`!).
5. **Seven Hardcoded Model Chokepoints Across `37` Packages (§4):**
   - Seven duplicate string-classifier `switch` blocks, naive hyphen-splitting pitfalls (`claude-opus-5-5-high`, `gemini-4-hydrogen-tiered-high`, `gpt-oss-120b-medium`, `gemini-pro-orchestrator-neon`), concrete template pins in `templates/config.yaml`, and hardcoded `MODEL_PLACEHOLDER_*` enums in `ls_client.go` explain why model rollouts currently cause multi-file churn.

---

## 2. Empirical & Projected `2 × 3` Matrix (`2026-11-19` – `2026-11-26`)

| Base Model × Harness | Evidence Basis (`n`, Date) | Agents | Uncached Burn | Time & CHR | Fit for `agy-hq` |
| :--- | :--- | ---: | ---: | :---: | :--- |
| **`Direct Neon` + `/boost`** | **Measured (`n=2`, Nov 25–26, `tk-rsi-v2`)** | `3` / boost | **`486k–491k`** (`~$0.82`) | `~7m` · `90.3%` CHR | **🏆 Adopt Now:** Hard bugs, race analysis, deep research, & RFC critique (`0` `deep` burn). |
| **`Direct Neon` + `/swarm`** | **Projected** *(Round 2 `n=6` `neon-medium` workers + `Neon` coord; **run 1 controlled A/B**)* | `4–8` | `~4.0M–5.5M` *(homogeneous `Neon`)* | `~28m` · `96.2%` worker CHR | **🏆 Strong Candidate (`3–10` parallel `workspace:"share"` slices)** once coordinator-side lineage & A/B land. |
| **`Direct Neon` + `/teamwork`** | **Projected** *(from Round 3 `n=1` `85`-agent trace minus `1.8M` parent relay)* | `~85` | `~21M` | `2–3h+` (serial 1-tree) | **🟡 Niche Only:** Unattended overnight `100+`-file overhauls inside an isolated `hq worktree`. |
| **`Orchestrator (Neon)` + `/boost`** | **Measured coord physics (`n=53` turns)** | `3` / boost | `+250k–309k` / switch | `69.2%` planner CHR | **❌ Avoid:** Double orchestration; busts `300k` KV cache & risks spawning off `flash-worker-agy`. |
| **`Orchestrator (Neon)` + `/swarm`** | **Measured (`n=1`, Nov 19–20, Round 2 `tk-audit`)** | `6` + coord | `3.97M` workers + coord spikes | `~28m` · `49–69%` switches | **❌ Avoid:** Coord ran on `flash-worker-agy`, pushed Go 1.24 CI break (`8d0db20`), leaked `6` orphan tasks. |
| **`Orchestrator (Neon)` + `/teamwork`** | **Measured (`n=1`, Nov 22–23, Round 3 `tk-audit`)** | `85` | **`24.6M+`** (`~$38`) | `3h10m` · `76+` cron turns | **❌ Avoid:** Downgraded all `85` agents to `hydrogen-tiered-high` + `30` parent wakeups + `87` repo folders. |
| *(Baseline)* **Solo `standard` (`Neon-Med`) or Solo `Orchestrator`** | **Measured (`n=14` `neon-medium`, Nov 20–26)** | `1` (`0` subs) | `~264k` P50/conv | **`95.9%` CHR** | **✅ Fast Path (`1–3` known files):** Lowest latency and zero subagent overhead. |

---

## 3. Native `invoke_subagent(Model=...)` vs. `hq subagent` Audit (`n=91` Post-Nov-19 Edges)

Across `91` post-`2026-11-19` `spawnEdges` joined against child `journal` `ModelName`:
- `invoke_subagent(Model="flash")` (`n=18`, including `2` from `gemini-4-neon-high` parents) resolved **`18/18` times (`100%`)** to `gemini-4-hydrogen-tiered-high`—never `Neon`.
- `invoke_subagent(Model="flash_lite")` (`n=12`) resolved **`12/12` times** to legacy `gemini-3.5-flash-lite` (whereas `hq subagent --tier=quick` runs `gemini-4-hydrogen-low`).
- `invoke_subagent(Model="inherit" | omitted)` (`n=6` on `Neon-High` parents) preserved `gemini-4-neon-high` **`6/6` times** (inheriting both family and `high` depth).
- Inside [`routing.go:208`](../../internal/routing/routing.go), `--model=flash` resolves to `gemini-4-hydrogen-high` (contradicting `--tier=standard` → `gemini-4-neon-medium`), `--model=inherit` is unhandled, and `[HQ] Front Desk` (`Hydrogen`) cannot reach `Neon` via native `invoke_subagent` at all—requiring `hq subagent --tier=standard`.

---

## 4. Seven Rollout Chokepoints & Edge-Case Grammar Audit

| Chokepoint Today | Edge Cases That Break Naive Fixes | Durable Fix in [RFC-0032](../design/0032-neon-orchestrator-mode.md) |
| :--- | :--- | :--- |
| **1. `7` Duplicate Model Classifiers** (`obs.go` ×3, `subagents_lineage.go:33`, `routing.go:91,503`, `ls_client.go:716`) | Naive `<vendor>-<gen>-<family>-<depth>` splits `claude-opus-5-5-high` into `family="5-5"` (`SameModelFamily(opus, sonnet)==true`!), `gemini-4-hydrogen-tiered-high` into `hydrogen-tiered`, `gpt-oss-120b-medium` into `gen="oss"`, and `gemini-pro-orchestrator-neon` into `neon` (enabling `inherit` on dual-model `Orchestrator`!). | Single pure **`routing.ParseModelID`** (`{Vendor, Gen, Family, Variant, Depth, Kind: standard\|composite\|opaque}`) with per-vendor grammars; `composite` (`*orchestrator*`, `*worker-agy`) & `opaque` IDs never append `-<depth>` or trigger `inherit`. |
| **2. `ResolveBuiltin` Purity (`Gate H3`)** | Reading disk inside `ResolveBuiltin` violates [`routing.go:121`](../../internal/routing/routing.go) & `Gate H3`. Open-ended prompt regex hints (`swift`, `pulse`) hijack ordinary English. | Keep `ResolveBuiltin` `100%` disk-free; add `*-<family>-<depth>` suffix matching in `matchLiveModelConfig` (failing loudly on bad explicit `--model`) and keep prompt hints closed. |
| **3. Concrete Pins in `templates/config.yaml`** | Literal `"auto"` leaks to LS via `routing.go:530,573,603` on older binaries; `yamlmini` strips comments if `hq migrate` rewrites `config.yaml`. | Normalize `"auto"` to empty (`Auto: true`) in Release `N` + stamp `# hq-template: routing v1 sha256:<hash>` (in-memory auto-equivalence, explicit `hq models adopt-auto`, zero silent `config.yaml` rewrites); switch template in Release `N+1`. |
| **4. Static `MODEL_PLACEHOLDER_*` Map ([`ls_client.go:24`](../../internal/kernel/ls_client.go))** | Offline/cold spawns fail on models added after compile time; RMW catalog state would require a new `store` lock rank (`Gate H5-C`). | Pure snapshot-only `private/runtime/models_catalog.json` (`store.WriteAtomic`, honoring `LSEnvIsolationReason`, never written inside `15s` hooks); compute `7d` CHR on demand from `obs`. |
| **5. `obs -> kernel -> routing` Import Cycle** | Placing budget-file reads inside `internal/routing` creates a Go import cycle. | Pure `routing.StepDown(res, dailyPct, deepPct)` called from `internal/kernel/spawn.go` using `SyncDailyBudgetCircuitBreaker` metrics. |
| **6. `reOrchestratorTask` Regex & Fixed Watermarks** | Matching `orchestrat\w*` ahead of `reDeepTask` misroutes `"Phase 1 RFC: Orchestrator Mode"` out of `deep`! Fixed `380k` caps deadlock merges and assume `512k`. | Make `--orchestrator` explicit-flag only + narrow Phase-2 negative guard on `reDeepTask`; express non-blocking watermarks as **`40% / 60% / 75%` of `EffectiveContextCeiling()`**. |
| **7. Monolith LOC Ceilings (`Gate H5-F` on `8676255`)** | `hooks.go` is `405/415` (`10` LOC!), `workspace_lifecycle.go` `1,056/1,075` (`19` LOC), `cmd/hq/main.go` `577/615` (`38` LOC), `kernel.go` `1,949/2,015` (`66` LOC). | Put new code in `internal/routing/model_id.go`, `internal/kernel/orchestrator.go`, `internal/hooks/orchestrator_hooks.go`, and `cmd/hq/models_cli.go`. |

---

## 5. Phase-0 Empirical Probes Required Before Phase 2B (`/swarm` & Overwrite)

Before implementing `PreToolUse` `invoke_subagent` `Model` overwrites and `/swarm` lineage (PR B), run four `5`-minute empirical checks on the live host:
1. Inspect `GetCascadeTrajectory` metadata on historical `/swarm` worker UUIDs (`SourceMetadata.Tool.ConversationID` presence).
2. Run a 2-worker `/swarm` (`workspace:"share"`) in `agy-hq` to observe whether `SessionStart`/`Stop` hooks fire and whether `swarm{action:"add", model:"..."}` accepts raw `modelId` slugs vs. display labels.
3. Verify whether Antigravity's `PreToolUse` `overwrite` on `invoke_subagent` merges or replaces `Args` and actually changes child `SessionStart` `payload.ModelName`.
4. Run one controlled A/B (`Direct Neon-High + /swarm` vs. `Orchestrator (Neon) + /swarm` on an identical 3-slice task) to replace the projected `Direct Neon + /swarm` cell with ground-truth telemetry.
