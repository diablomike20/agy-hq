package doctor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/channels"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/gchat"
	"github.com/zjshen14/agy-hq/internal/githooks"
	"github.com/zjshen14/agy-hq/internal/hostpaths"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/monitors"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/plugin"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/sandbox"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

// CheckResult represents a single diagnostic check in `hq doctor`.
type CheckResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // PASS, WARN, FAIL
	Detail string `json:"detail"`
}

// RunWithObs executes all doctor checks, reusing a precomputed DashboardSummary when non-nil
// so callers like the Web UI and Markdown Console do not evaluate the observability index twice.
func RunWithObs(vaultDir string, precomputedObs *obs.DashboardSummary) []CheckResult {
	var results []CheckResult

	// 0. Check Go Toolchain & Runtime
	if goPath, gErr := exec.LookPath("go"); gErr == nil && goPath != "" {
		results = append(results, CheckResult{
			Name:   "Go Toolchain",
			Status: "PASS",
			Detail: fmt.Sprintf("%s (%s)", runtime.Version(), goPath),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "Go Toolchain",
			Status: "WARN",
			Detail: fmt.Sprintf("compiled with %s, but 'go' binary not found on PATH (needed for './bin/hq upgrade' and CI)", runtime.Version()),
		})
	}

	// 1. Check Antigravity permission preset in <ConfigDir>/config.json
	roots := hostpaths.Resolve(vaultDir)
	home := roots.HomeDir
	cfgPath := filepath.Join(roots.ConfigDir, "config.json")
	if data, err := os.ReadFile(cfgPath); err == nil {
		var rootCfg map[string]interface{}
		if json.Unmarshal(data, &rootCfg) == nil {
			cfg, _ := rootCfg["userSettings"].(map[string]interface{})
			if cfg == nil {
				cfg = rootCfg
			}
			preset, _ := cfg["permissionPreset"].(string)
			if strings.Contains(strings.ToUpper(preset), "TURBO") {
				results = append(results, CheckResult{
					Name:   "Antigravity Sandbox Preset",
					Status: "WARN",
					Detail: fmt.Sprintf("permissionPreset is %q (Seatbelt sandbox off). Switch to Default or Auto before running untrusted background automations.", preset),
				})
			} else {
				results = append(results, CheckResult{
					Name:   "Antigravity Sandbox Preset",
					Status: "PASS",
					Detail: fmt.Sprintf("permissionPreset is %q", preset),
				})
			}
			rc, _ := cfg["remoteControlEnabled"].(bool)
			if rc {
				results = append(results, CheckResult{
					Name:   "Antigravity Remote Control",
					Status: "PASS",
					Detail: "remoteControlEnabled is true in config.json",
				})
			} else {
				results = append(results, CheckResult{
					Name:   "Antigravity Remote Control",
					Status: "WARN",
					Detail: "remoteControlEnabled is false; enable it with `agy remote-control start`",
				})
			}
		}
	} else {
		results = append(results, CheckResult{
			Name:   "Antigravity Config",
			Status: "WARN",
			Detail: fmt.Sprintf("Could not read %s", cfgPath),
		})
	}

	// 2. Check agy and agentapi CLIs
	for _, bin := range []string{"agy", "agentapi"} {
		path, err := exec.LookPath(bin)
		if err != nil {
			for _, candidate := range []string{
				filepath.Join(home, ".local", "bin", bin),
				filepath.Join(roots.AppDataDir, "bin", bin),
			} {
				if st, sErr := os.Stat(candidate); sErr == nil && !st.IsDir() {
					path = candidate
					err = nil
					break
				}
			}
		}
		if err == nil && path != "" {
			results = append(results, CheckResult{
				Name:   bin + " CLI",
				Status: "PASS",
				Detail: path,
			})
		} else {
			results = append(results, CheckResult{
				Name:   bin + " CLI",
				Status: "WARN",
				Detail: bin + " not found on PATH",
			})
		}
	}

	// 3. Check local/ Vault initialization & git repo isolation
	if _, err := os.Stat(filepath.Join(vaultDir, "USER.md")); err == nil {
		results = append(results, CheckResult{
			Name:   "Private Vault (local/)",
			Status: "PASS",
			Detail: fmt.Sprintf("Initialized at %s", vaultDir),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "Private Vault (local/)",
			Status: "WARN",
			Detail: "Not initialized yet; run `./bin/hq init`",
		})
	}

	// 4. Check Front Desk Intake Lease & Console Artifact
	kernel.ReconcileFrontDeskFromTranscript(vaultDir, "")
	fd, hasFD := kernel.GetFrontDesk(vaultDir)
	if hasFD && fd.ConversationID != "" {
		results = append(results, CheckResult{
			Name:   "Front Desk Intake Lease",
			Status: "PASS",
			Detail: fmt.Sprintf("Claimed by %s", fd.ConversationID),
		})
		artDir := strings.TrimSpace(fd.ArtifactDir)
		if artDir != "" {
			artPath := filepath.Join(artDir, "hq_console.md")
			metaPath := filepath.Join(artDir, "hq_console.md.metadata.json")
			livePath := filepath.Join(artDir, "hq_console_live.html")
			liveMeta := filepath.Join(artDir, "hq_console_live.html.metadata.json")
			_, errArt := os.Stat(artPath)
			_, errMeta := os.Stat(metaPath)
			_, errLive := os.Stat(livePath)
			_, errLiveMeta := os.Stat(liveMeta)
			if errArt == nil && errMeta == nil && errLive == nil && errLiveMeta == nil {
				results = append(results, CheckResult{
					Name:   "Front Desk Console Artifact",
					Status: "PASS",
					Detail: fmt.Sprintf("Synced hq_console.md & hq_console_live.html at %s (mdPinned=%v, livePinned=%v)", artDir, fd.ConsolePinned, fd.LiveConsolePinned),
				})
			} else {
				results = append(results, CheckResult{
					Name:   "Front Desk Console Artifact",
					Status: "WARN",
					Detail: fmt.Sprintf("Missing console artifact(s) in %s; run './bin/hq console'", artDir),
				})
			}
		}
	} else if convID := vault.ResolveConversationID(); convID != "" {
		if !kernel.IsSubagentConversation(vaultDir, convID) {
			results = append(results, CheckResult{
				Name:   "Front Desk Intake Lease",
				Status: "WARN",
				Detail: fmt.Sprintf("Vacant while in active conversation %s; run './bin/hq claim-desk --conv=%s'", convID, convID),
			})
		} else {
			results = append(results, CheckResult{
				Name:   "Front Desk Intake Lease",
				Status: "PASS",
				Detail: "Vacant (subagent active; will auto-claim on Turn 1 of next Front Desk conversation)",
			})
		}
	} else {
		results = append(results, CheckResult{
			Name:   "Front Desk Intake Lease",
			Status: "PASS",
			Detail: "Vacant (will auto-claim on Turn 1 of next Antigravity conversation)",
		})
	}

	// 5. Check Scheduled Triggers & Daemon Heartbeat
	dInfo := kernel.GetDaemonInfo(vaultDir)
	armed, unarmed := kernel.GetUnarmedTriggers(vaultDir)
	totalTriggers := len(armed) + len(unarmed)
	adHocNote := ""
	if hasFD && len(fd.AdHocCrons) > 0 {
		adHocNote = fmt.Sprintf(", %d ad-hoc conversation cron(s) in Front Desk", len(fd.AdHocCrons))
	}
	if dInfo.SupervisorWarning != "" {
		results = append(results, CheckResult{
			Name:   "Scheduled Triggers & Heartbeat",
			Status: "WARN",
			Detail: fmt.Sprintf("Supervisor degraded (%s); run 'hq daemon install && systemctl --user restart agy-hq.service'", dInfo.SupervisorWarning),
		})
	} else if dInfo.Running {
		supNote := ""
		if dInfo.ServiceInstalled && dInfo.ServiceActiveState != "" {
			supNote = fmt.Sprintf(", supervisor=%s/%s, restarts=%d", dInfo.ServiceActiveState, dInfo.ServiceSubState, dInfo.ServiceRestarts)
		}
		results = append(results, CheckResult{
			Name:   "Scheduled Triggers & Heartbeat",
			Status: "PASS",
			Detail: fmt.Sprintf("Running (daemon PID %d%s, %d schedules declared, %d/%d active in daemon%s)", dInfo.PID, supNote, dInfo.SchedulesCount, len(armed), totalTriggers, adHocNote),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "Scheduled Triggers & Heartbeat",
			Status: "WARN",
			Detail: fmt.Sprintf("%d schedules declared in triggers.yaml, but background daemon is inactive; run './bin/hq daemon install' or './bin/hq daemon' (%d/%d armed in Front Desk%s)", dInfo.SchedulesCount, len(armed), totalTriggers, adHocNote),
		})
	}

	// 6. Check Task Board & Quota Integrity
	tasks, _ := kernel.ListTasks(vaultDir)
	corruptedTitles := 0
	for _, t := range tasks {
		if strings.Contains(t.Title, "\n") || strings.Contains(t.Title, "|") {
			corruptedTitles++
		}
	}
	quota := kernel.LoadQuota(vaultDir)
	if corruptedTitles > 0 {
		results = append(results, CheckResult{
			Name:   "Task Board & Quota Integrity",
			Status: "WARN",
			Detail: fmt.Sprintf("%d task(s) have unsanitized multi-line titles; run './bin/hq migrate'", corruptedTitles),
		})
	} else if quota.CircuitOpen {
		results = append(results, CheckResult{
			Name:   "Task Board & Quota Integrity",
			Status: "WARN",
			Detail: fmt.Sprintf("%d tasks tracked; quota circuit open (%s)", len(tasks), quota.CircuitReason),
		})
	} else {
		interNote := ""
		if quota.InteractiveSpawnsToday > 0 {
			interNote = fmt.Sprintf(" (+%d interactive)", quota.InteractiveSpawnsToday)
		}
		results = append(results, CheckResult{
			Name:   "Task Board & Quota Integrity",
			Status: "PASS",
			Detail: fmt.Sprintf("%d tasks tracked, daily auto spawns %d/%d%s", len(tasks), quota.EffectiveAutoSpawns(), quota.MaxDailySpawns, interNote),
		})
	}

	// 7. Check Memory Roadmap Index Budget & Knowledge Wiki (RFC-0024 Dual Caps)
	if rep, err := vault.AuditMemory(vaultDir, nil); err == nil {
		if rep.MemoryLines > 0 {
			if rep.OverBudget {
				results = append(results, CheckResult{
					Name:   "Memory Roadmap Budget",
					Status: "WARN",
					Detail: fmt.Sprintf("MEMORY.md is %d/%d lines, %d/%d bytes (~%d tokens); keep Active Priorities concise and distill details into local/memory/topics/", rep.MemoryLines, rep.MemoryMaxLines, rep.MemoryBytes, rep.MemoryMaxBytes, rep.EstimatedTokens),
				})
			} else {
				results = append(results, CheckResult{
					Name:   "Memory Roadmap Budget",
					Status: "PASS",
					Detail: fmt.Sprintf("MEMORY.md %d/%d lines, %d/%d bytes (~%d tokens), %d topic page(s), %d active fact(s)", rep.MemoryLines, rep.MemoryMaxLines, rep.MemoryBytes, rep.MemoryMaxBytes, rep.EstimatedTokens, len(rep.Topics), rep.ActiveFactCount),
				})
			}
		}
		if rep.UserBytes > rep.UserMaxBytes {
			results = append(results, CheckResult{
				Name:   "USER.md Size Advisory",
				Status: "WARN",
				Detail: fmt.Sprintf("USER.md is %d bytes (advisory <= %d bytes); trim verbose rules to keep SessionStart lean", rep.UserBytes, rep.UserMaxBytes),
			})
		}
		if len(rep.DuplicatePlaybookOwners) > 0 || len(rep.BrokenTopicLinks) > 0 || len(rep.InvalidTopicHeaders) > 0 {
			results = append(results, CheckResult{
				Name:   "Knowledge Wiki Integrity",
				Status: "WARN",
				Detail: fmt.Sprintf("duplicatePlaybookOwners=%d brokenLinks=%d invalidHeaders=%d (run 'hq memory status')", len(rep.DuplicatePlaybookOwners), len(rep.BrokenTopicLinks), len(rep.InvalidTopicHeaders)),
			})
		}
	}

	// 8. Check Google Chat Integration (if configured)
	if gchatReg, err := gchat.LoadRegistry(vaultDir); err == nil && len(gchatReg.Accounts) > 0 {
		defCfg, ok := gchatReg.Accounts[gchatReg.DefaultAccount]
		if !ok {
			for _, c := range gchatReg.Accounts {
				defCfg = c
				break
			}
		}
		detail := fmt.Sprintf("%d account(s) configured (default=%s [%s], transport=%s)", len(gchatReg.Accounts), defCfg.Alias, defCfg.Email, defCfg.Transport)
		if defCfg.Transport == "cdp" {
			if cdpOK, cdpDetail := gchat.CheckCDPEndpoint(defCfg.CDPEndpoint); cdpOK {
				detail += " · " + cdpDetail
			} else {
				detail += fmt.Sprintf(" · CDP standby (fallback=gmail-bridge:%s)", defCfg.GmailFallbackAlias)
			}
		}
		gchatStatus := "PASS"
		var degraded []string
		for alias, acct := range gchatReg.Accounts {
			if !acct.Enabled {
				continue
			}
			wm := connector.LoadAccountWatermark(vaultDir, "gchat", alias)
			if wm.ConsecutiveFailures > 0 {
				degraded = append(degraded, fmt.Sprintf("%s(%d failures: %s)", alias, wm.ConsecutiveFailures, wm.LastError))
			}
		}
		if len(degraded) > 0 {
			sort.Strings(degraded)
			gchatStatus = "WARN"
			detail += " · precheck degraded: " + strings.Join(degraded, "; ")
		}
		results = append(results, CheckResult{
			Name:   "Google Chat Integration",
			Status: gchatStatus,
			Detail: detail,
		})
	}

	// 9. Check Local CI & Git Hook Guards (.git/hooks/pre-commit & pre-push) when inside agy-hq repo
	rootDir, rootErr := vault.ResolveRoot()
	if rootErr == nil && vault.IsAgyHQRepo(rootDir) {
		if _, sErr := os.Stat(filepath.Join(rootDir, ".git")); sErr == nil {
			if hooksOK, hooksDetail := githooks.CheckInstalled(rootDir); hooksOK {
				results = append(results, CheckResult{
					Name:   "CI & Git Hook Guards",
					Status: "PASS",
					Detail: hooksDetail,
				})
			} else {
				results = append(results, CheckResult{
					Name:   "CI & Git Hook Guards",
					Status: "WARN",
					Detail: hooksDetail,
				})
			}
		}
	}

	// 10. Check Token Budget & Front Desk Context Health (RFC-0012)
	var obsSum obs.DashboardSummary
	if precomputedObs != nil {
		obsSum = *precomputedObs
	} else {
		obsSum = obs.BuildDashboardSummary(vaultDir, time.Time{})
	}
	todayUncachedStr := obs.FormatTokensCompact(obsSum.TodayUncachedTokens)
	dailyBudgetStr := obs.FormatTokensCompact(obsSum.Budget.DailyUncachedBudget)
	fdCtxStr := obs.FormatTokensCompact(obsSum.FrontDeskContextTokens)
	if obsSum.FrontDeskCompactedPending {
		fdCtxStr = "compacted (pending next turn)"
	}
	chrPct := obsSum.TodayCacheHitRatio * 100.0
	ceilStr := obs.FormatTokensCompact(obsSum.Budget.EffectiveContextCeiling())
	var tokStatus, tokDetail string
	switch {
	case obsSum.Budget.TokenCircuitDisabled:
		tokStatus = "PASS"
		if obsSum.FrontDeskContextStatus == "CRITICAL" || obsSum.FrontDeskContextStatus == "WARN" {
			tokStatus = "WARN"
		}
		tokDetail = fmt.Sprintf("Today uncached %s (budget circuit disabled), CHR %.1f%% (~$%.2f), Front Desk context %s / %s (%s)",
			todayUncachedStr, chrPct, obsSum.TodayEstCostUSD, fdCtxStr, ceilStr, obsSum.FrontDeskContextStatus)
	case obsSum.FrontDeskContextStatus == "CRITICAL" || obsSum.DailyBudgetPct >= 100 || obsSum.DeepBudgetPct >= 100:
		tokStatus = "WARN"
		tokDetail = fmt.Sprintf("Today uncached %s / %s (%.1f%%, ~$%.2f), Front Desk context %s / %s (%s); run 'hq obs anomalies' or '/compact'",
			todayUncachedStr, dailyBudgetStr, obsSum.DailyBudgetPct, obsSum.TodayEstCostUSD, fdCtxStr, ceilStr, obsSum.FrontDeskContextStatus)
	default:
		tokStatus = "PASS"
		if obsSum.FrontDeskContextStatus == "WARN" || obsSum.DailyBudgetPct >= 80 || obsSum.DeepBudgetPct >= 80 {
			tokStatus = "WARN"
		}
		tokDetail = fmt.Sprintf("Today uncached %s / %s (%.1f%%, ~$%.2f), CHR %.1f%%, Front Desk context %s / %s (%s)",
			todayUncachedStr, dailyBudgetStr, obsSum.DailyBudgetPct, obsSum.TodayEstCostUSD, chrPct, fdCtxStr, ceilStr, obsSum.FrontDeskContextStatus)
	}
	results = append(results, CheckResult{
		Name:   "Token Budget & Context Health",
		Status: tokStatus,
		Detail: tokDetail,
	})

	// 11. Check Plugin & Binary Sync (RFC-0015 — project-scoped by default, --global opt-in)
	if pSt, pErr := plugin.StatusWithOptions(vaultDir, rootDir, plugin.StatusOptions{
		SkipBinaryHash: true,
		DaemonInfo:     &dInfo,
	}); pErr == nil && pSt != nil {
		switch {
		case pSt.DaemonSkewed:
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "WARN",
				Detail: fmt.Sprintf("Live daemon version (%s / %s) is skewed vs hq binary (v%s / %s); run 'hq plugin install' or 'hq upgrade'",
					pSt.DaemonVersion, pSt.DaemonCommit, pSt.EngineVersion, pSt.EngineCommit),
			})
		case pSt.LegacySidecarFound:
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "WARN",
				Detail: fmt.Sprintf("Legacy standalone sidecar copy detected at %s; run 'hq plugin install' to tidy up",
					pSt.LegacySidecarDir),
			})
		case pSt.GlobalPluginInstalled && pSt.WorkspacePluginFound && (!pSt.BundleInSync || !pSt.VersionInSync):
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "WARN",
				Detail: fmt.Sprintf("Global plugin (%s, v%s) has drifted from workspace source (v%s); run 'hq plugin install --global' or 'hq plugin install' to scope to project",
					pSt.GlobalPluginDir, pSt.GlobalPluginVersion, pSt.EngineVersion),
			})
		case pSt.SharedPluginInstalled && pSt.WorkspacePluginFound && (!pSt.BundleInSync || !pSt.VersionInSync):
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "WARN",
				Detail: fmt.Sprintf("Shared plugin bundle (%s, v%s) has drifted from workspace source (v%s); run 'hq plugin install'",
					pSt.SharedPluginDir, pSt.SharedPluginVersion, pSt.EngineVersion),
			})
		case (pSt.GlobalPluginInstalled || pSt.SharedPluginInstalled) && !pSt.GlobalBinaryInstalled:
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "WARN",
				Detail: fmt.Sprintf("Plugin bundle staged, but %s is missing; run 'hq plugin install'",
					pSt.GlobalBinaryPath),
			})
		case (pSt.GlobalPluginInstalled || pSt.SharedPluginInstalled) && !pSt.BinDirOnPath:
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "WARN",
				Detail: fmt.Sprintf("hq v%s installed (%s), but %s is not in PATH (hooks auto-add ~/.local/bin, add it to shell rc for interactive CLI)",
					pSt.EngineVersion, pSt.Scope, filepath.Dir(pSt.GlobalBinaryPath)),
			})
		case pSt.GlobalPluginInstalled:
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "PASS",
				Detail: fmt.Sprintf("Global scope active at %s (v%s · vaultSource=%s; run 'hq plugin install' without --global to scope strictly to project)",
					pSt.GlobalPluginDir, pSt.GlobalPluginVersion, pSt.VaultResolutionSource),
			})
		case pSt.SharedPluginInstalled:
			sidecarSuffix := ""
			if pSt.ConsoleSidecarInstalled {
				sidecarSuffix = " · consoleSidecar=installed"
			}
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "PASS",
				Detail: fmt.Sprintf("Project-scoped mode active (v%s · binary=%s · vaultSource=%s%s; zero global leakage to unrelated projects)",
					pSt.SharedPluginVersion, pSt.GlobalBinaryPath, pSt.VaultResolutionSource, sidecarSuffix),
			})
		default:
			results = append(results, CheckResult{
				Name:   "Plugin & Binary Sync",
				Status: "PASS",
				Detail: fmt.Sprintf("Workspace mode (v%s · vaultSource=%s; run 'hq plugin install' to install ~/.local/bin/hq in project scope)",
					pSt.EngineVersion, pSt.VaultResolutionSource),
			})
		}
	}

	// 12. Check Sidebar Archive Sync Queue (RFC-0016)
	sq := kernel.InspectSidebarSyncQueue(vaultDir)
	if sq.HighAttemptCount > 0 || sq.PendingCount >= 10 {
		results = append(results, CheckResult{
			Name:   "Sidebar Archive Sync Queue",
			Status: "WARN",
			Detail: fmt.Sprintf("%d pending (%d with >=5 retries, oldest=%s); run 'hq tasks sync-sidebar' inside Antigravity",
				sq.PendingCount, sq.HighAttemptCount, sq.OldestEnqueuedAt),
		})
	} else if sq.PendingCount > 0 {
		results = append(results, CheckResult{
			Name:   "Sidebar Archive Sync Queue",
			Status: "PASS",
			Detail: fmt.Sprintf("%d queued transition(s) awaiting next Antigravity LanguageServer sync", sq.PendingCount),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "Sidebar Archive Sync Queue",
			Status: "PASS",
			Detail: "0 pending retries (in sync)",
		})
	}

	// 13. Check Event Inbox & Gatekeeper Precheck Health (RFC-0018)
	evStats := events.GetSummaryStats(vaultDir, time.Now())
	cursors := kernel.LoadTriggerCursors(vaultDir)
	var degradedTriggers []string
	for id, cur := range cursors {
		if cur.ConsecutiveErrors >= 3 {
			degradedTriggers = append(degradedTriggers, fmt.Sprintf("%s (errors=%d)", id, cur.ConsecutiveErrors))
		}
	}
	sort.Strings(degradedTriggers)
	if len(degradedTriggers) > 0 || evStats.Dropped24h > 0 {
		var parts []string
		if len(degradedTriggers) > 0 {
			parts = append(parts, "degraded prechecks: "+strings.Join(degradedTriggers, ", "))
		}
		if evStats.Dropped24h > 0 {
			parts = append(parts, fmt.Sprintf("dropped24h=%d", evStats.Dropped24h))
		}
		parts = append(parts, fmt.Sprintf("pending=%d, leased=%d", evStats.PendingCount, evStats.LeasedCount))
		results = append(results, CheckResult{
			Name:   "Event Inbox & Gatekeeper Health",
			Status: "WARN",
			Detail: strings.Join(parts, " · "),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "Event Inbox & Gatekeeper Health",
			Status: "PASS",
			Detail: fmt.Sprintf("pending=%d, leased=%d, dropped24h=0, 0 degraded gatekeeper prechecks", evStats.PendingCount, evStats.LeasedCount),
		})
	}

	// 14. Check OS Credential Sandbox (RFC-0018)
	sbCfg := sandbox.LoadConfig(vaultDir)
	sbCap := sandbox.DetectCapability()
	switch {
	case sbCfg.Mode == sandbox.ModeRequired && !sbCap.Available:
		results = append(results, CheckResult{
			Name:   "OS Credential Sandbox",
			Status: "FAIL",
			Detail: fmt.Sprintf("sandbox.mode=required, but OS sandbox is unavailable (%s)", sbCap.Detail),
		})
	case sbCfg.Mode == sandbox.ModeOff:
		results = append(results, CheckResult{
			Name:   "OS Credential Sandbox",
			Status: "WARN",
			Detail: "sandbox.mode=off in config.yaml (OS credential masking disabled)",
		})
	default:
		results = append(results, CheckResult{
			Name:   "OS Credential Sandbox",
			Status: "PASS",
			Detail: fmt.Sprintf("mode=%s · %s", sbCfg.Mode, sbCap.Detail),
		})
	}

	// 15. Check Model Routing Tiers & Host Roots (RFC-0017d / RFC-0032)
	rQuick := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "quick"})
	rRoutine := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "routine"})
	rStandard := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "standard"})
	rHeavy := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "heavy"})
	rDeep := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "deep"})
	results = append(results, CheckResult{
		Name:   "Model Routing & Host Roots",
		Status: "PASS",
		Detail: fmt.Sprintf("quick=%s (%s), routine=%s, standard=%s, heavy=%s, deep=%s · appData=%s",
			rQuick.ModelID, rQuick.Source, rRoutine.ModelID, rStandard.ModelID, rHeavy.ModelID, rDeep.ModelID, roots.AppDataDir),
	})

	lsDiag := kernel.DiagnoseLSSession(vaultDir)
	lsStatus := "PASS"
	lsDetail := fmt.Sprintf("source=%s · env=%t(reachable=%t) · persisted=%s", lsDiag.EffectiveSource, lsDiag.EnvConfigured, lsDiag.EnvReachable, lsDiag.PersistedReason)
	if lsDiag.PersistedUpdatedAt != "" {
		lsDetail += fmt.Sprintf(" (updated=%s)", lsDiag.PersistedUpdatedAt)
	}
	if lsDiag.EffectiveSource == "none" {
		lsStatus = "WARN"
	} else if !lsDiag.PersistedReachable {
		lsStatus = "WARN"
		lsDetail += " — hooks without live LS env cannot query lineage"
	}
	results = append(results, CheckResult{
		Name:   "Language Server Session",
		Status: lsStatus,
		Detail: lsDetail,
	})

	// 16. Check Companion Extension Packs, Trust Pins & Connector Account Drift (RFC-0017a / RFC-0017d)
	for _, pItem := range extension.DoctorPacks(vaultDir) {
		results = append(results, CheckResult{
			Name:   "Extension Pack (" + pItem.Name + ")",
			Status: pItem.Status,
			Detail: pItem.Detail,
		})
	}
	for _, dItem := range connector.CheckDrift(vaultDir) {
		results = append(results, CheckResult{
			Name:   "Connector Drift (" + dItem.Name + ")",
			Status: dItem.Status,
			Detail: dItem.Detail,
		})
	}

	// 17. Check Channel Watcher Health (`hq watch status`)
	if wRep, wErr := watcher.InspectStatus(context.Background(), vaultDir, "", "", time.Now()); wErr == nil && len(wRep.Accounts) > 0 {
		var acctSummaries []string
		var warnDetails []string
		for _, a := range wRep.Accounts {
			acctSummaries = append(acctSummaries, fmt.Sprintf("%s:%s=%s (acked=%d, poisoned=%d)", a.Connector, a.Account, a.LastStatus, a.AckedCount, a.PoisonedCount))
			if a.Warning != "" {
				warnDetails = append(warnDetails, fmt.Sprintf("%s:%s: %s", a.Connector, a.Account, a.Warning))
			}
		}
		if len(warnDetails) > 0 {
			results = append(results, CheckResult{
				Name:   "Channel Watcher Health",
				Status: "WARN",
				Detail: strings.Join(warnDetails, " · ") + " (inspect via 'hq watch status')",
			})
		} else {
			results = append(results, CheckResult{
				Name:   "Channel Watcher Health",
				Status: "PASS",
				Detail: strings.Join(acctSummaries, " · "),
			})
		}
	}

	// 18. Check Outbound Approval Policy (RFC-0021)
	polStatus, polDetail := approvals.DoctorCheck(vaultDir)
	results = append(results, CheckResult{
		Name:   "Outbound Approval Policy",
		Status: polStatus,
		Detail: polDetail,
	})

	// 19. Check Channel Bridges & Private Destination Configs (RFC-0023)
	for _, chItem := range channels.DoctorChecks(vaultDir) {
		results = append(results, CheckResult{
			Name:   chItem.Name,
			Status: chItem.Status,
			Detail: chItem.Detail,
		})
	}

	// 20. Check RSI v2 Engine Health (RFC-0029)
	rsiSt := rsi.GetStatus("", vaultDir)
	var rsiWarns []string
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "rsi", "rules", "general.md")); err == nil {
		rsiWarns = append(rsiWarns, "retired general.md overlay present (run 'hq rsi compact')")
	}
	if rsiSt.ActiveSkillRules > rsi.MaxGlobalActiveRules {
		rsiWarns = append(rsiWarns, fmt.Sprintf("active rules %d > %d cap", rsiSt.ActiveSkillRules, rsi.MaxGlobalActiveRules))
	}
	for _, rec := range rsiSt.Archive {
		if rec.Status == "canary" && rec.HarmfulCount >= 2 {
			rsiWarns = append(rsiWarns, fmt.Sprintf("canary %s regressed (harmful=%d)", rec.ID, rec.HarmfulCount))
		}
	}
	if len(rsiWarns) > 0 {
		results = append(results, CheckResult{
			Name:   "RSI Engine Health",
			Status: "WARN",
			Detail: strings.Join(rsiWarns, " · "),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "RSI Engine Health",
			Status: "PASS",
			Detail: fmt.Sprintf("rules=%d/%d · canaries=%d · promoted=%d · tombstones=%d · advisories=%d",
				rsiSt.ActiveSkillRules, rsi.MaxGlobalActiveRules, rsiSt.ActiveCanaries, rsiSt.PromotedPatches, rsiSt.RejectedTombstone, rsiSt.AdvisoryCount),
		})
	}

	// 21. Check Active Timezone, Live Monitors & Corroboration Health (RFC-0031)
	now := time.Now()
	activeTZ := kernel.ResolveActiveTimezone(vaultDir, "", now)
	monList, _ := monitors.List(vaultDir, false)
	attCfg := outbox.LoadAttentionConfig(vaultDir)
	var p4Advisories []string
	if attCfg.CoalesceWindow == 0 && attCfg.CoalesceWindowRaw == "0s" {
		p4Advisories = append(p4Advisories, "attention.coalesce_window is 0s (recommend \"3m\" in config.yaml for burst grouping)")
	}
	if trigCfg, tErr := kernel.LoadEffectiveTriggers(vaultDir); tErr == nil && trigCfg != nil {
		for _, s := range trigCfg.Schedules {
			if (s.ID == "gmail-inbox-watch" || s.ID == "morning-brief") && !kernel.ScheduleUsesActiveTZ(s) {
				p4Advisories = append(p4Advisories, fmt.Sprintf("schedule %q uses fixed TZ (set tz_mode: active for travel-aware polling)", s.ID))
			}
		}
	}
	tzSummary := fmt.Sprintf("Active TZ: %s (%s)", activeTZ.Timezone, activeTZ.Source)
	if activeTZ.Shifted {
		tzSummary = fmt.Sprintf("Active TZ: %s (%s, home=%s)", activeTZ.Timezone, activeTZ.Source, activeTZ.HomeTimezone)
	}
	if len(p4Advisories) > 0 {
		results = append(results, CheckResult{
			Name:   "Active TZ, Live Monitors & Corroboration",
			Status: "WARN",
			Detail: fmt.Sprintf("%s · active monitors=%d · %s", tzSummary, len(monList), strings.Join(p4Advisories, "; ")),
		})
	} else {
		results = append(results, CheckResult{
			Name:   "Active TZ, Live Monitors & Corroboration",
			Status: "PASS",
			Detail: fmt.Sprintf("%s · active monitors=%d · verify-before-interrupt ready", tzSummary, len(monList)),
		})
	}

	// 22. Check Harness Observability & Latency SLOs (RFC-0033)
	if metrics.IsDisabled() {
		results = append(results, CheckResult{
			Name:   "Harness Telemetry & SLOs",
			Status: "NO_DATA",
			Detail: "Harness telemetry disabled via HQ_TELEMETRY=0 / HQ_OBS_METRICS=0",
		})
	} else {
		rt := obsSum.RuntimeMetrics
		if rt == nil {
			rt = obs.BuildRuntimeMetricsSummary(vaultDir, now)
		}
		var sloWarns []string
		passSLOs := 0
		if rt != nil {
			for _, s := range rt.SLOs {
				switch s.Status {
				case "WARN":
					sloWarns = append(sloWarns, s.Label)
				case "PASS":
					passSLOs++
				}
			}
		}
		switch {
		case len(sloWarns) > 0:
			results = append(results, CheckResult{
				Name:   "Harness Telemetry & SLOs",
				Status: "WARN",
				Detail: fmt.Sprintf("%d breached SLO(s) in 24h (%s) — run 'hq obs latency'", len(sloWarns), strings.Join(sloWarns, ", ")),
			})
		case passSLOs == 0:
			results = append(results, CheckResult{
				Name:   "Harness Telemetry & SLOs",
				Status: "NO_DATA",
				Detail: "Collecting 24h baseline samples (run 'hq obs latency' or 'hq obs metrics')",
			})
		default:
			results = append(results, CheckResult{
				Name:   "Harness Telemetry & SLOs",
				Status: "PASS",
				Detail: "All monitored 24h SLOs within budget (run 'hq obs latency' or 'hq obs metrics')",
			})
		}
	}

	return results
}
