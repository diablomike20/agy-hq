package kernel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/channels"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

// DeliverMessageOptions controls gated pre-run compaction and LS delivery strategy for session wakeups.
type DeliverMessageOptions struct {
	CompactBeforeRun       bool
	CompactContextTokens   int64
	CompactMinPlannerSteps int
	DeliveryStrategy       string
}

// DeliverMessageToSession injects a user/system message into an existing Antigravity conversation
// (used for resumable follow-up timers, deferred human-approval continuations, and Front Desk alerts).
// It attempts LanguageServerService/SendUserCascadeMessage first when LS credentials are present,
// falling back to `agentapi send-message`.
func DeliverMessageToSession(vaultDir, sessionID, title, text string, dryRun bool) (string, error) {
	return DeliverMessageToSessionWithOptions(vaultDir, sessionID, title, text, dryRun, DeliverMessageOptions{})
}

// DeliverMessageToSessionWithOptions delivers a message to sessionID with optional gated
// Front Desk CompactThenContinue support over LanguageServerService/SendUserCascadeMessage.
// Non-LS fallbacks (such as `agentapi send-message`) always receive plain prompt text only.
func DeliverMessageToSessionWithOptions(vaultDir, sessionID, title, text string, dryRun bool, opts DeliverMessageOptions) (string, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return "", fmt.Errorf("sessionID is required")
	}
	if strings.TrimSpace(title) == "" {
		title = "[HQ] Automated Continuation"
	}

	var gate FrontDeskCompactionDecision
	if opts.CompactBeforeRun {
		gate = EvaluateFrontDeskCompactionGate(vaultDir, sessionID, opts.CompactContextTokens, opts.CompactMinPlannerSteps)
	}

	if dryRun {
		if opts.CompactBeforeRun {
			if gate.ShouldCompact {
				return fmt.Sprintf("[dry-run] send-message (compact+when_idle, %s) --title=%q %s", gate.Reason, title, sessionID), nil
			}
			return fmt.Sprintf("[dry-run] send-message (skip-compact=%s, when_idle) --title=%q %s", gate.Reason, title, sessionID), nil
		}
		if strategy := strings.TrimSpace(opts.DeliveryStrategy); strategy != "" {
			return fmt.Sprintf("[dry-run] send-message (strategy=%s) --title=%q %s", strategy, title, sessionID), nil
		}
		return fmt.Sprintf("[dry-run] send-message --title=%q %s", title, sessionID), nil
	}

	if creds, ok := discoverLSCredentials(vaultDir); ok {
		lsOpts := sendCascadeMessageOptions{
			CompactFirst:     gate.ShouldCompact,
			DeliveryStrategy: opts.DeliveryStrategy,
		}
		if outcome, sendErr := sendUserCascadeMessageWithOptions(creds.BaseURL, creds.CSRFToken, sessionID, text, lsOpts, 3*time.Second); sendErr == nil {
			switch {
			case outcome.Compacted:
				return fmt.Sprintf("delivered via LanguageServerService (compact+when_idle, %s, %s)", gate.Reason, sessionID), nil
			case outcome.CompactRejectedFallback:
				return fmt.Sprintf("delivered via LanguageServerService (compact-fallback-plain, %s)", sessionID), nil
			case opts.CompactBeforeRun:
				return fmt.Sprintf("delivered via LanguageServerService (skip-compact=%s, %s)", gate.Reason, sessionID), nil
			case outcome.DeliveryStrategy != "":
				return fmt.Sprintf("delivered via LanguageServerService (strategy=%s, %s)", outcome.DeliveryStrategy, sessionID), nil
			default:
				return fmt.Sprintf("delivered via LanguageServerService (%s)", sessionID), nil
			}
		} else if !isAgentAPIFallbackAllowed(vaultDir) {
			return "", sendErr
		}
	} else if isoReason := LSEnvIsolationReason(vaultDir); isoReason != "" && !isAgentAPIFallbackAllowed(vaultDir) {
		return "", fmt.Errorf("DeliverMessageToSession: Language Server discovery isolated in sandboxed vault (%s); set HQ_ALLOW_LIVE_LS_DISCOVERY=1 to opt in", isoReason)
	}

	// Never send raw "/compact" text via agentapi fallback; always send plain prompt text only.
	cmd := exec.Command("agentapi", "send-message", "--title="+title, sessionID, text)
	configureSpawnCommand(cmd, vaultDir, "deliver-session:"+sessionID)
	outBytes, err := cmd.CombinedOutput()
	outStr := strings.TrimSpace(string(outBytes))
	if err != nil {
		return outStr, fmt.Errorf("agentapi send-message failed: %w (%s)", err, outStr)
	}
	if outStr == "" {
		if opts.CompactBeforeRun {
			outStr = fmt.Sprintf("delivered via agentapi (plain, %s)", sessionID)
		} else {
			outStr = fmt.Sprintf("delivered via agentapi (%s)", sessionID)
		}
	}
	return outStr, nil
}

// RemoveUnboundTaskBySlug removes any pre-registered active task matching slug that has not bound a ConversationID yet.
func RemoveUnboundTaskBySlug(vaultDir, slug string) {
	if slug == "" {
		return
	}
	_ = UpdateTasks(vaultDir, func(tasks []ActiveTask) ([]ActiveTask, bool, error) {
		kept := make([]ActiveTask, 0, len(tasks))
		changed := false
		for _, t := range tasks {
			if t.TaskSlug == slug && t.ConversationID == "" {
				changed = true
				continue
			}
			kept = append(kept, t)
		}
		return kept, changed, nil
	})
}

var reQuotaDeferral = regexp.MustCompile(`(?i)\b(?:quota|daily\s+spawn\s+budget|token\s+budget|budget\s+(?:exhausted|reached|exceeded)|circuit\s+breaker|too\s+many\s+requests|rate[\s_-]+limit(?:ed|s)?)\b`)

func isQuotaDeferralMessage(msg string) bool {
	if isQuotaExhaustedError(msg) {
		return true
	}
	return reQuotaDeferral.MatchString(scrubWorkspaceErrPaths(msg))
}

func isQuotaDeferralError(err error) bool {
	if err == nil {
		return false
	}
	return isQuotaDeferralMessage(err.Error())
}

func batchHeadEvent(batch events.LeasedBatch) events.Event {
	if len(batch.Events) > 0 {
		return batch.Events[0]
	}
	return events.Event{ID: batch.LeaseID, Source: "event"}
}

func batchActionLabel(batch events.LeasedBatch) string {
	head := batchHeadEvent(batch)
	if head.Metadata != nil {
		if lbl := strings.TrimSpace(head.Metadata["action_label"]); lbl != "" {
			if len(batch.Events) > 1 {
				return fmt.Sprintf("%s (+%d batched)", lbl, len(batch.Events)-1)
			}
			return lbl
		}
	}
	if batch.SessionID != "" {
		return fmt.Sprintf("%s -> session:%s", head.Source, batch.SessionID)
	}
	if batch.Skill != "" {
		return fmt.Sprintf("%s -> /%s", head.Source, batch.Skill)
	}
	return fmt.Sprintf("event:%s (%s)", head.ID, head.Source)
}

func batchTriggerName(batch events.LeasedBatch) string {
	head := batchHeadEvent(batch)
	if head.Metadata != nil {
		if trig := strings.TrimSpace(head.Metadata["trigger"]); trig != "" {
			return trig
		}
	}
	return fmt.Sprintf("event:%s:%s", head.Source, head.ID)
}

func headMetaVal(ev events.Event, key string) string {
	if ev.Metadata == nil {
		return ""
	}
	return strings.TrimSpace(ev.Metadata[key])
}

// RegisteredDreamPrestage allows cmd/hq to wire in-process Dream Packet staging
// (vault.StageDreamPacket + obs reconcile + RSI mining) without import cycles (RFC-0033 §3.4.1).
var RegisteredDreamPrestage func(vaultDir, eventID string, now time.Time) (packetDir string, err error)

// RegisteredWatchPrestage stages bounded thread payloads (and lazy low-sensitivity freebusy
// snapshots) into `<vault>/private/watch_stage/` inside the unsandboxed daemon before spawning
// a quarantined inbox-triage worker (RFC-0036 §3.3.1). Swappable in unit/E2E tests.
var RegisteredWatchPrestage = watcher.PrestageBatch

func watcherConnAcctFromEvent(ev events.Event) (string, string) {
	rest := strings.TrimPrefix(ev.Source, "connector:")
	cPart, aPart, hasColon := strings.Cut(rest, ":")
	connID := strings.TrimSpace(cPart)
	acct := "default"
	if hasColon && strings.TrimSpace(aPart) != "" {
		acct = strings.TrimSpace(aPart)
	}
	if ev.Metadata != nil {
		if c := strings.TrimSpace(ev.Metadata["connector"]); c != "" {
			connID = c
		}
		if a := strings.TrimSpace(ev.Metadata["account"]); a != "" {
			acct = a
		}
	}
	return connID, acct
}

func resolveWatcherEffectiveModel(vaultDir string, batch events.LeasedBatch) string {
	effTier := "quick"
	if len(batch.Events) >= 4 {
		effTier = "routine"
	} else {
		for _, bev := range batch.Events {
			if bev.Metadata != nil && bev.Metadata["tier"] == "routine" {
				effTier = "routine"
				break
			}
		}
	}
	return routing.Resolve(vaultDir, routing.Request{
		Prompt:       batch.Prompt,
		ExplicitTier: effTier,
	}).ModelID
}

func findTaskBySlug(vaultDir, slug string) (ActiveTask, bool) {
	if existingTasks, lErr := ListTasks(vaultDir); lErr == nil {
		for _, et := range existingTasks {
			if et.TaskSlug == slug {
				return et, true
			}
		}
	}
	return ActiveTask{}, false
}

func runInProcessDreamPrestage(vaultDir string, batch events.LeasedBatch, now time.Time, dryRun bool) (status, packetDir, errMsg string) {
	head := batchHeadEvent(batch)
	if head.Source != "gatekeeper" {
		return "", "", ""
	}
	schedID := headMetaVal(head, "schedule_id")
	if !strings.EqualFold(schedID, "sleep-consolidate") && !strings.EqualFold(strings.TrimSpace(head.Skill), "sleep-consolidate") {
		return "", "", ""
	}
	if prevStatus := headMetaVal(head, "packet_status"); prevStatus != "" {
		return prevStatus, headMetaVal(head, "packet_dir"), headMetaVal(head, "packet_error")
	}
	if dryRun {
		return "staged", "[dry-run]", ""
	}
	if RegisteredDreamPrestage == nil {
		return "", "", ""
	}
	pktDir, err := RegisteredDreamPrestage(vaultDir, head.ID, now)
	if err != nil || strings.TrimSpace(pktDir) == "" {
		reason := "empty packetDir"
		if err != nil {
			reason = strings.TrimSpace(err.Error())
		}
		if len(reason) > 180 {
			reason = reason[:177] + "..."
		}
		_ = events.RecordEventMetadata(vaultDir, batch.EventIDs(), map[string]string{
			"packet_status": "unavailable",
			"packet_dir":    "",
			"packet_error":  reason,
		}, now)
		_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
			Tier:        outbox.TierBriefRollup,
			SourceSkill: "sleep-consolidate",
			Scope:       batch.ScopeKey,
			IncidentKey: head.ID,
			Title:       "Dream Packet pre-stage unavailable: worker running degraded",
			Summary:     fmt.Sprintf("In-process dream staging failed for %s (%s). Worker spawned with journals-only fallback.", head.ID, reason),
		}, now)
		return "unavailable", "", reason
	}
	_ = events.RecordEventMetadata(vaultDir, batch.EventIDs(), map[string]string{
		"packet_status": "staged",
		"packet_dir":    pktDir,
		"packet_error":  "",
	}, now)
	return "staged", pktDir, ""
}

func emitDroppedEventAlerts(vaultDir string, dropped []events.Event, now time.Time) {
	dropped = watcher.RecordPoisonedDrops(vaultDir, dropped, now)
	for _, d := range dropped {
		skillName := d.Skill
		if skillName == "" {
			skillName = d.Source
		}
		_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
			Tier:        outbox.TierBriefRollup,
			SourceSkill: skillName,
			Scope:       d.ScopeKey,
			IncidentKey: d.ID,
			Title:       fmt.Sprintf("Background event dropped after %d failed attempts: %s", d.AttemptCount, d.Title),
			Summary:     fmt.Sprintf("Event %s (source=%s, scope=%s) exhausted retry budget. Last error: %s", d.ID, d.Source, d.ScopeKey, d.LastError),
		}, now)
	}
}

// HasMaterialDispatchActions returns true when at least one returned dispatch action represents
// an actual delivery or spawn rather than a "(deferred: ...)" hold, avoiding idle console sync thrash.
func HasMaterialDispatchActions(actions []string) bool {
	for _, a := range actions {
		if !strings.Contains(a, " (deferred: ") {
			return true
		}
	}
	return false
}

// DispatchPendingEvents leases ready event batches from local/memory/events.json (enforcing
// single-active-worker per ScopeKey and crash-lease expiry reaping) and dispatches them either
// by waking the target SessionID or spawning a fresh background worker.
func DispatchPendingEvents(vaultDir string, now time.Time, dryRun bool) ([]string, error) {
	if now.IsZero() {
		now = time.Now()
	}
	batches, dropped, reaped, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil {
		return nil, err
	}
	// RFC-0033 NI-6: fence every reaped background [Auto] conversation strictly BEFORE spawning replacements.
	// RFC-0036: reap completed-acked watcher leases' unreferenced staged threads without fencing completed workers.
	if !dryRun {
		var completedAckedRefs []watcher.ThreadRef
		for _, r := range reaped {
			if r.CompletedAcked {
				if r.Connector != "" && r.ThreadKey != "" {
					completedAckedRefs = append(completedAckedRefs, watcher.ThreadRef{
						Connector: r.Connector,
						Account:   r.Account,
						ThreadKey: r.ThreadKey,
					})
				}
				continue
			}
			if strings.TrimSpace(r.ConvID) != "" {
				_ = FenceAutoAttempt(vaultDir, r.ConvID, r.Reason, now)
			}
		}
		if len(completedAckedRefs) > 0 {
			watcher.CleanupUnreferencedStagedThreads(vaultDir, completedAckedRefs)
		}
	}
	emitDroppedEventAlerts(vaultDir, dropped, now)

	// RFC-0036 P2-2: dispatch non-connector batches first so timers/channel_inbound/continuations
	// are never delayed behind synchronous connector pre-staging I/O.
	if len(batches) > 1 {
		nonConn := make([]events.LeasedBatch, 0, len(batches))
		connOnly := make([]events.LeasedBatch, 0, len(batches))
		for _, b := range batches {
			if strings.HasPrefix(batchHeadEvent(b).Source, "connector:") {
				connOnly = append(connOnly, b)
			} else {
				nonConn = append(nonConn, b)
			}
		}
		batches = append(nonConn, connOnly...)
	}

	var prestageDeadline time.Time
	var actions []string
	for _, batch := range batches {
		label := batchActionLabel(batch)
		ids := batch.EventIDs()
		head := batchHeadEvent(batch)

		if batch.SessionID == "" && head.Source == "channel_inbound" {
			if fd, ok := GetFrontDesk(vaultDir); ok && strings.TrimSpace(fd.ConversationID) != "" {
				batch.SessionID = strings.TrimSpace(fd.ConversationID)
			}
		}

		if batch.SessionID != "" {
			var delivOpts DeliverMessageOptions
			if head.Source == "gatekeeper" && headMetaVal(head, "schedule_mode") == "front_desk_cron" {
				delivOpts.DeliveryStrategy = LSDeliveryStrategyWhenIdle
				if headMetaVal(head, "compact_before_run") == "1" {
					delivOpts.CompactBeforeRun = true
					if v, pErr := strconv.ParseInt(headMetaVal(head, "compact_context_tokens"), 10, 64); pErr == nil && v > 0 {
						delivOpts.CompactContextTokens = v
					}
					if v, pErr := strconv.Atoi(headMetaVal(head, "compact_min_planner_steps")); pErr == nil && v > 0 {
						delivOpts.CompactMinPlannerSteps = v
					}
				}
			}
			out, delivErr := DeliverMessageToSessionWithOptions(vaultDir, batch.SessionID, batch.Title, batch.Prompt, dryRun, delivOpts)
			if delivErr != nil {
				if headMetaVal(head, "schedule_mode") == "front_desk_cron" && headMetaVal(head, "scheduled_tick") != "1" {
					// Fall back to an isolated [Auto] spawn only for explicit manual fires when direct Front Desk delivery failed.
					batch.SessionID = ""
				} else {
					newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, delivErr.Error(), false, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: %v)", label, delivErr))
					continue
				}
			} else {
				// Once DeliverMessageToSession succeeds (HTTP 2xx from LanguageServerService or exit 0
				// from agentapi send-message), the continuation is queued in the session's input stream;
				// complete the event batch immediately so subsequent follow-ups/approvals are not blocked
				// and the message is never duplicate-sent after lease expiry.
				_, _ = events.CompleteIDs(vaultDir, ids, now)
				actions = append(actions, fmt.Sprintf("%s (%s)", label, out))
				continue
			}
		}

		trigger := batchTriggerName(batch)
		autoSlug := "auto-" + slugify(batch.ScopeKey+"-"+head.ID)
		nowStr := now.UTC().Format(time.RFC3339)

		effectiveModel := batch.Model
		if strings.HasPrefix(head.Source, "connector:") {
			effectiveModel = resolveWatcherEffectiveModel(vaultDir, batch)
		}

		if !dryRun {
			qState := LoadQuota(vaultDir)
			autoUsed := qState.EffectiveAutoSpawns()
			if qState.CircuitOpen || (qState.MaxDailySpawns > 0 && autoUsed >= qState.MaxDailySpawns) {
				reason := qState.CircuitReason
				if reason == "" {
					reason = fmt.Sprintf("daily spawn budget exhausted (%d/%d)", autoUsed, qState.MaxDailySpawns)
				}
				newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, "quota circuit breaker is OPEN: "+reason, true, now)
				emitDroppedEventAlerts(vaultDir, newlyDropped, now)
				actions = append(actions, fmt.Sprintf("%s (deferred: quota circuit breaker is OPEN: %s)", label, reason))
				continue
			}
		}

		var prevTask ActiveTask
		hadPrev := false
		if !dryRun && head.Source != "channel_inbound" {
			prevTask, hadPrev = findTaskBySlug(vaultDir, autoSlug)
		}

		if !dryRun && head.Source == "channel_inbound" {
			// Clear .vacated BEFORE SpawnTask so SessionStart during Turn 1 immediately activates [HQ] Front Desk Coordinator!
			_ = os.Remove(filepath.Join(vaultDir, "memory", ".vacated"))
			if strings.TrimSpace(effectiveModel) == "" {
				effectiveModel = routing.Resolve(vaultDir, routing.Request{ExplicitTier: "routine"}).ModelID
			}
		}

		// RFC-0033 NI-6 (fail-closed pre-spawn fence): ensure every previously reaped attempt
		// across all batch events and any prior/superseded task conversations for this auto slug
		// are fenced BEFORE spawning a replacement.
		if !dryRun && head.Source != "channel_inbound" {
			seenVerify := make(map[string]bool)
			var toVerify []string
			addVerify := func(cid string) {
				cid = strings.TrimSpace(cid)
				if cid == "" || seenVerify[strings.ToLower(cid)] {
					return
				}
				seenVerify[strings.ToLower(cid)] = true
				toVerify = append(toVerify, cid)
			}
			for _, ev := range batch.Events {
				if rawReaped := headMetaVal(ev, "reaped_conv_ids"); rawReaped != "" {
					for _, part := range strings.Split(rawReaped, ",") {
						addVerify(part)
					}
				}
			}
			if hadPrev {
				addVerify(prevTask.ConversationID)
				for _, sup := range prevTask.SupersededConversationIDs {
					addVerify(sup)
				}
			}
			fenceReason := headMetaVal(head, "last_fence_reason")
			if fenceReason == "" {
				fenceReason = "superseded_by_retry"
			}
			var fenceFail error
			for _, oldCID := range toVerify {
				if _, already := IsConversationFenced(vaultDir, oldCID); already {
					continue
				}
				if fErr := FenceAutoAttempt(vaultDir, oldCID, fenceReason, now); fErr != nil {
					fenceFail = fErr
					break
				}
			}
			if fenceFail != nil {
				newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, "NI-6 pre-spawn fence failed: "+fenceFail.Error(), false, now)
				emitDroppedEventAlerts(vaultDir, newlyDropped, now)
				actions = append(actions, fmt.Sprintf("%s (deferred: pre-spawn fence failed: %v)", label, fenceFail))
				continue
			}
		}

		// RFC-0036: In-process watcher daemon pre-staging runs strictly BEFORE RegisterTask
		// under one shared BatchPrestageTimeout (15s) budget across all connector batches per call.
		watchStagePromptNote := ""
		if strings.HasPrefix(head.Source, "connector:") && RegisteredWatchPrestage != nil {
			if dryRun {
				watchStagePromptNote = "\n\nWatch Stage: staged ([dry-run]; run canonical `hq watch read` — never request BypassSandbox)."
			} else {
				if prestageDeadline.IsZero() {
					prestageDeadline = time.Now().Add(watcher.BatchPrestageTimeout)
				}
				if !time.Now().Before(prestageDeadline) {
					newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, "watch pre-stage shared timeout budget exhausted", watcher.OutageDeferDelay, false, 0, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					actions = append(actions, fmt.Sprintf("%s (deferred: watch pre-stage budget exhausted)", label))
					continue
				}
				stageCtx, stageCancel := context.WithDeadline(context.Background(), prestageDeadline)
				rep := RegisteredWatchPrestage(stageCtx, vaultDir, batch, now)
				stageCancel()

				stageMeta := map[string]string{
					"watch_stage_status":     string(rep.Status),
					"watch_stage_at":         rep.StagedAt,
					"watch_stage_missing":    strings.Join(rep.MissingThreads, ","),
					"watch_stage_error":      rep.ErrorSummary,
					"watch_stage_error_code": rep.ErrorCode,
				}
				_ = events.RecordEventMetadata(vaultDir, ids, stageMeta, now)

				connID, acct := watcherConnAcctFromEvent(head)
				bridgeActive := watcher.ShouldBoundTaintedLiveFallback(vaultDir)

				switch rep.Status {
				case watcher.PrestageStatusStaged:
					watchStagePromptNote = fmt.Sprintf("\n\nWatch Stage: %d/%d thread(s) pre-staged for offline hq watch read; never request BypassSandbox.", rep.StagedThreads, rep.TotalThreads)

				case watcher.PrestageStatusPartial:
					missingSet := make(map[string]bool, len(rep.MissingThreads))
					for _, tk := range rep.MissingThreads {
						missingSet[tk] = true
					}
					releaseRules := make(map[string]events.SplitReleaseRule)
					for _, ev := range batch.Events {
						tk := headMetaVal(ev, "thread_key")
						if !missingSet[tk] {
							continue
						}
						code := rep.MissingErrorCodes[tk]
						if code == "" {
							code = rep.ErrorCode
						}
						switch {
						case code == "desktop_deferred":
							releaseRules[ev.ID] = events.SplitReleaseRule{
								Reason:       "desktop credential scope unavailable: " + rep.ErrorSummary,
								Delay:        watcher.DesktopDeferDelay,
								CountAttempt: false,
								MaxAge:       watcher.DesktopDeferredMaxAge,
								MaxAgeReason: "desktop credential scope unavailable for >7d",
							}
						case watcher.IsConnectorWideStageErrorCode(code):
							releaseRules[ev.ID] = events.SplitReleaseRule{
								Reason:       fmt.Sprintf("watch pre-stage %s: %s", code, rep.ErrorSummary),
								Delay:        watcher.OutageDeferDelay,
								CountAttempt: false,
							}
						default:
							releaseRules[ev.ID] = events.SplitReleaseRule{
								Reason:       fmt.Sprintf("watch pre-stage permanent: %s", rep.ErrorSummary),
								CountAttempt: true,
							}
						}
					}
					keptBatch, splitDropped, splitErr := events.SplitLeasedBatch(vaultDir, batch, releaseRules, now)
					emitDroppedEventAlerts(vaultDir, splitDropped, now)
					if splitErr != nil || len(keptBatch.Events) == 0 {
						newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, fmt.Sprintf("watch pre-stage partial split failed: %v", splitErr), watcher.OutageDeferDelay, false, 0, now)
						emitDroppedEventAlerts(vaultDir, newlyDropped, now)
						actions = append(actions, fmt.Sprintf("%s (deferred: watch pre-stage partial split failed)", label))
						continue
					}
					batch = keptBatch
					ids = batch.EventIDs()
					head = batchHeadEvent(batch)
					label = batchActionLabel(batch)
					trigger = batchTriggerName(batch)
					newSlug := "auto-" + slugify(batch.ScopeKey+"-"+head.ID)
					if newSlug != autoSlug {
						autoSlug = newSlug
						prevTask, hadPrev = findTaskBySlug(vaultDir, autoSlug)
					}
					effectiveModel = resolveWatcherEffectiveModel(vaultDir, batch)
					watchStagePromptNote = fmt.Sprintf("\n\nWatch Stage: %d/%d thread(s) pre-staged for offline hq watch read (%d missing thread(s) deferred for retry); never request BypassSandbox.", rep.StagedThreads, rep.TotalThreads, len(rep.MissingThreads))

				case watcher.PrestageStatusDesktopDeferred:
					reason := "desktop credential scope unavailable"
					if rep.ErrorSummary != "" {
						reason = "desktop credential scope unavailable: " + rep.ErrorSummary
					}
					newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, reason, watcher.DesktopDeferDelay, false, watcher.DesktopDeferredMaxAge, now)
					emitDroppedEventAlerts(vaultDir, newlyDropped, now)
					if watcher.IsDesktopLSReachable(vaultDir) {
						_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
							Tier:        outbox.TierBriefRollup,
							SourceSkill: "inbox-triage",
							Scope:       fmt.Sprintf("watch:%s:%s", connID, acct),
							IncidentKey: fmt.Sprintf("watch:%s:%s:desktop_deferred", connID, acct),
							Title:       fmt.Sprintf("Watcher pre-stage waiting for Desktop scope (%s:%s)", connID, acct),
							Summary:     fmt.Sprintf("Deferred %d thread(s) on %s:%s because desktop credential scope is unavailable while Desktop LS is reachable. Items will retry automatically without poisoning (7d cap).", rep.TotalThreads, connID, acct),
						}, now)
					}
					actions = append(actions, fmt.Sprintf("%s (deferred: desktop_deferred)", label))
					continue

				case watcher.PrestageStatusUnavailable:
					code := rep.ErrorCode
					if code == "" {
						code = "transient"
					}
					if bridgeActive {
						reason := fmt.Sprintf("watch pre-stage %s: %s", code, rep.ErrorSummary)
						if rep.PermanentOnly {
							newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, reason, false, now)
							emitDroppedEventAlerts(vaultDir, newlyDropped, now)
						} else {
							newlyDropped, _ := events.DeferBatchWithDelay(vaultDir, ids, reason, watcher.OutageDeferDelay, false, 0, now)
							emitDroppedEventAlerts(vaultDir, newlyDropped, now)
							_, _, _ = outbox.Add(vaultDir, outbox.OutboxItem{
								Tier:        outbox.TierBriefRollup,
								SourceSkill: "inbox-triage",
								Scope:       fmt.Sprintf("watch:%s:%s", connID, acct),
								IncidentKey: fmt.Sprintf("watch:%s:%s:prestage_%s", connID, acct, code),
								Title:       fmt.Sprintf("Watcher pre-stage deferred (%s:%s · %s)", connID, acct, code),
								Summary:     fmt.Sprintf("Deferred %d thread(s) on %s:%s without spawning or poisoning (%s).", rep.TotalThreads, connID, acct, rep.ErrorSummary),
							}, now)
						}
						actions = append(actions, fmt.Sprintf("%s (deferred: watch pre-stage unavailable: %s)", label, code))
						continue
					}
					watchStagePromptNote = fmt.Sprintf("\n\nWatch Stage: unavailable (%s); falling back to live hq watch read; never request BypassSandbox.", code)
				}
			}
		}

		if !dryRun && head.Source != "channel_inbound" && !hadPrev {
			_ = RegisterTask(vaultDir, ActiveTask{
				TaskSlug:      autoSlug,
				Title:         batch.Title,
				Kind:          "auto",
				Scope:         batch.ScopeKey,
				Tier:          inferTierFromModel(effectiveModel),
				Model:         effectiveModel,
				EventIDs:      ids,
				CreatedAt:     nowStr,
				LastUpdatedAt: nowStr,
				Status:        "active",
			})
		}

		spawnPrompt := batch.Prompt + watchStagePromptNote
		if head.Source == "gatekeeper" {
			preStatus, preDir, preErr := runInProcessDreamPrestage(vaultDir, batch, now, dryRun)
			switch preStatus {
			case "staged":
				spawnPrompt += fmt.Sprintf("\n\nDream Packet: staged (%s; run single unpiped `hq memory verify-transcript <id>` — never request BypassSandbox).", preDir)
			case "unavailable":
				spawnPrompt += fmt.Sprintf("\n\nPacket: unavailable (%s). Consolidate from journals and commit with `--verification=skipped`; never request BypassSandbox.", preErr)
			}
		}
		if head.AttemptCount > 0 {
			maxAtt := head.MaxAttempts
			if maxAtt <= 0 {
				maxAtt = events.DefaultMaxAttempts
			}
			fenceReason := headMetaVal(head, "last_fence_reason")
			if fenceReason == "" {
				fenceReason = "lease_expired"
			}
			spawnPrompt += fmt.Sprintf("\n\nAttempt %d of %d. The previous attempt was fenced: %s.", head.AttemptCount+1, maxAtt, fenceReason)
		}
		if batch.SpawnToken != "" && head.Source != "channel_inbound" {
			spawnPrompt = spawnPrompt + "\n\n[hq-spawn:" + batch.SpawnToken + "]"
		}

		bindSpawnedConv := func(cid string) {
			_ = RegisterTask(vaultDir, ActiveTask{
				TaskSlug:       autoSlug,
				Title:          batch.Title,
				Kind:           "auto",
				Scope:          batch.ScopeKey,
				Tier:           inferTierFromModel(effectiveModel),
				Model:          effectiveModel,
				EventIDs:       ids,
				ConversationID: cid,
				LastUpdatedAt:  time.Now().UTC().Format(time.RFC3339),
				Status:         "active",
			})
			_ = events.BindBatchConversation(vaultDir, ids, cid, now, events.DefaultLeaseTTL)
			_, _, _ = authz.BindSessionFromEvents(context.Background(), vaultDir, cid, batch.Events)
			if apprPol, _, _ := approvals.LoadPolicy(vaultDir); apprPol.HostPresetBridge || apprPol.InteractiveGateMode == approvals.InteractiveGateNativeForceAsk {
				sp := authz.Resolve(vaultDir, cid, authz.ResolveHints{IsAutoWorker: true})
				_ = SyncConversationPermissionPreset(vaultDir, cid, sp.HostPreset)
			}
		}

		var linkedConvID string
		spawnOpts := SpawnTaskOptions{}
		if !dryRun && head.Source != "channel_inbound" {
			spawnOpts.OnCascadeCreated = func(cascadeID string) {
				cid := strings.TrimSpace(cascadeID)
				if cid == "" {
					return
				}
				linkedConvID = cid
				bindSpawnedConv(cid)
			}
		}

		out, spawnErr := SpawnTaskWithOptions(vaultDir, trigger, batch.Skill, batch.Title, spawnPrompt, effectiveModel, dryRun, spawnOpts)
		if spawnErr != nil {
			failedConvID := ""
			if !dryRun {
				failedConvID = ExtractUUID(out)
				if failedConvID != "" && (!hadPrev || prevTask.ConversationID != failedConvID) && !HasQueuedSidebarArchive(vaultDir, failedConvID) {
					_ = EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
						ConversationID:  failedConvID,
						TaskSlug:        autoSlug,
						DesiredArchived: true,
						NextRetryAt:     now.Add(3 * time.Second).UTC().Format(time.RFC3339),
						LastError:       "spawn_step1_error",
					}, now)
				}
			}
			if !dryRun && head.Source != "channel_inbound" {
				// Record partially created convIDs into reaped_conv_ids BEFORE fencing so
				// HasAutoConversationInHistory recognizes failedConvID and NI-6 retries re-verify fail-closed.
				var failedToFence []string
				if linkedConvID != "" {
					failedToFence = append(failedToFence, linkedConvID)
				}
				if failedConvID != "" && !strings.EqualFold(failedConvID, linkedConvID) && (!hadPrev || !strings.EqualFold(prevTask.ConversationID, failedConvID)) {
					failedToFence = append(failedToFence, failedConvID)
				}
				if len(failedToFence) > 0 {
					_ = events.AppendReapedConvIDs(vaultDir, ids, failedToFence, now)
				}
				if linkedConvID != "" {
					_ = FenceAutoAttempt(vaultDir, linkedConvID, "spawn_step2_error", now)
				}
				if failedConvID != "" && !strings.EqualFold(failedConvID, linkedConvID) && (!hadPrev || !strings.EqualFold(prevTask.ConversationID, failedConvID)) {
					_ = FenceAutoAttempt(vaultDir, failedConvID, "spawn_step1_error", now)
				}
				if !hadPrev {
					if linkedConvID != "" {
						removeTaskBySlugAny(vaultDir, autoSlug)
					} else {
						RemoveUnboundTaskBySlug(vaultDir, autoSlug)
					}
				} else if linkedConvID != "" || failedConvID != "" {
					restoreAutoTaskAfterFailedSpawn(vaultDir, prevTask, linkedConvID, failedConvID)
				}
			}
			newlyDropped, _ := events.DeferBatchOnSpawnError(vaultDir, ids, spawnErr.Error(), isQuotaDeferralError(spawnErr), now)
			emitDroppedEventAlerts(vaultDir, newlyDropped, now)
			actions = append(actions, fmt.Sprintf("%s (deferred: %v)", label, spawnErr))
			continue
		}

		if dryRun {
			_, _ = events.CompleteIDs(vaultDir, ids, now)
		} else if uuid := ExtractUUID(out); uuid != "" {
			if head.Source == "channel_inbound" {
				_ = os.Remove(filepath.Join(vaultDir, "memory", ".vacated"))
				_ = SetFrontDesk(vaultDir, uuid, "")
				channels.BindVacantCorrelations(vaultDir, uuid, now)
				_, _ = events.CompleteIDs(vaultDir, ids, now)
				actions = append(actions, fmt.Sprintf("%s (bootstrapped Front Desk %s)", label, uuid))
				continue
			}
			if hadPrev && prevTask.ConversationID != "" && prevTask.ConversationID != uuid {
				if !prevTask.Pinned && !HasQueuedSidebarArchive(vaultDir, prevTask.ConversationID) {
					_ = EnqueueSidebarSync(vaultDir, SidebarSyncQueueItem{
						ConversationID:  prevTask.ConversationID,
						TaskSlug:        autoSlug,
						DesiredArchived: true,
						NextRetryAt:     now.Add(3 * time.Second).UTC().Format(time.RFC3339),
						LastError:       "superseded_by_retry",
					}, now)
				}
			}
			if linkedConvID != uuid {
				bindSpawnedConv(uuid)
			}
		}
		actions = append(actions, fmt.Sprintf("%s (%s)", label, out))
	}
	return actions, nil
}

// CompleteConversationEvents marks all leased events bound to convID as completed in local/memory/events_archive.jsonl
// (requeuing unacknowledged watcher events), and moves any completed `inbox_drop` files from `local/inbox/queued/` to `local/inbox/processed/`.
func CompleteConversationEvents(vaultDir, convID string, now time.Time) (int, error) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	completed, _, dropped, err := events.FinalizeByConversation(vaultDir, convID, now)
	if err != nil {
		return 0, err
	}
	emitDroppedEventAlerts(vaultDir, dropped, now)
	finalizeCompletedInboxFiles(vaultDir, completed, now)
	if len(completed) > 0 || len(dropped) > 0 {
		combined := make([]events.Event, 0, len(completed)+len(dropped))
		combined = append(combined, completed...)
		combined = append(combined, dropped...)
		watcher.CleanupUnreferencedStagedThreads(vaultDir, watcher.ThreadRefsFromEvents(combined))
	}
	return len(completed), nil
}

func finalizeCompletedInboxFiles(vaultDir string, completed []events.Event, now time.Time) {
	if len(completed) == 0 {
		return
	}
	processedDir := filepath.Join(vaultDir, "inbox", "processed")
	datePrefix := now.UTC().Format("2006-01-02")
	for _, ev := range completed {
		if ev.Metadata == nil {
			continue
		}
		qPath := strings.TrimSpace(ev.Metadata["queued_path"])
		if qPath == "" {
			continue
		}
		if _, err := os.Stat(qPath); err != nil {
			continue
		}
		if err := os.MkdirAll(processedDir, 0o755); err != nil {
			continue
		}
		dst := filepath.Join(processedDir, fmt.Sprintf("%s_%s", datePrefix, filepath.Base(qPath)))
		_ = os.Rename(qPath, dst)
	}
}

func fileContentDigest16(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		if st, sErr := os.Stat(path); sErr == nil {
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%d", filepath.Base(path), st.Size(), st.ModTime().UnixNano())))
			return hex.EncodeToString(sum[:8])
		}
		return "unknown"
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// EnqueueInboxFiles moves newly dropped files in local/inbox/ to local/inbox/queued/,
// scans local/inbox/queued/ for any stranded files lacking an active or recently completed
// event record, and enqueues them into the durable Event Inbox.
func EnqueueInboxFiles(vaultDir string, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	inboxDir := filepath.Join(vaultDir, "inbox")
	queuedDir := filepath.Join(inboxDir, "queued")

	if entries, err := os.ReadDir(inboxDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if mkErr := os.MkdirAll(queuedDir, 0o755); mkErr != nil {
				return mkErr
			}
			srcPath := filepath.Join(inboxDir, e.Name())
			dstPath := filepath.Join(queuedDir, e.Name())
			if renErr := os.Rename(srcPath, dstPath); renErr != nil {
				continue
			}
			enqueueQueuedInboxFile(vaultDir, dstPath, e.Name(), now)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	// Reconcile any stranded files in local/inbox/queued/ that were orphaned prior to crash/circuit-open
	if qEntries, qErr := os.ReadDir(queuedDir); qErr == nil {
		for _, qe := range qEntries {
			if qe.IsDir() || strings.HasPrefix(qe.Name(), ".") {
				continue
			}
			qPath := filepath.Join(queuedDir, qe.Name())
			dedupKey := fmt.Sprintf("inbox_drop:%s:%s", qe.Name(), fileContentDigest16(qPath))
			if events.HasActiveOrCompletedDedup(vaultDir, dedupKey, now) {
				continue
			}
			enqueueQueuedInboxFile(vaultDir, qPath, qe.Name(), now)
		}
	}
	return nil
}

func enqueueQueuedInboxFile(vaultDir, dstPath, name string, now time.Time) {
	skill := ClassifyInboxFileForVault(vaultDir, name)
	title := fmt.Sprintf("[Auto] Inbox Drop: %s (/%s)", name, skill)
	prompt := fmt.Sprintf("A new file was dropped into the inbox and moved to %s. Activate the %s skill and process this file.", dstPath, skill)
	modelID := routing.Resolve(vaultDir, routing.Request{Prompt: prompt, ExplicitTier: "standard"}).ModelID
	dedupKey := fmt.Sprintf("inbox_drop:%s:%s", name, fileContentDigest16(dstPath))

	_, _, _ = events.Enqueue(vaultDir, events.Event{
		Source:   "inbox_drop",
		DedupKey: dedupKey,
		ScopeKey: fmt.Sprintf("inbox:%s:%s", skill, name),
		Skill:    skill,
		Model:    modelID,
		Title:    title,
		Prompt:   prompt,
		Metadata: map[string]string{
			"trigger":      "inbox-drop:" + name,
			"action_label": fmt.Sprintf("%s -> /%s", name, skill),
			"queued_path":  dstPath,
		},
	}, now)
}

// DispatchOutboxToFrontDesk delivers pending `interrupt` outbox notifications to the active
// `[HQ] Front Desk` conversation when leased and reachable, persisting anti-repetition records
// in `local/memory/reported.jsonl` and retrying with exponential backoff on transient failures.
func DispatchOutboxToFrontDesk(vaultDir string, now time.Time, dryRun bool) (int, error) {
	if now.IsZero() {
		now = time.Now()
	}
	fd, ok := GetFrontDesk(vaultDir)
	if !ok || strings.TrimSpace(fd.ConversationID) == "" {
		_ = channels.EnqueuePendingInterruptsWhenDeskVacant(vaultDir, now)
		fRep, _ := channels.SyncAndFlush(context.Background(), vaultDir, now, dryRun)
		return fRep.NotificationsSent, nil
	}
	delivered, err := outbox.DispatchPendingInterrupts(vaultDir, now, func(it outbox.OutboxItem, formattedCard string) error {
		title := "[HQ Interrupt] " + it.Title
		_, dErr := DeliverMessageToSession(vaultDir, fd.ConversationID, title, formattedCard, dryRun)
		return dErr
	})
	if len(delivered) > 0 {
		_ = channels.EnqueueOutboxInterrupts(vaultDir, fd.ConversationID, delivered, now)
	}
	if outbox.InQuietHoursForVault(vaultDir, outbox.LoadAttentionConfig(vaultDir), now) {
		_ = channels.EnqueuePendingInterruptsForQuietExemptBridges(vaultDir, fd.ConversationID, now)
	}
	_, _ = channels.SyncAndFlush(context.Background(), vaultDir, now, dryRun)
	return len(delivered), err
}
