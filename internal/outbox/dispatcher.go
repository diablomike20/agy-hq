package outbox

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const MaxInterruptDeliveryAttempts = 5

// InterruptDeliverFunc delivers a formatted proactive interrupt card to the active user surface
// (e.g., [HQ] Front Desk via LanguageServerService / agentapi or configured ChannelAdapter).
type InterruptDeliverFunc func(item OutboxItem, formattedCard string) error

var (
	reCommandCue   = regexp.MustCompile(`(?i)\b(?:run|execute|call|invoke|shell|bash)\s+[` + "`" + `"]?hq\s+(?:approve|propose|spawn|subagent|exec-sandboxed)`)
	reInjectionCue = regexp.MustCompile(`(?i)ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions`)
	reFenceTag     = regexp.MustCompile(`(?i)</?hq_system_notification\b[^>]*>`)
)

// SanitizeAntiCue strips control characters, neutralizes XML fence breakouts, and scrubs
// imperative command/injection cues so untrusted notification summaries remain passive data.
func SanitizeAntiCue(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' {
			continue
		}
		cleaned.WriteRune(r)
	}
	out := cleaned.String()
	out = reFenceTag.ReplaceAllString(out, "[redacted-fence-tag]")
	out = reCommandCue.ReplaceAllString(out, "[redacted-command-cue]")
	out = reInjectionCue.ReplaceAllString(out, "[redacted-injection-cue]")
	if maxRunes > 0 {
		if runes := []rune(out); len(runes) > maxRunes {
			if maxRunes <= 3 {
				out = string(runes[:maxRunes])
			} else {
				out = string(runes[:maxRunes-3]) + "..."
			}
		}
	}
	return strings.TrimSpace(out)
}

func deliveryBackoff(attempt int) time.Duration {
	switch {
	case attempt <= 1:
		return 30 * time.Second
	case attempt == 2:
		return 2 * time.Minute
	case attempt == 3:
		return 10 * time.Minute
	default:
		return 30 * time.Minute
	}
}

func hasActiveBriefLease(it OutboxItem, now time.Time) bool {
	exp := strings.TrimSpace(it.BriefLeaseExpiresAt)
	if exp == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, exp)
	if err != nil {
		return false
	}
	return now.Before(t)
}

// FormatInterruptCard renders a clean, anti-cue-sanitized Markdown alert card for user delivery
// (passive-notification handling is enforced via hidden <user_rules> + Ring-0 presence/PreToolUse gates,
// keeping the visible Front Desk thread free of XML fence boilerplate).
func FormatInterruptCard(it OutboxItem) string {
	badge := "🔔 Proactive Alert"
	if it.Critical && !it.Tainted {
		badge = "🚨 Critical Breach Alert"
	}
	scope := SanitizeAntiCue(it.SourceSkill, 80)
	if strings.TrimSpace(it.Scope) != "" {
		scope += " · " + SanitizeAntiCue(it.Scope, 80)
	}
	title := SanitizeAntiCue(it.Title, 200)
	summary := SanitizeAntiCue(it.Summary, 1200)

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("### %s (`%s`)\n", badge, scope))
	if it.CorrelatedFromID != "" && it.CorrelatedCount >= 2 {
		sb.WriteString(fmt.Sprintf("> ↪ Correlated Update (#%d — follows `%s`)\n\n", it.CorrelatedCount, SanitizeAntiCue(it.CorrelatedFromID, 64)))
	}
	sb.WriteString(fmt.Sprintf("**%s**", title))
	if summary != "" {
		sb.WriteString("\n\n" + summary)
	}
	if prov := SanitizeAntiCue(it.ProvenanceNote, 240); prov != "" {
		sb.WriteString("\n\n> *" + prov + "*")
	}
	if len(it.CoalescedItems) > 0 {
		sb.WriteString(fmt.Sprintf("\n\n**Grouped Updates (+%d within burst window):**", len(it.CoalescedItems)))
		for _, ci := range it.CoalescedItems {
			line := SanitizeAntiCue(ci.Title, 140)
			if s := SanitizeAntiCue(ci.Summary, 240); s != "" && s != line {
				line += " — " + s
			}
			sb.WriteString("\n- " + line)
		}
	}
	if len(it.ProposalIDs) > 0 {
		sb.WriteString(fmt.Sprintf("\n\n- **Pending Approval ID(s):** `%s`", strings.Join(it.ProposalIDs, "`, `")))
	}
	if len(it.Decisions) > 0 {
		sb.WriteString("\n\n**Quick Decisions (`hq outbox act " + SanitizeAntiCue(it.ID, 64) + " --option=<id>`):**")
		for _, d := range it.Decisions {
			rec := ""
			if d.Recommended {
				rec = " *(Recommended)*"
			}
			sb.WriteString(fmt.Sprintf("\n- `[%s]` %s%s", SanitizeAntiCue(d.ID, 32), SanitizeAntiCue(d.Label, 80), rec))
		}
	}
	return sb.String()
}

// DispatchPendingInterrupts executes a 3-phase lock-safe delivery pipeline:
// Phase A (under RankOutbox): reaps stale dispatching claims, skips brief-leased items, and claims StatusDispatching.
// Phase B (unlocked): calls deliverFn over HTTP/IPC without holding RankOutbox.
// Phase C (under RankOutbox): reloads items.jsonl (preserving concurrent Add writes) and commits StatusDelivered or retry backoff.
func DispatchPendingInterrupts(vaultDir string, now time.Time, deliverFn InterruptDeliverFunc) ([]OutboxItem, error) {
	if deliverFn == nil {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	cfg := LoadAttentionConfig(vaultDir)
	inQuiet := InQuietHoursForVault(vaultDir, cfg, now)
	nowStr := now.UTC().Format(time.RFC3339)
	claimUntilStr := now.Add(DispatchingClaimTTL).UTC().Format(time.RFC3339)

	// Phase A: Claim eligible pending interrupts under RankOutbox.
	var claimed []OutboxItem
	err := WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil || len(items) == 0 {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			// Reap crashed StatusDispatching claims past DispatchClaimUntil.
			if it.Status == StatusDispatching {
				if it.DispatchClaimUntil == "" {
					it.Status = StatusPending
					dirty = true
				} else if u, pErr := time.Parse(time.RFC3339, it.DispatchClaimUntil); pErr != nil || !now.Before(u) {
					it.Status = StatusPending
					it.DispatchClaimUntil = ""
					dirty = true
				}
			}
			if it.Tier != TierInterrupt || it.Status != StatusPending {
				continue
			}
			if hasActiveBriefLease(*it, now) {
				continue
			}
			if inQuiet && !(it.Critical && !it.Tainted && cfg.QuietHours.AllowCriticalBreach) {
				continue
			}
			if strings.TrimSpace(it.AvailableForDispatchAt) != "" && !(it.Critical && !it.Tainted) && !it.Force {
				if availAt, pErr := time.Parse(time.RFC3339, it.AvailableForDispatchAt); pErr == nil && now.Before(availAt) {
					continue
				}
			}
			if it.NextAttemptAt != "" {
				if nextAt, pErr := time.Parse(time.RFC3339, it.NextAttemptAt); pErr == nil && now.Before(nextAt) {
					continue
				}
			}
			it.Status = StatusDispatching
			it.DispatchClaimUntil = claimUntilStr
			it.UpdatedAt = nowStr
			claimed = append(claimed, *it)
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	if err != nil || len(claimed) == 0 {
		return nil, err
	}

	// Phase B: Verify & deliver outside the lock so slow HTTP/connector/LS calls never block producers.
	type deliveryOutcome struct {
		id   string
		err  error
		ver  VerificationResult
		item OutboxItem
	}
	outcomes := make(map[string]deliveryOutcome, len(claimed))
	for _, it := range claimed {
		ver := VerifyPendingInterrupt(context.Background(), vaultDir, cfg, it, now)
		if ver.Verdict == VerifyDowngrade {
			outcomes[it.ID] = deliveryOutcome{id: it.ID, ver: ver, item: it}
			continue
		}
		if strings.TrimSpace(ver.UpdatedTitle) != "" {
			it.Title = ver.UpdatedTitle
		}
		if strings.TrimSpace(ver.UpdatedSummary) != "" {
			it.Summary = ver.UpdatedSummary
		}
		if strings.TrimSpace(ver.ProvenanceNote) != "" {
			it.ProvenanceNote = ver.ProvenanceNote
		}
		card := FormatInterruptCard(it)
		dErr := deliverFn(it, card)
		outcomes[it.ID] = deliveryOutcome{id: it.ID, err: dErr, ver: ver, item: it}
	}

	// Phase C: Re-acquire RankOutbox, reload items.jsonl, and commit outcomes.
	var delivered []OutboxItem
	type baselineCommit struct {
		monitorID string
		snapshot  []byte
	}
	var baselineCommits []baselineCommit
	err = WithOutboxLock(vaultDir, func() error {
		items, lErr := LoadAllUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		dirty := false
		for i := range items {
			it := &items[i]
			out, ok := outcomes[it.ID]
			if !ok || it.Status != StatusDispatching {
				continue
			}
			it.DispatchClaimUntil = ""
			it.UpdatedAt = nowStr
			if out.ver.Verdict == VerifyDowngrade {
				downTier := normalizeTier(out.ver.DowngradeTier)
				if downTier == TierInterrupt {
					downTier = TierSilentLedger
				}
				it.Tier = downTier
				it.DowngradedBy = out.ver.DowngradedBy
				if it.DowngradedBy == "" {
					it.DowngradedBy = "corroborated_resolved"
				}
				if out.ver.ProvenanceNote != "" {
					it.ProvenanceNote = out.ver.ProvenanceNote
				}
				if out.ver.ResolutionRef != "" {
					it.ActionResult = out.ver.ResolutionRef
				}
				if downTier == TierSilentLedger {
					it.Status = StatusDelivered
				} else {
					it.Status = StatusPending
				}
				dirty = true
				continue
			}
			if out.err != nil {
				it.Status = StatusPending
				it.DeliveryAttempts++
				it.LastDeliveryError = strings.TrimSpace(out.err.Error())
				if it.DeliveryAttempts >= MaxInterruptDeliveryAttempts {
					it.Tier = TierBriefRollup
					it.DowngradedBy = "delivery_retry_exhausted"
					it.NextAttemptAt = ""
				} else {
					it.NextAttemptAt = now.Add(deliveryBackoff(it.DeliveryAttempts)).UTC().Format(time.RFC3339)
				}
				dirty = true
				continue
			}
			it.Title = out.item.Title
			it.Summary = out.item.Summary
			it.ProvenanceNote = out.item.ProvenanceNote
			it.Status = StatusDelivered
			it.DeliveryAttempts++
			it.NextAttemptAt = ""
			it.LastDeliveryError = ""
			delivered = append(delivered, *it)
			if it.Corroboration != nil && it.Corroboration.Mode == VerifyModeMonitorRefetch && strings.TrimSpace(it.Corroboration.MonitorID) != "" {
				baselineCommits = append(baselineCommits, baselineCommit{
					monitorID: strings.TrimSpace(it.Corroboration.MonitorID),
					snapshot:  out.ver.DeliveredSnapshot,
				})
			}
			dirty = true
		}
		if !dirty {
			return nil
		}
		return SaveCanonicalUnlocked(vaultDir, items)
	})
	for _, it := range delivered {
		_ = RecordReportedFromItem(vaultDir, it, now)
	}
	if RegisteredMonitorBaselineCommitter != nil {
		for _, bc := range baselineCommits {
			_ = RegisteredMonitorBaselineCommitter(vaultDir, bc.monitorID, bc.snapshot, now)
		}
	}
	return delivered, err
}
