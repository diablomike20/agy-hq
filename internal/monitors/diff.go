package monitors

import (
	"fmt"
	"math"
	"strings"
	"time"
)

func containsFold(list []string, target string) bool {
	t := strings.ToLower(strings.TrimSpace(target))
	if t == "" {
		return false
	}
	for _, v := range list {
		if strings.ToLower(strings.TrimSpace(v)) == t {
			return true
		}
	}
	return false
}

// IsTerminalStatus reports whether snap.Status matches any of the Monitor's TerminalStatuses.
func IsTerminalStatus(mon Monitor, snap Snapshot) bool {
	return containsFold(mon.TerminalStatuses, snap.Status)
}

// IsCriticalStatus reports whether snap.Status matches an owner-configured CriticalStatuses entry (Invariant M5).
func IsCriticalStatus(mon Monitor, snap Snapshot) bool {
	return containsFold(mon.CriticalStatuses, snap.Status)
}

func etaDeltaMinutes(prev, cur Snapshot, now time.Time) (int, bool) {
	if prev.DelayMinutes != nil && cur.DelayMinutes != nil {
		diff := int(math.Abs(float64(*cur.DelayMinutes - *prev.DelayMinutes)))
		return diff, true
	}
	tPrev, ok1 := ParseSourceTimestamp(prev.ETA, now)
	tCur, ok2 := ParseSourceTimestamp(cur.ETA, now)
	if ok1 && ok2 {
		diff := int(math.Abs(tCur.Sub(tPrev).Minutes()))
		return diff, true
	}
	return 0, false
}

// EvaluateDelta compares a live Snapshot against Monitor.Baseline (last DELIVERED snapshot).
// Returns (materialChange, humanReason, isCritical).
// Unchanged or sub-threshold snapshots return changed=false (0 tokens, 100% silent).
func EvaluateDelta(mon Monitor, live Snapshot, now time.Time) (changed bool, reason string, isCritical bool) {
	isCritical = IsCriticalStatus(mon, live)

	// First-poll baseline seeding: silent unless AlertOnFirstPoll or status is abnormal (e.g. already cancelled/outage).
	if mon.Baseline == nil {
		abnormals := mon.Delta.AbnormalStatuses
		if len(abnormals) == 0 {
			abnormals = DefaultAbnormalStatuses
		}
		if mon.Delta.AlertOnFirstPoll || containsFold(abnormals, live.Status) {
			return true, fmt.Sprintf("initial state is %q", live.Status), isCritical
		}
		return false, "", false
	}

	base := *mon.Baseline
	var reasons []string

	if mon.Delta.EffectiveAlertOnStatus() && !strings.EqualFold(strings.TrimSpace(base.Status), strings.TrimSpace(live.Status)) {
		reasons = append(reasons, fmt.Sprintf("status %s -> %s", nonEmptyOr(base.Status, "unknown"), nonEmptyOr(live.Status, "unknown")))
	}
	if mon.Delta.EffectiveAlertOnLocation() && strings.TrimSpace(live.Location) != "" && !strings.EqualFold(strings.TrimSpace(base.Location), strings.TrimSpace(live.Location)) {
		if strings.TrimSpace(base.Location) == "" {
			reasons = append(reasons, fmt.Sprintf("location set to %s", live.Location))
		} else {
			reasons = append(reasons, fmt.Sprintf("location %s -> %s", base.Location, live.Location))
		}
	}
	minDelta := mon.Delta.EffectiveMinETADelta()
	if diff, ok := etaDeltaMinutes(base, live, now); ok && diff >= minDelta {
		if base.ETA != "" && live.ETA != "" {
			reasons = append(reasons, fmt.Sprintf("ETA shifted by %dm (%s -> %s)", diff, base.ETA, live.ETA))
		} else {
			reasons = append(reasons, fmt.Sprintf("delay shifted by %dm", diff))
		}
	} else if base.ETA == "" && live.ETA != "" && mon.Delta.AlertOnFirstPoll {
		reasons = append(reasons, fmt.Sprintf("ETA set to %s", live.ETA))
	}

	for _, wf := range mon.Delta.WatchFields {
		bVal := ""
		lVal := ""
		if base.Fields != nil {
			bVal = base.Fields[wf]
		}
		if live.Fields != nil {
			lVal = live.Fields[wf]
		}
		if bVal != lVal {
			reasons = append(reasons, fmt.Sprintf("%s: %s -> %s", wf, nonEmptyOr(bVal, "(none)"), nonEmptyOr(lVal, "(none)")))
		}
	}

	if len(reasons) == 0 {
		return false, "", false
	}
	return true, strings.Join(reasons, "; "), isCritical
}

func nonEmptyOr(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return strings.TrimSpace(s)
}

// FormatMonitorSummary builds a concise, anti-cue-sanitized alert summary from a Snapshot and delta reason.
func FormatMonitorSummary(mon Monitor, snap Snapshot, reason string) string {
	var parts []string
	if reason != "" {
		parts = append(parts, "Change: "+reason)
	}
	if snap.Status != "" {
		parts = append(parts, "Status: "+snap.Status)
	}
	if snap.ETA != "" {
		parts = append(parts, "ETA: "+snap.ETA)
	}
	if snap.Location != "" {
		parts = append(parts, "Location: "+snap.Location)
	}
	if snap.Summary != "" {
		parts = append(parts, snap.Summary)
	}
	if snap.SourceUpdatedAt != "" {
		parts = append(parts, fmt.Sprintf("Source (%s): %s", snap.SourceID, snap.SourceUpdatedAt))
	}
	return strings.Join(parts, " · ")
}
