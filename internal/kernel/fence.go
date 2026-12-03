package kernel

import (
	"fmt"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func isDirectlyFenced(vaultDir, convID string) (string, bool) {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" {
		return "", false
	}
	rec, ok := taint.Check(vaultDir, convID)
	if !ok || !rec.IsFailClosed() {
		return "", false
	}
	return rec.Source, true
}

// IsConversationFenced reports whether convID (or any ancestor conversation in its
// nested_conversations / tasks.json parent chain) has been clamped to fail_closed (RFC-0033 NI-6 / P0-3).
// Must remain lock-free on RankTaint so callers holding RankMemory can query it safely.
func IsConversationFenced(vaultDir, convID string) (string, bool) {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" {
		return "", false
	}
	if src, ok := isDirectlyFenced(vaultDir, convID); ok {
		return src, true
	}
	nestedParents := LoadNestedConversationParents(vaultDir)
	seen := map[string]bool{strings.ToLower(convID): true}
	cur := convID
	for depth := 0; depth < 8 && cur != ""; depth++ {
		var parent string
		low := strings.ToLower(cur)
		if nestedParents != nil {
			parent = strings.TrimSpace(nestedParents[low])
		}
		if parent == "" {
			if task, _, _, found := FindTaskAttemptAnywhere(vaultDir, cur); found {
				parent = strings.TrimSpace(task.ParentConversationID)
			}
		}
		if parent == "" {
			return "", false
		}
		pLow := strings.ToLower(parent)
		if seen[pLow] {
			return "", false
		}
		seen[pLow] = true
		if src, ok := isDirectlyFenced(vaultDir, parent); ok {
			return src, true
		}
		cur = parent
	}
	if cur != "" {
		return "fail_closed:ancestry_depth_exceeded", true
	}
	return "", false
}

// HasSilentDeliveryAutoAttempt reports whether convID is an [Auto] worker (or descendant)
// originating from a `delivery: silent_ledger` schedule (active or recently archived)
// or from the nightly `sleep-consolidate` workflow (RFC-0033 SD-1).
func HasSilentDeliveryAutoAttempt(vaultDir, convID string) (string, bool) {
	convID = strings.TrimSpace(convID)
	if !IsAutoAttempt(vaultDir, convID) {
		return "", false
	}
	nestedParents := LoadNestedConversationParents(vaultDir)
	seen := make(map[string]bool)
	cur := convID
	for depth := 0; depth < 16 && cur != ""; depth++ {
		low := strings.ToLower(cur)
		if seen[low] {
			break
		}
		seen[low] = true
		if evID, ok := events.HasSilentDeliveryForConversation(vaultDir, cur); ok {
			return evID, true
		}
		var next string
		if task, _, _, found := FindTaskAttemptAnywhere(vaultDir, cur); found && strings.TrimSpace(task.ParentConversationID) != "" {
			next = strings.TrimSpace(task.ParentConversationID)
		} else if nestedParents != nil {
			next = strings.TrimSpace(nestedParents[low])
		}
		cur = next
	}
	if IsSleepConsolidateAutoAttempt(vaultDir, convID) {
		return "sleep-consolidate", true
	}
	return "", false
}

// IsAutoAttempt reports whether convID is a background [Auto] attempt OR a nested subagent
// descendant of an [Auto] attempt. Always returns false for the active [HQ] Front Desk and
// ignores interactive SessionID-targeted wake events (RFC-0033 P0-5/P0-2).
func IsAutoAttempt(vaultDir, convID string) bool {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" {
		return false
	}
	if fd, ok := GetFrontDesk(vaultDir); ok && strings.EqualFold(strings.TrimSpace(fd.ConversationID), convID) {
		return false
	}

	nestedParents := LoadNestedConversationParents(vaultDir)
	seen := make(map[string]bool)
	cur := convID
	for depth := 0; depth < 16 && cur != ""; depth++ {
		low := strings.ToLower(cur)
		if seen[low] {
			return false
		}
		seen[low] = true
		if fd, ok := GetFrontDesk(vaultDir); ok && strings.EqualFold(strings.TrimSpace(fd.ConversationID), cur) {
			return false
		}
		if task, _, _, found := FindTaskAttemptAnywhere(vaultDir, cur); found {
			kind := task.EffectiveKind()
			if kind == "auto" {
				return true
			}
			if kind == "task" {
				return false
			}
			if p := strings.TrimSpace(task.ParentConversationID); p != "" {
				cur = p
				continue
			}
		}
		if events.HasAutoConversationInHistory(vaultDir, cur) {
			return true
		}
		if rec, tainted := taint.Check(vaultDir, cur); tainted && (strings.HasPrefix(rec.Source, "spawn_batch") || strings.HasPrefix(rec.Source, "fail_closed:superseded:")) {
			return true
		}
		if nestedParents != nil {
			if p := strings.TrimSpace(nestedParents[low]); p != "" {
				cur = p
				continue
			}
		}
		return false
	}
	return false
}

// IsSleepConsolidateAutoAttempt reports whether convID is an [Auto] attempt (or its descendant)
// running the nightly `sleep-consolidate` schedule.
func IsSleepConsolidateAutoAttempt(vaultDir, convID string) bool {
	convID = strings.TrimSpace(convID)
	if !IsAutoAttempt(vaultDir, convID) {
		return false
	}
	checkOne := func(cid string) bool {
		if leased, err := events.ListLeasedByConversation(vaultDir, cid); err == nil {
			for _, ev := range leased {
				if strings.TrimSpace(ev.SessionID) != "" {
					continue
				}
				if strings.EqualFold(strings.TrimSpace(ev.Skill), "sleep-consolidate") ||
					(ev.Metadata != nil && strings.EqualFold(strings.TrimSpace(ev.Metadata["schedule_id"]), "sleep-consolidate")) {
					return true
				}
			}
		}
		if task, _, _, found := FindTaskAttemptAnywhere(vaultDir, cid); found && task.EffectiveKind() == "auto" {
			slugLow := strings.ToLower(strings.TrimSpace(task.TaskSlug))
			scopeLow := strings.ToLower(strings.TrimSpace(task.Scope))
			titleLow := strings.ToLower(strings.TrimSpace(task.Title))
			if strings.Contains(slugLow, "sleep-consolidate") || strings.Contains(slugLow, "sleep_consolidate") ||
				strings.Contains(scopeLow, "sleep-consolidate") || strings.Contains(titleLow, "sleep-consolidate") {
				return true
			}
		}
		return false
	}

	nestedParents := LoadNestedConversationParents(vaultDir)
	seen := make(map[string]bool)
	cur := convID
	for depth := 0; depth < 16 && cur != ""; depth++ {
		low := strings.ToLower(cur)
		if seen[low] {
			break
		}
		seen[low] = true
		if checkOne(cur) {
			return true
		}
		next := ""
		if task, _, _, found := FindTaskAttemptAnywhere(vaultDir, cur); found && strings.TrimSpace(task.ParentConversationID) != "" {
			next = strings.TrimSpace(task.ParentConversationID)
		} else if nestedParents != nil {
			next = strings.TrimSpace(nestedParents[low])
		}
		cur = next
	}
	return false
}

func collectAutoDescendants(vaultDir, rootConvID string) []string {
	rootLow := strings.ToLower(strings.TrimSpace(rootConvID))
	if rootLow == "" {
		return nil
	}
	childrenOf := make(map[string][]string)
	if nested := LoadNestedConversationParents(vaultDir); nested != nil {
		for child, parent := range nested {
			pLow := strings.ToLower(strings.TrimSpace(parent))
			cLow := strings.ToLower(strings.TrimSpace(child))
			if pLow != "" && cLow != "" && pLow != cLow {
				childrenOf[pLow] = append(childrenOf[pLow], child)
			}
		}
	}
	if tasks, err := ListTasks(vaultDir); err == nil {
		for _, t := range tasks {
			pLow := strings.ToLower(strings.TrimSpace(t.ParentConversationID))
			cID := strings.TrimSpace(t.ConversationID)
			if pLow != "" && cID != "" && !strings.EqualFold(pLow, cID) {
				childrenOf[pLow] = append(childrenOf[pLow], cID)
			}
		}
	}
	var out []string
	visited := map[string]bool{rootLow: true}
	queue := []string{rootLow}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, ch := range childrenOf[cur] {
			chLow := strings.ToLower(strings.TrimSpace(ch))
			if visited[chLow] {
				continue
			}
			visited[chLow] = true
			out = append(out, ch)
			queue = append(queue, chLow)
		}
	}
	return out
}

// FenceAutoAttempt permanently revokes all tool and `hq` CLI access for a superseded or
// timed-out `[Auto]` worker attempt (and any active child subagents it spawned) by clamping
// them to `fail_closed:superseded:<reason>` (RFC-0033 NI-6). Refuses to fence Front Desk or
// any interactive non-`auto` conversation.
func FenceAutoAttempt(vaultDir, convID, reason string, now time.Time) error {
	convID = strings.TrimSpace(convID)
	if convID == "" || strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if fd, ok := GetFrontDesk(vaultDir); ok && strings.EqualFold(strings.TrimSpace(fd.ConversationID), convID) {
		return fmt.Errorf("fence: refusing to fence active Front Desk conversation %s", convID)
	}
	if !IsAutoAttempt(vaultDir, convID) {
		return fmt.Errorf("fence: refusing to fence conversation %s (not a verified [Auto] attempt)", convID)
	}

	cleanReason := sanitizeFenceReason(reason)
	toFence := append([]string{convID}, collectAutoDescendants(vaultDir, convID)...)
	nowStr := now.UTC().Format(time.RFC3339)
	fencedSet := make(map[string]bool, len(toFence))
	newlyFencedRoot := false

	for idx, cid := range toFence {
		if fd, ok := GetFrontDesk(vaultDir); ok && strings.EqualFold(strings.TrimSpace(fd.ConversationID), cid) {
			continue
		}
		if _, already := isDirectlyFenced(vaultDir, cid); !already {
			if err := taint.MarkSession(vaultDir, cid, "fail_closed:superseded:"+cleanReason); err != nil {
				return fmt.Errorf("fence: mark fail_closed for %s: %w", cid, err)
			}
			if idx == 0 {
				newlyFencedRoot = true
			}
		}
		fencedSet[strings.ToLower(strings.TrimSpace(cid))] = true
	}

	_ = UpdateTasks(vaultDir, func(tasks []ActiveTask) ([]ActiveTask, bool, error) {
		changed := false
		for i := range tasks {
			if fencedSet[strings.ToLower(strings.TrimSpace(tasks[i].ConversationID))] {
				if tasks[i].FencedAt == "" {
					tasks[i].FencedAt = nowStr
					tasks[i].FenceReason = cleanReason
					tasks[i].LastUpdatedAt = nowStr
					changed = true
				}
			}
		}
		return tasks, changed, nil
	})

	if newlyFencedRoot {
		_ = AppendActivity(vaultDir, ActivityRecord{
			Timestamp: nowStr,
			Kind:      "auto_attempt_fenced",
			Target:    convID,
			Reason:    cleanReason,
			Summary:   fmt.Sprintf("Fenced superseded [Auto] attempt %s (%s)", shortID(convID), cleanReason),
		})
	}
	return nil
}

func sanitizeFenceReason(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "superseded"
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			b.WriteRune(r)
		case r == ' ' || r == ':' || r == '/':
			b.WriteByte('_')
		}
		if b.Len() >= 48 {
			break
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "superseded"
	}
	return out
}

func shortID(id string) string {
	id = strings.TrimSpace(id)
	if len(id) > 8 {
		return id[:8]
	}
	return id
}
