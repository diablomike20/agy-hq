package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/store"
)

// DreamCursor tracks the last committed sleep-consolidate watermark in local/memory/dream_cursor.json.
// It is advanced ONLY on successful `hq memory commit`, never during `--precheck`.
type DreamCursor struct {
	LastCommittedAt string `json:"lastCommittedAt"`
	LastRunConvID   string `json:"lastRunConvId,omitempty"`
}

// DreamPlanOptions configures BuildDreamPlan.
type DreamPlanOptions struct {
	Since   time.Time
	Until   time.Time // Optional strict upper bound for pinned snapshot plans (RFC-0033 P1-3)
	Now     time.Time
	Limit   int
	Compact bool // RFC-0033: replace filesModified array with filesModifiedCount
}

// DreamConversationItem summarizes one salient non-ephemeral, untainted conversation since the last cursor.
type DreamConversationItem struct {
	ConversationID     string   `json:"conversationId"`
	Turns              int      `json:"turns"`
	TotalSteps         int      `json:"totalSteps"`
	FirstStepIdx       int      `json:"firstStepIdx,omitempty"`
	ToolErrors         int      `json:"toolErrors"`
	PreToolDenials     int      `json:"preToolDenials"`
	FilesModified      []string `json:"filesModified,omitempty"`
	FilesModifiedCount int      `json:"filesModifiedCount,omitempty"`
	TranscriptPath     string   `json:"transcriptPath,omitempty"`
	LastTimestamp      string   `json:"lastTimestamp"`
	PromptSample       string   `json:"promptSample,omitempty"`
	Salience           int      `json:"salience"`
}

// DreamPlan is the deterministic, 0-token consolidation blueprint emitted by `hq memory dream-plan`.
type DreamPlan struct {
	GeneratedAt          string                  `json:"generatedAt"`
	Since                string                  `json:"since"`
	CursorLastCommitted  string                  `json:"cursorLastCommitted,omitempty"`
	HasDelta             bool                    `json:"hasDelta"`
	SalientConversations []DreamConversationItem `json:"salientConversations,omitempty"`
	SkippedTaintedTurns  int                     `json:"skippedTaintedTurns"`
	SkippedEphemeralConv int                     `json:"skippedEphemeralConvs"`
	PendingArchiveDays   int                     `json:"pendingArchiveDays"`
	OverdueTTLFactCount  int                     `json:"overdueTTLFactCount"`
	MissingTTLEventFacts []string                `json:"missingTTLEventFacts,omitempty"`
	MemoryOverBudget     bool                    `json:"memoryOverBudget"`
	MemoryLines          int                     `json:"memoryLines"`
	MemoryBytes          int                     `json:"memoryBytes"`
	StaleReferences      []string                `json:"staleReferences,omitempty"`
	WikiAlerts           []string                `json:"wikiAlerts,omitempty"`
	NegativeConstraints  []string                `json:"negativeConstraints,omitempty"`
	PendingRSICount      int                     `json:"pendingRsiCount"`
}

func dreamCursorPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "dream_cursor.json")
}

// LoadDreamCursor reads local/memory/dream_cursor.json lock-free.
func LoadDreamCursor(vaultDir string) DreamCursor {
	var cur DreamCursor
	p := dreamCursorPath(vaultDir)
	if !isRegularNonSymlinkFile(p) {
		return cur
	}
	if b, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(b, &cur)
	}
	return cur
}

// AdvanceDreamCursor atomically persists the committed sleep-consolidate watermark under store.RankMemory.
// Must ONLY be called inside `hq memory commit` after Stage 4 succeeds.
func AdvanceDreamCursor(vaultDir, convID string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	cur := DreamCursor{
		LastCommittedAt: now.UTC().Format(time.RFC3339),
		LastRunConvID:   strings.TrimSpace(convID),
	}
	return withMemoryLock(vaultDir, func() error {
		return store.WriteJSONAtomic(dreamCursorPath(vaultDir), cur, 0o600)
	})
}

// PrecheckLine returns empty string "" when HasDelta == false (required by gatekeeper exit_zero_nonempty)
// or a concise single-line summary (< 200 chars) when consolidation work exists.
func (p *DreamPlan) PrecheckLine() string {
	if p == nil || !p.HasDelta {
		return ""
	}
	line := fmt.Sprintf("dream-delta: convs=%d overdueFacts=%d staleRefs=%d wikiAlerts=%d archiveDays=%d pendingRsi=%d overBudget=%v",
		len(p.SalientConversations),
		p.OverdueTTLFactCount,
		len(p.StaleReferences),
		len(p.WikiAlerts),
		p.PendingArchiveDays,
		p.PendingRSICount,
		p.MemoryOverBudget,
	)
	return store.TruncateRunesWithSuffix(line, 190, "...")
}

type interventionLite struct {
	Timestamp string `json:"timestamp"`
	Decision  string `json:"decision"`
	Dismissed bool   `json:"dismissed,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Proposal  struct {
		ActionType string `json:"actionType"`
		Summary    string `json:"summary"`
	} `json:"proposal"`
}

// BuildDreamPlan builds a deterministic, lock-free consolidation plan for `sleep-consolidate`.
func BuildDreamPlan(vaultDir string, opts DreamPlanOptions) (*DreamPlan, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 15
	}

	cur := LoadDreamCursor(vaultDir)
	since := opts.Since
	if since.IsZero() {
		if ts, ok := parseAnyTimestamp(cur.LastCommittedAt); ok {
			since = ts
		} else {
			since = now.Add(-24 * time.Hour)
		}
	}

	// Build ephemeral conversation set and completed task slugs from tasks.json.
	ephemeralConvs := make(map[string]bool)
	var completedSlugs []string
	if tasks, err := kernel.ListTasks(vaultDir); err == nil {
		for _, t := range tasks {
			if t.Ephemeral && strings.TrimSpace(t.ConversationID) != "" {
				ephemeralConvs[strings.TrimSpace(t.ConversationID)] = true
			}
			st := strings.ToLower(strings.TrimSpace(t.Status))
			if (st == "done" || st == "archived") && strings.TrimSpace(t.TaskSlug) != "" {
				completedSlugs = append(completedSlugs, t.TaskSlug)
			}
		}
	}

	type convAgg struct {
		item         DreamConversationItem
		fileSet      map[string]bool
		hasStepStart bool
		minStepStart int
	}
	byConv := make(map[string]*convAgg)
	skippedTainted := 0
	skippedEphemeralSet := make(map[string]bool)

	// Filter tainted (taint.Check) and ephemeral (hot+cold tasks) conversations up front so
	// SalientCount and limit slots only reflect eligible conversations (RFC-0033 P1-4).
	excludedCache := make(map[string]string)
	isExcluded := func(cid string) string {
		if r, ok := excludedCache[cid]; ok {
			return r
		}
		if ex, reason := IsConversationTaintedOrEphemeral(vaultDir, cid); ex {
			excludedCache[cid] = reason
			return reason
		}
		excludedCache[cid] = ""
		return ""
	}

	_ = WalkJournals(vaultDir, since, false, func(_ string, rec JournalRecord) bool {
		if !opts.Until.IsZero() {
			if ts, ok := parseAnyTimestamp(rec.Timestamp); ok && ts.After(opts.Until) {
				return true
			}
		}
		if rec.TaintedSession {
			skippedTainted++
			return true
		}
		cid := strings.TrimSpace(rec.ConversationID)
		if cid == "" {
			return true
		}
		if ephemeralConvs[cid] {
			skippedEphemeralSet[cid] = true
			return true
		}
		if reason := isExcluded(cid); reason != "" {
			if reason == "ephemeral_task" {
				skippedEphemeralSet[cid] = true
			} else {
				skippedTainted++
			}
			return true
		}

		agg, ok := byConv[cid]
		if !ok {
			agg = &convAgg{
				item: DreamConversationItem{
					ConversationID: cid,
				},
				fileSet: make(map[string]bool),
			}
			byConv[cid] = agg
		}
		agg.item.Turns++
		if !agg.hasStepStart || rec.StepStartIdx < agg.minStepStart {
			agg.minStepStart = rec.StepStartIdx
			agg.hasStepStart = true
		}
		if rec.StepCount > agg.item.TotalSteps {
			agg.item.TotalSteps = rec.StepCount
		}
		agg.item.ToolErrors += rec.TurnErrorCount
		if rec.TurnErrorCount == 0 && rec.ToolErrorCount > agg.item.ToolErrors {
			agg.item.ToolErrors = rec.ToolErrorCount
		}
		agg.item.PreToolDenials += rec.PreToolDenials
		if rec.TranscriptPath != "" {
			agg.item.TranscriptPath = rec.TranscriptPath
		}
		if rec.Timestamp > agg.item.LastTimestamp {
			agg.item.LastTimestamp = rec.Timestamp
		}
		if agg.item.PromptSample == "" && strings.TrimSpace(rec.UserPrompt) != "" {
			agg.item.PromptSample = store.TruncateRunesWithSuffix(strings.Join(strings.Fields(rec.UserPrompt), " "), 140, "…")
		}
		for _, f := range rec.FilesModified {
			f = strings.TrimSpace(f)
			if f != "" && !agg.fileSet[f] {
				agg.fileSet[f] = true
				agg.item.FilesModified = append(agg.item.FilesModified, f)
			}
		}
		return true
	})

	var salient []DreamConversationItem
	for _, agg := range byConv {
		sort.Strings(agg.item.FilesModified)
		agg.item.FilesModifiedCount = len(agg.item.FilesModified)
		if agg.hasStepStart && agg.minStepStart > 0 {
			agg.item.FirstStepIdx = agg.minStepStart
		}
		sal := agg.item.Turns + 2*agg.item.FilesModifiedCount + 2*agg.item.ToolErrors + 3*agg.item.PreToolDenials
		lowerPrompt := strings.ToLower(agg.item.PromptSample)
		for _, cue := range []string{"prefer", "always", "never", "remember", "rule", "convention", "don't", "do not"} {
			if strings.Contains(lowerPrompt, cue) {
				sal += 3
				break
			}
		}
		agg.item.Salience = sal
		if opts.Compact {
			agg.item.FilesModified = nil
		}
		salient = append(salient, agg.item)
	}
	sort.Slice(salient, func(i, j int) bool {
		if salient[i].Salience != salient[j].Salience {
			return salient[i].Salience > salient[j].Salience
		}
		return salient[i].LastTimestamp > salient[j].LastTimestamp
	})
	if len(salient) > limit {
		salient = salient[:limit]
	}

	audit, err := AuditMemory(vaultDir, completedSlugs)
	if err != nil {
		return nil, err
	}

	var wikiAlerts []string
	for _, s := range audit.InvalidTopicHeaders {
		wikiAlerts = append(wikiAlerts, "invalid_header:"+s)
	}
	for _, s := range audit.BrokenTopicLinks {
		wikiAlerts = append(wikiAlerts, "broken_link:"+s)
	}
	for _, s := range audit.DuplicatePlaybookOwners {
		wikiAlerts = append(wikiAlerts, "duplicate_playbook_owner:"+s)
	}
	for _, s := range audit.SkillPlaybookCollisions {
		wikiAlerts = append(wikiAlerts, "skill_playbook_collision:"+s)
	}
	for _, s := range audit.NearDuplicateTopics {
		wikiAlerts = append(wikiAlerts, "near_duplicate_topic:"+s)
	}

	pendingArchiveDays := countHotJournalDaysOlderThan(vaultDir, now.AddDate(0, 0, -DefaultHotArchiveDays))
	negConstraints, pendingRSI := collectDreamConstraintsAndRSI(vaultDir, now.AddDate(0, 0, -30), now, 10)

	hasDelta := len(salient) > 0 ||
		audit.OverdueTTLFactCount > 0 ||
		audit.OverBudget ||
		len(audit.StaleReferences) > 0 ||
		len(wikiAlerts) > 0 ||
		pendingArchiveDays > 0 ||
		pendingRSI > 0

	return &DreamPlan{
		GeneratedAt:          now.UTC().Format(time.RFC3339),
		Since:                since.UTC().Format(time.RFC3339),
		CursorLastCommitted:  cur.LastCommittedAt,
		HasDelta:             hasDelta,
		SalientConversations: salient,
		SkippedTaintedTurns:  skippedTainted,
		SkippedEphemeralConv: len(skippedEphemeralSet),
		PendingArchiveDays:   pendingArchiveDays,
		OverdueTTLFactCount:  audit.OverdueTTLFactCount,
		MissingTTLEventFacts: audit.MissingTTLEventFacts,
		MemoryOverBudget:     audit.OverBudget,
		MemoryLines:          audit.MemoryLines,
		MemoryBytes:          audit.MemoryBytes,
		StaleReferences:      audit.StaleReferences,
		WikiAlerts:           wikiAlerts,
		NegativeConstraints:  negConstraints,
		PendingRSICount:      pendingRSI,
	}, nil
}

func countHotJournalDaysOlderThan(vaultDir string, cutoff time.Time) int {
	journalRoot := filepath.Join(vaultDir, "memory", "journal")
	entries, err := os.ReadDir(journalRoot)
	if err != nil {
		return 0
	}
	cutoffDay := cutoff.UTC().Format("2006-01-02")
	count := 0
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := e.Name()
		if len(name) != 10 || name == "archive" {
			continue
		}
		if _, err := time.Parse("2006-01-02", name); err != nil {
			continue
		}
		if name < cutoffDay {
			count++
		}
	}
	return count
}

func scanInterventionsSince(vaultDir string, since time.Time, fn func(interventionLite)) {
	p := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	if !isRegularNonSymlinkFile(p) {
		return
	}
	_ = store.ScanJSONL[interventionLite](p, 1024*1024, func(rec interventionLite) bool {
		if ts, ok := parseAnyTimestamp(rec.Timestamp); ok && ts.Before(since) {
			return true
		}
		fn(rec)
		return true
	})
}

// collectDreamConstraintsAndRSI gathers recent rejected-proposal / RSI tombstones and counts
// actionable pending RSI work in a single pass over archive.jsonl (lock-free).
func collectDreamConstraintsAndRSI(vaultDir string, since, now time.Time, maxItems int) ([]string, int) {
	var items []string
	seen := make(map[string]bool)
	scanInterventionsSince(vaultDir, since, func(rec interventionLite) {
		if !strings.EqualFold(strings.TrimSpace(rec.Decision), "rejected") || rec.Dismissed {
			return
		}
		if strings.Contains(strings.ToLower(rec.Reason), "expired_dismissed") || strings.Contains(strings.ToLower(rec.Reason), "dismiss") {
			return
		}
		summary := strings.TrimSpace(rec.Proposal.Summary)
		if summary == "" {
			return
		}
		entry := fmt.Sprintf("[%s] %s", strings.TrimSpace(rec.Proposal.ActionType), store.TruncateRunesWithSuffix(summary, 140, "…"))
		key := strings.ToLower(entry)
		if !seen[key] {
			seen[key] = true
			items = append(items, entry)
		}
	})

	pendingCount := 0
	archPath := filepath.Join(vaultDir, "memory", "rsi", "archive.jsonl")
	if isRegularNonSymlinkFile(archPath) {
		type archiveRow struct {
			Status          string `json:"status"`
			Title           string `json:"title"`
			AppliedAt       string `json:"appliedAt"`
			RejectionReason string `json:"rejectionReason"`
			HarmfulCount    int    `json:"harmfulCount"`
		}
		_ = store.ScanJSONL[archiveRow](archPath, 1024*1024, func(rec archiveRow) bool {
			st := strings.ToLower(strings.TrimSpace(rec.Status))
			if st == "canary" && rec.HarmfulCount >= 2 {
				pendingCount++
			}
			if st != "rejected" && st != "reverted" {
				return true
			}
			if ts, ok := parseAnyTimestamp(rec.AppliedAt); ok && ts.Before(since) {
				return true
			}
			title := strings.TrimSpace(rec.Title)
			if title == "" {
				return true
			}
			reasonSuffix := ""
			if r := strings.TrimSpace(rec.RejectionReason); r != "" {
				reasonSuffix = " (" + store.TruncateRunesWithSuffix(r, 60, "…") + ")"
			}
			entry := fmt.Sprintf("[rsi:%s] %s%s", st, store.TruncateRunesWithSuffix(title, 120, "…"), reasonSuffix)
			key := strings.ToLower(entry)
			if !seen[key] {
				seen[key] = true
				items = append(items, entry)
			}
			return true
		})
	}
	if len(items) > maxItems {
		items = items[len(items)-maxItems:]
	}

	obsPath := filepath.Join(vaultDir, "memory", "rsi", "observations.jsonl")
	if isRegularNonSymlinkFile(obsPath) {
		type obsRow struct {
			Status string `json:"status"`
			Origin string `json:"origin"`
		}
		_ = store.ScanJSONL[obsRow](obsPath, 1024*1024, func(ev obsRow) bool {
			if ev.Status == "open" && ev.Origin == "user_correction" {
				pendingCount++
			}
			return true
		})
	}
	hypDir := filepath.Join(vaultDir, "memory", "rsi", "hypotheses")
	if entries, err := os.ReadDir(hypDir); err == nil {
		staleCutoff := now.Add(-7 * 24 * time.Hour)
		for _, e := range entries {
			if e.IsDir() || e.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			b, rErr := os.ReadFile(filepath.Join(hypDir, e.Name()))
			if rErr != nil {
				continue
			}
			var h struct {
				Status    string `json:"status"`
				CreatedAt string `json:"createdAt"`
			}
			if json.Unmarshal(b, &h) == nil && h.Status == "draft" {
				if ts, ok := parseAnyTimestamp(h.CreatedAt); ok && ts.Before(staleCutoff) {
					pendingCount++
				}
			}
		}
	}
	return items, pendingCount
}
