package hooks

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/vault"
)

const coordinatorHighContextFraction = 0.60

func isSwarmWorkerPayload(payload CommonPayload, extraPrompts ...string) bool {
	checkText := func(s string) bool {
		if s == "" {
			return false
		}
		return strings.Contains(s, "<swarm_worker>") ||
			strings.Contains(s, "Your assignment (recorded on the board as #") ||
			strings.Contains(s, "[swarm] new board message")
	}
	if checkText(payload.LastUserInput) {
		return true
	}
	for _, p := range extraPrompts {
		if checkText(p) {
			return true
		}
	}
	for _, ws := range payload.WorkspacePaths {
		sl := filepath.ToSlash(strings.TrimSpace(ws))
		if strings.Contains(sl, "/worktrees/") && strings.Contains(filepath.Base(sl), "swarm-") {
			return true
		}
	}
	return false
}

func recordPreToolSwarmCall(vaultDir, convID string, args map[string]interface{}) {
	if len(args) == 0 || strings.TrimSpace(convID) == "" {
		return
	}
	action := cleanHookArgScalar(args["action"])
	if !strings.EqualFold(action, "add") {
		return
	}
	baseName := strings.TrimPrefix(strings.ToLower(cleanHookArgScalar(args["name"])), "@")
	if baseName == "" {
		return
	}
	brief := cleanHookArgScalar(args["brief"])

	var names []string
	if rawTasks, ok := args["tasks"].([]interface{}); ok && len(rawTasks) > 0 {
		for i := range rawTasks {
			names = append(names, fmt.Sprintf("%s-%d", baseName, i+1))
		}
	} else if count := parseHookArgInt(args["n"]); count > 1 && count <= 64 {
		for i := 1; i <= count; i++ {
			names = append(names, fmt.Sprintf("%s-%d", baseName, i))
		}
	} else {
		names = []string{baseName}
	}
	_ = kernel.QueuePendingSwarmAdd(vaultDir, convID, names, brief)
}

func cleanHookArgScalar(v interface{}) string {
	switch val := v.(type) {
	case string:
		return strings.Trim(strings.TrimSpace(val), "\"'")
	default:
		return ""
	}
}

func parseHookArgInt(v interface{}) int {
	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case string:
		n, _ := strconv.Atoi(strings.Trim(strings.TrimSpace(val), "\"'"))
		return n
	default:
		return 0
	}
}

func contextNudgeMarkerPath(vaultDir, prefix, convID string) string {
	safe := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, strings.TrimSpace(convID))
	return filepath.Join(vaultDir, "memory", prefix+safe)
}

func clearCompactionNudgeMarkers(vaultDir, convID string) {
	_ = os.Remove(contextNudgeMarkerPath(vaultDir, ".compaction_nudged_", convID))
	_ = os.Remove(contextNudgeMarkerPath(vaultDir, ".coord_ctx60_nudged_", convID))
}

func isContextNudgeFresh(marker string) bool {
	st, err := os.Stat(marker)
	return err == nil && time.Since(st.ModTime()) < 2*time.Hour
}

func markContextNudgeAndSlug(vaultDir, marker, convID string) string {
	_ = os.MkdirAll(filepath.Dir(marker), 0o700)
	_ = os.WriteFile(marker, []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	if t, ok := kernel.FindTaskByConversationID(vaultDir, convID); ok && t.TaskSlug != "" {
		return t.TaskSlug
	}
	return "current-task"
}

// evaluateContextWatermarkNudge checks both the 60% coordinator watermark and 120k pre-compaction
// threshold in a single ParseSingleTurnSlice pass (and 0 passes if both markers are already fresh).
func evaluateContextWatermarkNudge(vaultDir string, payload ToolCallPayload) (string, bool) {
	if strings.TrimSpace(payload.ConversationID) == "" || strings.TrimSpace(payload.TranscriptPath) == "" {
		return "", false
	}
	coordMarker := contextNudgeMarkerPath(vaultDir, ".coord_ctx60_nudged_", payload.ConversationID)
	compMarker := contextNudgeMarkerPath(vaultDir, ".compaction_nudged_", payload.ConversationID)
	coordFresh := isContextNudgeFresh(coordMarker)
	compFresh := isContextNudgeFresh(compMarker)
	if coordFresh && compFresh {
		return "", false
	}
	tm := obs.ParseSingleTurnSlice(payload.TranscriptPath, 0)
	if tm.CompactedPendingNextTurn {
		return "", false
	}
	if !coordFresh {
		ceiling := obs.LoadBudgetConfig(vaultDir).EffectiveContextCeiling()
		highThresh := max(int64(float64(ceiling)*coordinatorHighContextFraction), PreCompactionFlushTokens)
		if tm.CurrentContextTokens >= highThresh {
			slug := markContextNudgeAndSlug(vaultDir, coordMarker, payload.ConversationID)
			pct := (float64(tm.CurrentContextTokens) / float64(ceiling)) * 100.0
			return fmt.Sprintf(
				"⚠️ [Coordinator 60%% Context Watermark]: Context is at %s / %s (%.0f%% of ceiling). Delegate heavy file reads to subagents, save handoff state via `hq progress save --task=%s --goal=\"...\" --done=\"...\" --next=\"...\"`, and consider `/compact` between waves.",
				obs.FormatTokensCompact(tm.CurrentContextTokens),
				obs.FormatTokensCompact(ceiling),
				pct,
				slug,
			), true
		}
	}
	if !compFresh && tm.CurrentContextTokens >= PreCompactionFlushTokens {
		slug := markContextNudgeAndSlug(vaultDir, compMarker, payload.ConversationID)
		return fmt.Sprintf(
			"💡 [Pre-Compaction Checkpoint Nudge]: Context has reached %s tokens (threshold: 120k). Before running `/compact` or ending a long turn, save a structured checkpoint via `./bin/hq progress save --task=%s --goal=\"...\" --done=\"...\" --next=\"...\"` so progress survives compaction.",
			obs.FormatTokensCompact(tm.CurrentContextTokens), slug,
		), true
	}
	return "", false
}

func maybeSaveStopContextProgress(vaultDir string, activeTask kernel.ActiveTask, userPrompt, summary string, filesModified []string, currentCtxTokens int64) {
	if activeTask.TaskSlug == "" {
		return
	}
	ceiling := obs.LoadBudgetConfig(vaultDir).EffectiveContextCeiling()
	highThresh := int64(float64(ceiling) * coordinatorHighContextFraction)
	isHighCtx := currentCtxTokens >= highThresh

	existingCP, _, found, _ := vault.LoadProgress(vaultDir, activeTask.TaskSlug)
	if found && !isHighCtx {
		return
	}
	if found && isHighCtx && existingCP.UpdatedAt != "" {
		if prevTS, err := time.Parse(time.RFC3339, existingCP.UpdatedAt); err == nil && time.Since(prevTS) < 90*time.Second {
			return
		}
	}

	goalText := strings.TrimSpace(existingCP.Goal)
	if goalText == "" {
		goalText = strings.TrimSpace(activeTask.Title)
	}
	if goalText == "" {
		goalText = strings.TrimSpace(userPrompt)
	}
	doneText := strings.TrimSpace(summary)
	if doneText == "" {
		if isHighCtx {
			doneText = fmt.Sprintf("Context reached %s (60%%+ of %s ceiling); auto-refreshed checkpoint from turn journal.", obs.FormatTokensCompact(currentCtxTokens), obs.FormatTokensCompact(ceiling))
		} else {
			doneText = "Context reached 120k+ tokens; auto-checkpointed from turn journal."
		}
	}
	nextText := strings.TrimSpace(existingCP.NextSteps)
	if nextText == "" {
		nextText = "Continue from latest turn journal or refine with `hq progress save`."
	}
	ptrs := strings.Join(filesModified, ", ")
	if ptrs == "" {
		ptrs = existingCP.Pointers
	}
	_, _ = vault.SaveProgress(vaultDir, vault.ProgressCheckpoint{
		TaskSlug:  activeTask.TaskSlug,
		Goal:      goalText,
		Completed: doneText,
		NextSteps: nextText,
		Pointers:  ptrs,
	}, time.Now())
}
