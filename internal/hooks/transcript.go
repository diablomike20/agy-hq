package hooks

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/transcript"
	"github.com/zjshen14/agy-hq/internal/vault"
)

var (
	reBgTaskNoticeLine     = regexp.MustCompile(`(?im)^Tool is running as a background task with task id:\s*([0-9a-zA-Z_-]+/task-\d+)\b`)
	reBgTaskFinishedLine   = regexp.MustCompile(`(?i)(?:Task id\s+"([0-9a-zA-Z_-]+/task-\d+)"\s+(?:finished|was canceled|canceled|failed|completed|exited)|sender=([0-9a-zA-Z_-]+/task-\d+))`)
	reBgTimerDescLine      = regexp.MustCompile(`(?im)^Task Description:\s*Timer:\s*([^,\n]+)`)
	reBgMsgSender          = regexp.MustCompile(`(?i)\bsender=([^\s\]]+)`)
	reBgTaskTerminalStatus = regexp.MustCompile(`(?im)^Task:\s*([0-9a-zA-Z_-]+/task-\d+)\s*\r?\nStatus:\s*(DONE|ERROR|FAILED|CANCELED|CANCELLED|KILLED)\b`)
)

type scheduleTimerCall struct {
	condition string
	duration  time.Duration
}

type pendingTimerMeta struct {
	condition string
	deadline  time.Time
}

func parseScheduleDurationSeconds(raw interface{}) time.Duration {
	switch v := raw.(type) {
	case float64:
		if v > 0 {
			return time.Duration(v * float64(time.Second))
		}
	case int:
		if v > 0 {
			return time.Duration(v) * time.Second
		}
	case int64:
		if v > 0 {
			return time.Duration(v) * time.Second
		}
	case string:
		s := strings.Trim(strings.TrimSpace(v), "\"")
		if s == "" {
			return 0
		}
		var secs float64
		if _, err := fmt.Sscanf(s, "%f", &secs); err == nil && secs > 0 {
			return time.Duration(secs * float64(time.Second))
		}
	}
	return 0
}

func parseTimerDescriptionDuration(raw string) time.Duration {
	compact := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(raw), " ", ""))
	if compact == "" {
		return 0
	}
	if d, err := time.ParseDuration(compact); err == nil && d > 0 {
		return d
	}
	// Handle optional "<N>d..." prefix (e.g. "1d2h") not accepted by time.ParseDuration.
	if idx := strings.IndexByte(compact, 'd'); idx > 0 {
		var days int
		if _, err := fmt.Sscanf(compact[:idx], "%d", &days); err == nil && days > 0 {
			total := time.Duration(days) * 24 * time.Hour
			rest := compact[idx+1:]
			if rest == "" {
				return total
			}
			if rem, err := time.ParseDuration(rest); err == nil && rem >= 0 {
				return total + rem
			}
		}
	}
	return 0
}

type transcriptTurnMetrics struct {
	ToolsUsed                 []string
	FilesModified             []string
	TurnFilesModified         []string // write_file / edit_file paths from the current turn only (sorted)
	LastResponse              string
	CurrentTurnFullResponse   string
	CurrentTurnStartedAt      time.Time
	FirstUserPromptRaw        string
	LastUserPrompt            string
	StepCount                 int
	ToolErrorCount            int
	TurnStepCount             int
	TurnErrorCount            int
	TransientErrors           int
	PreToolDenials            int
	TaintedCmdSeen            bool
	HasPendingBackgroundTasks bool
}

func parseTranscriptTurnMetrics(transcriptPath string, stepStartIdx int) (transcriptTurnMetrics, obs.TurnMetrics) {
	var tm transcriptTurnMetrics
	if transcriptPath == "" {
		return tm, obs.TurnMetrics{}
	}

	toolSet := make(map[string]bool)
	fileSet := make(map[string]bool)
	turnFileSet := make(map[string]bool)
	pendingBgTasks := make(map[string]bool)
	pendingTimers := make(map[string]pendingTimerMeta)
	var queuedScheduleTimers []scheduleTimerCall
	var maxStepTime time.Time

	obsAcc := obs.NewTurnSliceScanner(stepStartIdx)
	lastPlannerHadTools := false
	lastPlannerHadRunCommand := false
	lastPlannerHadSchedule := false
	lastPlannerHadManageTaskList := false
	lastPlannerHadManageTaskStatus := false

	if err := transcript.ScanRawSteps(transcriptPath, 4*1024*1024, func(_ int, step transcript.RawStep) bool {
		obsAcc.ObserveStep(step)
		curIdx := tm.StepCount
		tm.StepCount++
		inCurrentTurn := curIdx >= stepStartIdx
		stepTime := transcript.ParseStepTime(step.CreatedAt)
		if !stepTime.IsZero() && stepTime.After(maxStepTime) {
			maxStepTime = stepTime
		}
		if inCurrentTurn && tm.CurrentTurnStartedAt.IsZero() && !stepTime.IsZero() {
			tm.CurrentTurnStartedAt = stepTime
		}

		if transcript.IsStepError(step.Status, step.Content, lastPlannerHadTools, lastPlannerHadRunCommand) {
			tm.ToolErrorCount++
			if inCurrentTurn {
				tm.TurnErrorCount++
				if transcript.IsTransientExternalError(step.Content) {
					tm.TransientErrors++
				}
			}
		}
		if inCurrentTurn && !transcript.IsReadOnlyFileViewerOutput(step.Content, lastPlannerHadTools, lastPlannerHadRunCommand) && transcript.IsPreToolDenialStep(step.Status, step.Content) {
			tm.PreToolDenials++
		}
		if step.Type == "GENERIC" {
			stUpper := strings.ToUpper(strings.TrimSpace(step.Status))
			isTerminalGeneric := stUpper == "DONE" || stUpper == "CORTEX_STEP_STATUS_DONE" ||
				stUpper == "ERROR" || stUpper == "CORTEX_STEP_STATUS_ERROR"
			if isTerminalGeneric {
				if lastPlannerHadManageTaskList && strings.Contains(step.Content, "No background tasks are currently running") {
					clear(pendingBgTasks)
					clear(pendingTimers)
				}
				if lastPlannerHadManageTaskStatus {
					for _, m := range reBgTaskTerminalStatus.FindAllStringSubmatch(step.Content, -1) {
						if len(m) >= 2 {
							if tid := strings.TrimSpace(m[1]); tid != "" {
								delete(pendingBgTasks, tid)
								delete(pendingTimers, tid)
							}
						}
					}
				}
			}
			if !isTerminalGeneric &&
				!transcript.IsReadOnlyFileViewerOutput(step.Content, lastPlannerHadTools, lastPlannerHadRunCommand || lastPlannerHadSchedule) &&
				!strings.HasPrefix(step.Content, "Command output:") &&
				!strings.Contains(step.Content, "\nCommand output:\n") &&
				!strings.Contains(step.Content, "\nTask Description: Cron:") {
				timerMatch := reBgTimerDescLine.FindStringSubmatch(step.Content)
				for _, m := range reBgTaskNoticeLine.FindAllStringSubmatch(step.Content, -1) {
					if len(m) == 2 {
						if tid := strings.TrimSpace(m[1]); tid != "" {
							pendingBgTasks[tid] = true
							if len(timerMatch) == 2 {
								var meta pendingTimerMeta
								var dur time.Duration
								if len(queuedScheduleTimers) > 0 {
									meta.condition = queuedScheduleTimers[0].condition
									dur = queuedScheduleTimers[0].duration
									queuedScheduleTimers = queuedScheduleTimers[1:]
								}
								if dur <= 0 {
									dur = parseTimerDescriptionDuration(timerMatch[1])
								}
								if dur > 0 && !stepTime.IsZero() {
									meta.deadline = stepTime.Add(dur)
								}
								pendingTimers[tid] = meta
							}
						}
					}
				}
			}
		}
		if step.Type == "SYSTEM_MESSAGE" {
			for _, srcText := range []string{step.Content, step.Source} {
				for _, m := range reBgTaskFinishedLine.FindAllStringSubmatch(srcText, -1) {
					for _, grp := range m[1:] {
						if tid := strings.TrimSpace(grp); tid != "" {
							delete(pendingBgTasks, tid)
							delete(pendingTimers, tid)
						}
					}
				}
			}
			// One-shot schedule timers with TimerCondition ("any" or a specific sender ID) are
			// cancelled silently by the runtime when a matching [Message] arrives without logging
			// a separate Task id ".../task-N" canceled SYSTEM_MESSAGE.
			if len(pendingTimers) > 0 && (strings.Contains(step.Content, "[Message]") || reBgMsgSender.MatchString(step.Content)) {
				sender := ""
				if sm := reBgMsgSender.FindStringSubmatch(step.Content); len(sm) == 2 {
					sender = strings.TrimSpace(sm[1])
				}
				for tid, meta := range pendingTimers {
					cond := strings.TrimSpace(meta.condition)
					if strings.EqualFold(cond, "any") ||
						(cond != "" && !strings.EqualFold(cond, "never") && sender != "" && strings.EqualFold(cond, sender)) {
						delete(pendingBgTasks, tid)
						delete(pendingTimers, tid)
					}
				}
			}
		}
		if step.Type == "USER_INPUT" && strings.TrimSpace(step.Content) != "" {
			if tm.FirstUserPromptRaw == "" {
				if firstCleaned := transcript.CleanUserPrompt(step.Content); firstCleaned != "" {
					tm.FirstUserPromptRaw = firstCleaned
				}
			}
			cleaned := strings.ReplaceAll(step.Content, "<USER_REQUEST>", "")
			cleaned = strings.ReplaceAll(cleaned, "</USER_REQUEST>", "")
			cleaned = strings.TrimSpace(cleaned)
			if cleaned != "" {
				tm.LastUserPrompt = cleaned
			}
		}
		if step.Type == "PLANNER_RESPONSE" {
			if strings.TrimSpace(step.Content) != "" {
				full := strings.TrimSpace(step.Content)
				if inCurrentTurn {
					tm.CurrentTurnFullResponse = store.TruncateRunesWithSuffix(full, 8000, "...")
				}
				tm.LastResponse = store.TruncateRunesWithSuffix(full, 503, "...")
			}
			lastPlannerHadTools = len(step.ToolCalls) > 0
			lastPlannerHadRunCommand = false
			lastPlannerHadSchedule = false
			lastPlannerHadManageTaskList = false
			lastPlannerHadManageTaskStatus = false
			queuedScheduleTimers = queuedScheduleTimers[:0]
		}
		for _, tc := range step.ToolCalls {
			if tc.Name != "" {
				toolSet[tc.Name] = true
			}
			if tc.Name == "run_command" {
				lastPlannerHadRunCommand = true
				if cmdStr, ok := tc.Args["CommandLine"].(string); ok {
					if transcript.IsQuarantinedReadCmd(cmdStr) {
						tm.TaintedCmdSeen = true
					}
				}
			}
			if tc.Name == "schedule" {
				lastPlannerHadSchedule = true
				dur := parseScheduleDurationSeconds(tc.Args["DurationSeconds"])
				cond := ""
				if rawCond, ok := tc.Args["TimerCondition"].(string); ok {
					cond = strings.Trim(strings.TrimSpace(rawCond), "\"")
				}
				hasCron := false
				if rawCron, ok := tc.Args["CronExpression"].(string); ok && strings.Trim(strings.TrimSpace(rawCron), "\"") != "" {
					hasCron = true
				}
				if !hasCron && (dur > 0 || cond != "") {
					queuedScheduleTimers = append(queuedScheduleTimers, scheduleTimerCall{
						condition: cond,
						duration:  dur,
					})
				}
			}
			if tc.Name == "write_file" || tc.Name == "edit_file" {
				if rawP, ok := tc.Args["Path"].(string); ok {
					p := strings.Trim(strings.TrimSpace(rawP), "\"")
					if p != "" {
						fileSet[p] = true
						if inCurrentTurn {
							turnFileSet[p] = true
						}
					}
				}
			}
			if tc.Name == "manage_task" {
				if rawAct, ok := tc.Args["Action"].(string); ok {
					act := strings.Trim(strings.TrimSpace(rawAct), "\"")
					switch {
					case strings.EqualFold(act, "kill"):
						if rawTID, ok := tc.Args["TaskId"].(string); ok {
							if tid := strings.Trim(strings.TrimSpace(rawTID), "\""); tid != "" {
								delete(pendingBgTasks, tid)
								delete(pendingTimers, tid)
							}
						}
					case strings.EqualFold(act, "list"):
						lastPlannerHadManageTaskList = true
					case strings.EqualFold(act, "status"):
						lastPlannerHadManageTaskStatus = true
					}
				}
			}
			if tc.Name == "send_message" {
				if rawMsg, ok := tc.Args["Message"].(string); ok {
					msg := strings.Trim(strings.TrimSpace(rawMsg), "\"")
					if msg != "" {
						if strings.TrimSpace(tm.LastResponse) == "" || len(tm.LastResponse) < 20 {
							tm.LastResponse = store.TruncateRunesWithSuffix(msg, 503, "...")
						}
					}
				}
			}
		}
		return true
	}); err != nil {
		return tm, obs.TurnMetrics{}
	}

	// One-shot schedule timers whose deadline has already elapsed well before the latest recorded
	// transcript step cannot still be running (e.g. if cancelled silently without a completion step).
	if !maxStepTime.IsZero() {
		for tid, meta := range pendingTimers {
			if !meta.deadline.IsZero() && maxStepTime.After(meta.deadline.Add(15*time.Second)) {
				delete(pendingBgTasks, tid)
			}
		}
	}

	tm.HasPendingBackgroundTasks = len(pendingBgTasks) > 0
	if tm.StepCount > stepStartIdx {
		tm.TurnStepCount = tm.StepCount - stepStartIdx
	}
	for k := range toolSet {
		tm.ToolsUsed = append(tm.ToolsUsed, k)
	}
	for k := range fileSet {
		tm.FilesModified = append(tm.FilesModified, k)
	}
	for k := range turnFileSet {
		tm.TurnFilesModified = append(tm.TurnFilesModified, k)
	}
	sort.Strings(tm.TurnFilesModified)
	return tm, obsAcc.Finish()
}

// VerifyTranscript reads a raw conversation transcript via the unified vault digest builder
// and produces a 0-token unbounded ground-truth verification digest.
func VerifyTranscript(target string, vaultDir string) (*TranscriptVerificationDigest, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil, fmt.Errorf("conversation ID or transcript/journal path is required")
	}
	var convID, transcriptPath string
	if info, err := os.Stat(target); err == nil && !info.IsDir() {
		if strings.HasSuffix(strings.ToLower(target), ".json") {
			data, err := os.ReadFile(target)
			if err != nil {
				return nil, err
			}
			var je JournalEntry
			if err := json.Unmarshal(data, &je); err == nil && (je.ConversationID != "" || je.TranscriptPath != "") {
				convID = je.ConversationID
				transcriptPath = je.TranscriptPath
			}
		}
		if transcriptPath == "" && !strings.HasSuffix(strings.ToLower(target), ".json") {
			transcriptPath = target
		}
	}
	if transcriptPath == "" {
		if convID == "" {
			convID = target
		}
		transcriptPath, _ = vault.ResolveConversationTranscriptAndStepStart(vaultDir, convID, time.Time{})
	}
	if transcriptPath == "" {
		return nil, fmt.Errorf("could not resolve transcriptPath for %q", target)
	}
	d, err := vault.BuildTranscriptDigest(vaultDir, convID, transcriptPath, 0, 0, true)
	if err != nil {
		return nil, err
	}
	errs := make([]TranscriptStepError, 0, len(d.Errors))
	for _, e := range d.Errors {
		errs = append(errs, TranscriptStepError{StepIndex: e.StepIndex, Type: e.Type, Summary: e.Summary})
	}
	return &TranscriptVerificationDigest{
		ConversationID:      d.ConversationID,
		TranscriptPath:      d.TranscriptPath,
		TotalSteps:          d.TotalSteps,
		UserInputs:          d.UserInputs,
		ToolsUsed:           d.ToolsUsed,
		FilesModified:       d.FilesModified,
		CommandsExecuted:    d.CommandsExecuted,
		ToolErrorCount:      d.ToolErrorCount,
		Errors:              errs,
		FinalResponse:       d.FinalResponse,
		DiscrepancyWarnings: d.DiscrepancyWarnings,
	}, nil
}
