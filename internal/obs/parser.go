package obs

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/transcript"
)

var (
	reCreatedAtLine      = regexp.MustCompile(`(?m)^Created At:\s*(\S+)`)
	reCompletedAtLine    = regexp.MustCompile(`(?m)^Completed At:\s*(\S+)`)
	reSubagentConvID     = regexp.MustCompile(`"conversationId"\s*:\s*"([0-9a-zA-Z_-]{6,64})"`)
	reFlexibleConvID     = regexp.MustCompile(`\\?"conversation(?:Id|_id)\\?"\s*:\s*\\?"([0-9a-zA-Z_-]{6,64})\\?"`)
	reBgTaskIDLine       = regexp.MustCompile(`(?i)\btask id:\s*([0-9a-zA-Z_-]+/task-\d+)`)
	reFinishedTaskIDLine = regexp.MustCompile(`(?i)(?:Task id\s+"([0-9a-zA-Z_-]+/task-\d+)"\s+finished|sender=([0-9a-zA-Z_-]+/task-\d+))`)
	reStepOutputRef      = regexp.MustCompile(`\.system_generated/steps/(\d+)/output\.txt`)
	reWorkflowDescLine   = regexp.MustCompile(`Workflow\s+"([^"]+)"\s+completed`)
	reSwarmWorkerAssign  = regexp.MustCompile(`(?is)\bsender=([0-9a-fA-F-]{36})\b.*?You have just started\.\s*Your assignment\s*\(recorded on the board as #\d+\s+for\s+@([a-zA-Z0-9_-]+)\):`)
	reSwarmMemberBriefAt = regexp.MustCompile(`(?m)^@([a-zA-Z0-9_-]+)\s+`)
)

// SplitShellSegmentsUnquoted splits cmdLine on unquoted &&, ||, ;, |, &, \n, \r, (, ), or ` separators.
func SplitShellSegmentsUnquoted(cmdLine string) []string {
	var segments []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segments = append(segments, s)
		}
		cur.Reset()
	}

	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if inSingle {
			if ch == '\'' {
				inSingle = false
			}
			cur.WriteByte(ch)
			continue
		}
		if inDouble {
			if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inDouble = false
			}
			cur.WriteByte(ch)
			continue
		}
		switch ch {
		case '\\':
			escaped = true
			cur.WriteByte(ch)
		case '\'':
			inSingle = true
			cur.WriteByte(ch)
		case '"':
			inDouble = true
			cur.WriteByte(ch)
		case ';', '|', '&', '\n', '\r', '(', ')', '`':
			flush()
		default:
			cur.WriteByte(ch)
		}
	}
	flush()
	return segments
}

// tokenizeShellWords extracts unquoted/unwrapped tokens from a single shell segment.
func tokenizeShellWords(seg string) []string {
	var words []string
	var cur strings.Builder
	var quote byte
	inWord := false
	escaped := false

	for i := 0; i < len(seg); i++ {
		c := seg[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			inWord = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else if c == '\\' && quote == '"' {
				escaped = true
			} else {
				cur.WriteByte(c)
			}
			inWord = true
			continue
		}
		if c == '\\' {
			escaped = true
			inWord = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			inWord = true
			continue
		}
		if c == ' ' || c == '\t' || c == '\r' || c == '(' || c == ')' {
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
			continue
		}
		cur.WriteByte(c)
		inWord = true
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}

func isEnvAssignmentToken(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := 0; i < eq; i++ {
		ch := tok[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9' && i > 0) || ch == '_') {
			return false
		}
	}
	return true
}

func stripCommandWrappers(words []string) []string {
	i := 0
	for i < len(words) {
		w := words[i]
		if isEnvAssignmentToken(w) {
			i++
			continue
		}
		base := filepath.Base(w)
		if base == "env" {
			i++
			for i < len(words) {
				opt := words[i]
				if opt == "-u" || opt == "--unset" {
					i += 2
					continue
				}
				if strings.HasPrefix(opt, "-") || isEnvAssignmentToken(opt) {
					i++
					continue
				}
				break
			}
			continue
		}
		if base == "command" || base == "exec" || base == "nohup" {
			i++
			continue
		}
		if base == "timeout" && i+1 < len(words) {
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				i++
			}
			if i < len(words) {
				i++ // duration arg
			}
			continue
		}
		break
	}
	return words[i:]
}

// IsRawAgentAPINewConversationCommand returns true if cmdLine invokes the external agentapi CLI
// to start an ephemeral child worker conversation (excluding hq spawn, hq adopt, and explicit [Task:...]/[Auto] titles,
// and ignoring quoted strings such as git commit messages or echo payloads).
func IsRawAgentAPINewConversationCommand(cmdLine string) bool {
	if strings.TrimSpace(cmdLine) == "" {
		return false
	}
	segments := SplitShellSegmentsUnquoted(cmdLine)
	foundRawAgentAPI := false
	for _, seg := range segments {
		words := stripCommandWrappers(tokenizeShellWords(seg))
		if len(words) < 2 {
			continue
		}
		exe := strings.ToLower(filepath.Base(words[0]))
		if exe == "hq" && (words[1] == "spawn" || words[1] == "adopt") {
			return false
		}
		if exe == "agentapi" || exe == "agentapi.exe" {
			sub := ""
			hasExplicitTaskTitle := false
			for j := 1; j < len(words); j++ {
				arg := words[j]
				if arg == "--title" && j+1 < len(words) {
					tv := words[j+1]
					if strings.HasPrefix(tv, "[Task:") || strings.HasPrefix(tv, "[Auto]") {
						hasExplicitTaskTitle = true
					}
					j++
					continue
				}
				if strings.HasPrefix(arg, "--title=") {
					tv := strings.TrimPrefix(arg, "--title=")
					if strings.HasPrefix(tv, "[Task:") || strings.HasPrefix(tv, "[Auto]") {
						hasExplicitTaskTitle = true
					}
					continue
				}
				if sub == "" && !strings.HasPrefix(arg, "-") {
					sub = arg
				}
			}
			if sub == "new-conversation" {
				if hasExplicitTaskTitle {
					return false
				}
				foundRawAgentAPI = true
			}
		}
	}
	return foundRawAgentAPI
}

type pendingSpawnCall struct {
	stepIdx   int
	createdAt string
	role      string
	model     string
	typeName  string
	workspace string
	prompt    string
}

func isFileViewerStepContent(content string) bool {
	return strings.HasPrefix(content, "Showing lines ") ||
		strings.Contains(content, "\nShowing lines ") ||
		strings.HasPrefix(content, "Made 1 replacement in ") ||
		strings.HasPrefix(content, "Created file ")
}

func expandStepContentWithSiblingOutput(transcriptPath, content string) string {
	if transcriptPath == "" || content == "" {
		return content
	}
	matches := reStepOutputRef.FindAllStringSubmatch(content, 4)
	if len(matches) == 0 {
		return content
	}
	sysGenDir := filepath.Dir(filepath.Dir(transcriptPath))
	if filepath.Base(sysGenDir) != ".system_generated" {
		return content
	}
	var sb strings.Builder
	sb.WriteString(content)
	seen := make(map[string]bool)
	for _, m := range matches {
		if len(m) != 2 {
			continue
		}
		stepNum := m[1]
		if seen[stepNum] {
			continue
		}
		seen[stepNum] = true
		outPath := filepath.Join(sysGenDir, "steps", stepNum, "output.txt")
		f, err := os.Open(outPath)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(f, 2*1024*1024))
		_ = f.Close()
		if len(raw) > 0 {
			sb.WriteByte('\n')
			sb.Write(raw)
		}
	}
	return sb.String()
}

func extractDistinctChildConvIDs(parentConvID, text string) []string {
	parentNorm := strings.ToLower(strings.TrimSpace(parentConvID))
	matches := reFlexibleConvID.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	for _, m := range matches {
		if len(m) != 2 {
			continue
		}
		cid := strings.ToLower(strings.TrimSpace(m[1]))
		if len(cid) < 8 || cid == parentNorm || seen[cid] {
			continue
		}
		if !kernel.IsCanonicalUUID(cid) && !(strings.Contains(cid, "-") && strings.ContainsAny(cid, "0123456789")) {
			continue
		}
		seen[cid] = true
		out = append(out, cid)
	}
	return out
}

func parseCommandLineFromArgs(args map[string]interface{}) string {
	for _, k := range []string{"CommandLine", "commandLine", "command"} {
		if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func parseToolResultTiming(content string) (created, completed time.Time, ok bool) {
	m1 := reCreatedAtLine.FindStringSubmatch(content)
	m2 := reCompletedAtLine.FindStringSubmatch(content)
	if len(m1) == 2 && len(m2) == 2 {
		t1 := transcript.ParseStepTime(m1[1])
		t2 := transcript.ParseStepTime(m2[1])
		if !t1.IsZero() && !t2.IsZero() {
			return t1, t2, true
		}
	}
	return time.Time{}, time.Time{}, false
}

func cleanPromptPreview(raw string) string {
	s := transcript.CleanUserPrompt(raw)
	s = kernel.CleanSystemMessageEnvelope(s)
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	return store.TruncateRunesWithSuffix(s, 160, "...")
}

func extractSwarmStatusModel(content, memberName string) string {
	if memberName == "" || !strings.Contains(content, `"members":[`) {
		return ""
	}
	for _, line := range strings.Split(content, "\n") {
		l := strings.TrimSpace(line)
		if !strings.HasPrefix(l, "{") || !strings.Contains(l, `"members":[`) {
			continue
		}
		var status struct {
			Members []struct {
				Name  string `json:"name"`
				Model string `json:"model"`
			} `json:"members"`
		}
		if json.Unmarshal([]byte(l), &status) == nil {
			for _, m := range status.Members {
				if strings.EqualFold(strings.TrimSpace(m.Name), memberName) && strings.TrimSpace(m.Model) != "" {
					return strings.TrimSpace(m.Model)
				}
			}
		}
	}
	return ""
}

func classifySystemTrigger(content string) string {
	lower := strings.ToLower(content)
	if strings.Contains(content, "[Auto]") || strings.Contains(lower, "cron") || strings.Contains(lower, "scheduled") {
		return "schedule"
	}
	if strings.Contains(lower, "subagent") || strings.Contains(lower, "message from") || strings.Contains(content, "<MESSAGE") {
		return "subagent_callback"
	}
	return "system_wakeup"
}

const (
	maxSingleLLMCallMs    int64 = 300_000
	maxSessionInitMs      int64 = 30_000
	maxSingleToolActionMs int64 = 600_000
)

func clampMs(deltaMs, maxMs int64) int64 {
	if deltaMs <= 0 {
		return 0
	}
	if deltaMs > maxMs {
		return 0
	}
	return deltaMs
}

// turnLatencyTracker accurately splits Antigravity step timestamps into SessionInit, LLM
// inference/thinking, parallel-deduplicated Tool wall time, and ask_question HumanWait.
// In Antigravity transcripts, PLANNER_RESPONSE.created_at marks LLM call START and the first
// subsequent GENERIC step's Created At marks tool start (after the LLM finishes emitting the
// tool call); any positive gap before PLANNER_RESPONSE.created_at is also captured for
// synthetic fixtures that stamp completion time on PLANNER_RESPONSE.
type turnLatencyTracker struct {
	prevEndTime         time.Time
	pendingPlannerStart time.Time
	pendingPlannerPreMs int64
	pendingPlannerTools []string
	toolCursor          int
	hadAskQuestion      bool
	firstLLMDone        bool
	inToolBatch         bool
	batchStart          time.Time
	batchEnd            time.Time
}

func (tr *turnLatencyTracker) reset(startTime time.Time) {
	*tr = turnLatencyTracker{prevEndTime: startTime}
}

func (tr *turnLatencyTracker) recordLLMCall(tm *TurnMetrics, durMs int64) {
	if durMs < 0 {
		durMs = 0
	}
	tm.LLMLatencyMs += durMs
	if !tr.firstLLMDone {
		tm.FirstLLMLatencyMs = durMs
		tr.firstLLMDone = true
	}
	if durMs > tm.LLMCallMaxMs {
		tm.LLMCallMaxMs = durMs
	}
}

func (tr *turnLatencyTracker) flushToolBatch(tm *TurnMetrics) {
	if !tr.inToolBatch {
		return
	}
	if !tr.batchStart.IsZero() && !tr.batchEnd.IsZero() && tr.batchEnd.After(tr.batchStart) {
		durMs := clampMs(tr.batchEnd.Sub(tr.batchStart).Milliseconds(), maxSingleToolActionMs)
		tm.ToolLatencyMs += durMs
		if tr.batchEnd.After(tr.prevEndTime) {
			tr.prevEndTime = tr.batchEnd
		}
	} else if !tr.batchEnd.IsZero() && tr.batchEnd.After(tr.prevEndTime) {
		tr.prevEndTime = tr.batchEnd
	}
	tr.inToolBatch = false
	tr.batchStart = time.Time{}
	tr.batchEnd = time.Time{}
}

func (tr *turnLatencyTracker) closePendingPlanner(tm *TurnMetrics, endTime time.Time) {
	if tr.pendingPlannerStart.IsZero() {
		return
	}
	var postMs int64
	if !endTime.IsZero() && endTime.After(tr.pendingPlannerStart) {
		postMs = clampMs(endTime.Sub(tr.pendingPlannerStart).Milliseconds(), maxSingleLLMCallMs)
	}
	tr.recordLLMCall(tm, tr.pendingPlannerPreMs+postMs)
	tr.pendingPlannerStart = time.Time{}
	tr.pendingPlannerPreMs = 0
}

func (tr *turnLatencyTracker) onSystemMessage(tm *TurnMetrics, stTime time.Time) {
	if tm.PlannerSteps == 0 && !tr.prevEndTime.IsZero() && !stTime.IsZero() && stTime.After(tr.prevEndTime) {
		tm.SessionInitMs += clampMs(stTime.Sub(tr.prevEndTime).Milliseconds(), maxSessionInitMs)
	}
	if !stTime.IsZero() && stTime.After(tr.prevEndTime) {
		tr.prevEndTime = stTime
	}
}

func (tr *turnLatencyTracker) onPlannerResponse(tm *TurnMetrics, st transcript.RawStep, stTime time.Time) {
	tr.flushToolBatch(tm)
	if !tr.pendingPlannerStart.IsZero() {
		tr.closePendingPlanner(tm, stTime)
	}
	var preMs int64
	if !stTime.IsZero() && !tr.prevEndTime.IsZero() && stTime.After(tr.prevEndTime) {
		preMs = clampMs(stTime.Sub(tr.prevEndTime).Milliseconds(), maxSingleLLMCallMs)
	}
	tr.pendingPlannerStart = stTime
	tr.pendingPlannerPreMs = preMs
	tr.pendingPlannerTools = tr.pendingPlannerTools[:0]
	tr.toolCursor = 0
	tr.hadAskQuestion = false
	for _, tc := range st.ToolCalls {
		name := strings.TrimSpace(tc.Name)
		if name == "" {
			name = "unknown"
		}
		tr.pendingPlannerTools = append(tr.pendingPlannerTools, name)
		if name == "ask_question" {
			tr.hadAskQuestion = true
		}
	}
	if len(st.ToolCalls) == 0 {
		tm.FinalPlannerAt = st.CreatedAt
		tm.FinalLLMClosed = false
	} else {
		tm.FinalPlannerAt = ""
	}
	if !stTime.IsZero() && stTime.After(tr.prevEndTime) {
		tr.prevEndTime = stTime
	}
}

func (tr *turnLatencyTracker) onGeneric(tm *TurnMetrics, content string, stTime time.Time) {
	tName := "unknown"
	if tr.toolCursor < len(tr.pendingPlannerTools) {
		tName = tr.pendingPlannerTools[tr.toolCursor]
		tr.toolCursor++
	}
	tStart, tEnd, hasRange := parseToolResultTiming(content)
	if !hasRange {
		tStart = stTime
		tEnd = stTime
	}
	// First GENERIC step after PLANNER_RESPONSE marks LLM completion / tool invocation start.
	if !tr.pendingPlannerStart.IsZero() {
		closeAt := tStart
		if closeAt.IsZero() {
			closeAt = stTime
		}
		tr.closePendingPlanner(tm, closeAt)
	}
	isAsk := tName == "ask_question" || (tr.hadAskQuestion && len(tr.pendingPlannerTools) == 0)
	var durMs int64
	if !tStart.IsZero() && !tEnd.IsZero() && tEnd.After(tStart) {
		durMs = tEnd.Sub(tStart).Milliseconds()
	}
	if isAsk {
		if durMs > 0 {
			tm.HumanWaitMs += durMs
		}
		if !tEnd.IsZero() && tEnd.After(tr.prevEndTime) {
			tr.prevEndTime = tEnd
		}
		return
	}
	clampedDur := clampMs(durMs, maxSingleToolActionMs)
	if hasRange {
		if tm.ToolTimings == nil {
			tm.ToolTimings = make(map[string]ToolTimingStat, 4)
		}
		st := tm.ToolTimings[tName]
		st.Count++
		st.TotalMs += clampedDur
		if clampedDur > st.MaxMs {
			st.MaxMs = clampedDur
		}
		tm.ToolTimings[tName] = st
	}
	if !tr.inToolBatch {
		tr.inToolBatch = true
		tr.batchStart = tStart
		tr.batchEnd = tEnd
	} else {
		if !tStart.IsZero() && (tr.batchStart.IsZero() || tStart.Before(tr.batchStart)) {
			tr.batchStart = tStart
		}
		if !tEnd.IsZero() && (tr.batchEnd.IsZero() || tEnd.After(tr.batchEnd)) {
			tr.batchEnd = tEnd
		}
	}
	if !tEnd.IsZero() && tEnd.After(tr.prevEndTime) {
		tr.prevEndTime = tEnd
	}
}

func (tr *turnLatencyTracker) onBoundaryStep(tm *TurnMetrics, stTime time.Time) {
	tr.flushToolBatch(tm)
	if !tr.pendingPlannerStart.IsZero() {
		tr.closePendingPlanner(tm, stTime)
	}
	if !stTime.IsZero() && stTime.After(tr.prevEndTime) {
		tr.prevEndTime = stTime
	}
}

func (tr *turnLatencyTracker) finish(tm *TurnMetrics) {
	tr.flushToolBatch(tm)
	if !tr.pendingPlannerStart.IsZero() {
		if tr.pendingPlannerPreMs > 0 {
			tr.recordLLMCall(tm, tr.pendingPlannerPreMs)
			tm.FinalLLMClosed = true
		}
		tr.pendingPlannerStart = time.Time{}
		tr.pendingPlannerPreMs = 0
	}
	tm.ActiveLatencyMs = tm.SessionInitMs + tm.LLMLatencyMs + tm.ToolLatencyMs
}

func appendExpandedSpawnEdges(cm *ConversationMetrics, recorded map[string]bool, transcriptPath, convID, content string, matched pendingSpawnCall) {
	expanded := expandStepContentWithSiblingOutput(transcriptPath, content)
	for _, childID := range extractDistinctChildConvIDs(convID, expanded) {
		if recorded[childID] {
			continue
		}
		recorded[childID] = true
		cm.SpawnEdges = append(cm.SpawnEdges, SubagentSpawnEdge{
			StepIndex:            matched.stepIdx,
			ChildConversationID:  childID,
			ParentConversationID: convID,
			Role:                 matched.role,
			TypeName:             matched.typeName,
			PromptPrefix:         matched.prompt,
			CreatedAt:            matched.createdAt,
		})
	}
}

func isCompletedCheckpointStatus(status string) bool {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "", "DONE", "CORTEX_STEP_STATUS_DONE":
		return true
	default:
		return false
	}
}

// ParseTranscriptFile parses an Antigravity transcript.jsonl file into ConversationMetrics,
// extracting per-turn token metrics, 3-part latency, context watermarks, compaction checkpoints,
// and ground-truth invoke_subagent spawn edges.
func ParseTranscriptFile(convID, transcriptPath, model, tier string) (ConversationMetrics, error) {
	cm := ConversationMetrics{
		ConversationID:        convID,
		TranscriptPath:        transcriptPath,
		Model:                 model,
		Tier:                  tier,
		LastCheckpointStepIdx: -1,
	}
	info, err := os.Stat(transcriptPath)
	if err != nil {
		return cm, err
	}
	cm.FileSize = info.Size()
	cm.ModTimeNano = info.ModTime().UnixNano()

	var turns []TurnMetrics
	var curTurn *TurnMetrics
	var curToolSet map[string]bool
	var pendingSpawns []pendingSpawnCall
	var pendingWorkflowCalls []pendingSpawnCall
	var pendingAgentAPICalls []pendingSpawnCall
	pendingWorkflowTasks := make(map[string]pendingSpawnCall)
	pendingAgentAPITasks := make(map[string]pendingSpawnCall)
	recordedEdgeChildren := make(map[string]bool)

	lastPlannerHadTools := false
	lastPlannerHadRunCmd := false
	plannerSinceCheckpoint := 0
	var latTracker turnLatencyTracker

	finishTurn := func(endStepIdx int, endAt string) {
		if curTurn == nil {
			return
		}
		if curTurn.PlannerSteps == 0 && curTurn.GrossTokens == 0 && curTurn.CompactionCount == 0 {
			curTurn = nil
			curToolSet = nil
			return
		}
		latTracker.finish(curTurn)
		if curTurn.StepEndIdx < endStepIdx {
			curTurn.StepEndIdx = endStepIdx
		}
		curTurn.StepCount = curTurn.StepEndIdx - curTurn.StepStartIdx + 1
		if curTurn.StepCount < 1 {
			curTurn.StepCount = 1
		}
		if endAt != "" {
			curTurn.EndedAt = endAt
		}
		denom := curTurn.InputTokens + curTurn.CacheReadTokens
		if denom > 0 {
			curTurn.CacheHitRatio = float64(curTurn.CacheReadTokens) / float64(denom)
		}
		for k := range curToolSet {
			curTurn.ToolsUsed = append(curTurn.ToolsUsed, k)
		}
		sort.Strings(curTurn.ToolsUsed)
		if cm.Model != "" {
			curTurn.Model = cm.Model
			curTurn.ModelTier = routing.ParseModelID(cm.Model).CanonicalTier()
		} else if cm.Tier != "" {
			curTurn.ModelTier = normalizeTier(cm.Tier, "")
		}
		curTurn.QuotaUnits, curTurn.EstCostUSD, curTurn.CacheSavedUSD = ComputeQuotaCostAndSavings(
			curTurn.InputTokens,
			curTurn.CacheReadTokens,
			curTurn.OutputTokens,
			curTurn.Model,
			cm.Tier,
		)
		turns = append(turns, *curTurn)
		curTurn = nil
		curToolSet = nil
	}

	startTurn := func(stepIdx int, createdAt, triggerKind, promptPreview string) {
		curTurn = &TurnMetrics{
			TurnIndex:     len(turns) + 1,
			StepStartIdx:  stepIdx,
			StepEndIdx:    stepIdx,
			StartedAt:     createdAt,
			EndedAt:       createdAt,
			TriggerKind:   triggerKind,
			PromptPreview: promptPreview,
		}
		curToolSet = make(map[string]bool)
	}

	stepCount := 0
	prevCreatedAt := ""
	if scanErr := transcript.ScanRawSteps(transcriptPath, 4*1024*1024, func(_ int, st transcript.RawStep) bool {
		normalizeRawStep(&st)
		i := stepCount
		stepCount++

		if cm.StartedAt == "" && st.CreatedAt != "" {
			cm.StartedAt = st.CreatedAt
		}
		if st.CreatedAt != "" {
			cm.LastActiveAt = st.CreatedAt
		}

		// Determine if this step starts a new turn
		stTime := transcript.ParseStepTime(st.CreatedAt)
		if curTurn == nil {
			trig := "user"
			preview := ""
			if st.Type == "USER_INPUT" {
				preview = cleanPromptPreview(st.Content)
			} else if st.Type == "SYSTEM_MESSAGE" {
				trig = classifySystemTrigger(st.Content)
				preview = cleanPromptPreview(st.Content)
			}
			startTurn(i, st.CreatedAt, trig, preview)
			latTracker.reset(stTime)
		} else if st.Type == "USER_INPUT" && curTurn.PlannerSteps > 0 {
			finishTurn(i-1, prevCreatedAt)
			startTurn(i, st.CreatedAt, "user", cleanPromptPreview(st.Content))
			latTracker.reset(stTime)
		} else if st.Type == "SYSTEM_MESSAGE" && st.Source == "SYSTEM" && curTurn.PlannerSteps > 0 {
			finishTurn(i-1, prevCreatedAt)
			startTurn(i, st.CreatedAt, classifySystemTrigger(st.Content), cleanPromptPreview(st.Content))
			latTracker.reset(stTime)
		}

		curTurn.StepEndIdx = i
		if curTurn.StartedAt == "" && st.CreatedAt != "" {
			curTurn.StartedAt = st.CreatedAt
		}
		if st.CreatedAt != "" {
			curTurn.EndedAt = st.CreatedAt
		}
		if curTurn.PromptPreview == "" && (st.Type == "USER_INPUT" || st.Type == "SYSTEM_MESSAGE") && strings.TrimSpace(st.Content) != "" {
			curTurn.PromptPreview = cleanPromptPreview(st.Content)
			if st.Type == "SYSTEM_MESSAGE" && curTurn.TriggerKind == "user" {
				curTurn.TriggerKind = classifySystemTrigger(st.Content)
			}
		} else if st.Type == "SYSTEM_MESSAGE" && curTurn.PlannerSteps == 0 && strings.HasPrefix(curTurn.PromptPreview, "[swarm] new board message") {
			if nextPrev := cleanPromptPreview(st.Content); nextPrev != "" && !strings.HasPrefix(nextPrev, "[swarm] new board message") {
				curTurn.PromptPreview = nextPrev
			}
		}
		if cm.SwarmMemberName == "" && len(turns) == 0 && stepCount <= 5 && st.Type == "SYSTEM_MESSAGE" {
			cleaned := kernel.CleanSystemMessageEnvelope(st.Content)
			if mm := reSwarmMemberBriefAt.FindStringSubmatch(cleaned); len(mm) == 2 {
				cm.SwarmMemberName = strings.ToLower(strings.TrimSpace(mm[1]))
			}
		}

		// Token metrics on PLANNER_RESPONSE and CHECKPOINT steps
		if st.InputTokens > 0 || st.CacheReadTokens > 0 || st.OutputTokens > 0 {
			curTurn.InputTokens += st.InputTokens
			curTurn.CacheReadTokens += st.CacheReadTokens
			curTurn.OutputTokens += st.OutputTokens
			uncached := st.InputTokens + st.OutputTokens
			gross := st.InputTokens + st.CacheReadTokens + st.OutputTokens
			curTurn.UncachedTokens += uncached
			curTurn.GrossTokens += gross

			ctx := st.InputTokens + st.CacheReadTokens
			if ctx > curTurn.PeakContextTokens {
				curTurn.PeakContextTokens = ctx
			}
			if st.Type == "PLANNER_RESPONSE" && ctx > 0 {
				if cm.CompactedPendingNextTurn {
					cm.PostCompactContextTokens = ctx
				}
				curTurn.CurrentContextTokens = ctx
				curTurn.CompactedPendingNextTurn = false
				cm.CurrentContextTokens = ctx
				cm.CompactedPendingNextTurn = false
			}
		}

		if st.Type == "CHECKPOINT" && isCompletedCheckpointStatus(st.Status) {
			curTurn.CompactionCount++
			curTurn.CurrentContextTokens = 0
			curTurn.CompactedPendingNextTurn = true
			cm.CurrentContextTokens = 0
			cm.CompactedPendingNextTurn = true
			cm.PostCompactContextTokens = 0
			cm.LastCheckpointStepIdx = i
			plannerSinceCheckpoint = 0
		}

		if st.Type == "USER_INPUT" {
			// New turn boundary: clear any unconsumed single-step tool calls from the prior turn.
			pendingSpawns = nil
			pendingWorkflowCalls = nil
			pendingAgentAPICalls = nil
		}

		if st.Type == "SYSTEM_MESSAGE" {
			latTracker.onSystemMessage(curTurn, stTime)
		}

		if st.Type == "PLANNER_RESPONSE" {
			// Clear unconsumed immediate tool results from earlier planner steps before collecting new calls.
			pendingSpawns = nil
			pendingWorkflowCalls = nil
			pendingAgentAPICalls = nil

			if curTurn.PlannerSteps == 0 {
				stepPrompt := st.InputTokens + st.CacheReadTokens
				if stepPrompt > 0 {
					curTurn.FirstStepCHR = float64(st.CacheReadTokens) / float64(stepPrompt)
					if stepPrompt >= 50_000 && curTurn.FirstStepCHR < 0.20 {
						curTurn.ColdStartInputTokens = st.InputTokens
					}
				}
			}

			curTurn.PlannerSteps++
			plannerSinceCheckpoint++
			latTracker.onPlannerResponse(curTurn, st, stTime)

			lastPlannerHadTools = len(st.ToolCalls) > 0
			lastPlannerHadRunCmd = false

			for _, tc := range st.ToolCalls {
				if tc.Name != "" {
					curToolSet[tc.Name] = true
				}
				if tc.Name == "write_file" || tc.Name == "edit_file" {
					curTurn.HasWriteOrEdit = true
				}
				if tc.Name == "run_command" {
					lastPlannerHadRunCmd = true
					cmdLine := parseCommandLineFromArgs(tc.Args)
					if IsRawAgentAPINewConversationCommand(cmdLine) {
						pendingAgentAPICalls = append(pendingAgentAPICalls, pendingSpawnCall{
							stepIdx:   i,
							createdAt: st.CreatedAt,
							typeName:  "agentapi",
							prompt:    cleanPromptPreview(cmdLine),
						})
					}
				}
				if tc.Name == "run_workflow" {
					desc, _ := tc.Args["Description"].(string)
					script, _ := tc.Args["Script"].(string)
					if script == "" {
						script, _ = tc.Args["ScriptPath"].(string)
					}
					pendingWorkflowCalls = append(pendingWorkflowCalls, pendingSpawnCall{
						stepIdx:   i,
						createdAt: st.CreatedAt,
						role:      strings.TrimSpace(desc),
						typeName:  "run_workflow",
						prompt:    cleanPromptPreview(strings.TrimSpace(script)),
					})
				}
				if tc.Name == "invoke_subagent" {
					role, _ := tc.Args["Role"].(string)
					mArg, _ := tc.Args["Model"].(string)
					tName, _ := tc.Args["TypeName"].(string)
					ws, _ := tc.Args["Workspace"].(string)
					pr, _ := tc.Args["Prompt"].(string)
					pendingSpawns = append(pendingSpawns, pendingSpawnCall{
						stepIdx:   i,
						createdAt: st.CreatedAt,
						role:      strings.Trim(strings.TrimSpace(role), "\"'"),
						model:     strings.Trim(strings.TrimSpace(mArg), "\"'"),
						typeName:  strings.Trim(strings.TrimSpace(tName), "\"'"),
						workspace: strings.Trim(strings.TrimSpace(ws), "\"'"),
						prompt:    cleanPromptPreview(strings.Trim(strings.TrimSpace(pr), "\"'")),
					})
				}
			}
		}

		if st.Type == "GENERIC" {
			// Check for tool execution duration & close pending LLM inference span
			latTracker.onGeneric(curTurn, st.Content, stTime)

			// Check for ground-truth invoke_subagent result ("Created the following subagent:\n{\n  \"conversationId\": \"...\"")
			if strings.Contains(st.Content, "Created the following subagent") {
				if m := reSubagentConvID.FindStringSubmatch(st.Content); len(m) == 2 {
					childID := strings.ToLower(strings.TrimSpace(m[1]))
					var matched pendingSpawnCall
					if len(pendingSpawns) > 0 {
						matched = pendingSpawns[0]
						pendingSpawns = pendingSpawns[1:]
					} else {
						matched = pendingSpawnCall{
							stepIdx:   i,
							createdAt: st.CreatedAt,
						}
					}
					recordedEdgeChildren[childID] = true
					cm.SpawnEdges = append(cm.SpawnEdges, SubagentSpawnEdge{
						StepIndex:            matched.stepIdx,
						ChildConversationID:  childID,
						ParentConversationID: convID,
						Role:                 matched.role,
						Model:                matched.model,
						TypeName:             matched.typeName,
						Workspace:            matched.workspace,
						PromptPrefix:         matched.prompt,
						CreatedAt:            matched.createdAt,
					})
				}
			} else if bm := reBgTaskIDLine.FindStringSubmatch(st.Content); len(bm) == 2 {
				taskID := strings.TrimSpace(bm[1])
				if len(pendingWorkflowCalls) > 0 {
					pendingWorkflowTasks[taskID] = pendingWorkflowCalls[0]
					pendingWorkflowCalls = pendingWorkflowCalls[1:]
				} else if len(pendingAgentAPICalls) > 0 {
					pendingAgentAPITasks[taskID] = pendingAgentAPICalls[0]
					pendingAgentAPICalls = pendingAgentAPICalls[1:]
				}
			} else if !isFileViewerStepContent(st.Content) {
				if len(pendingWorkflowCalls) > 0 && (strings.Contains(st.Content, "Workflow ") || reFlexibleConvID.MatchString(st.Content) || reStepOutputRef.MatchString(st.Content)) {
					matched := pendingWorkflowCalls[0]
					pendingWorkflowCalls = pendingWorkflowCalls[1:]
					appendExpandedSpawnEdges(&cm, recordedEdgeChildren, transcriptPath, convID, st.Content, matched)
				} else if len(pendingAgentAPICalls) > 0 && (reFlexibleConvID.MatchString(st.Content) || reStepOutputRef.MatchString(st.Content) || strings.Contains(st.Content, "Command exited")) {
					matched := pendingAgentAPICalls[0]
					pendingAgentAPICalls = pendingAgentAPICalls[1:]
					appendExpandedSpawnEdges(&cm, recordedEdgeChildren, transcriptPath, convID, st.Content, matched)
				}
			}
			if cm.SwarmMemberName != "" && (cm.Model == "" || cm.ModelSource == "" || cm.ModelSource == "fallback") {
				if swModel := extractSwarmStatusModel(st.Content, cm.SwarmMemberName); swModel != "" {
					cm.Model = swModel
					cm.ModelSource = "swarm_status"
				}
			}
		} else if st.Type != "PLANNER_RESPONSE" && st.Type != "SYSTEM_MESSAGE" && !stTime.IsZero() {
			latTracker.onBoundaryStep(curTurn, stTime)
		}

		if st.Type == "SYSTEM_MESSAGE" {
			if cm.SwarmParentConvID == "" && len(turns) == 0 && stepCount <= 5 {
				if sm := reSwarmWorkerAssign.FindStringSubmatch(st.Content); len(sm) == 3 {
					candP := strings.ToLower(strings.TrimSpace(sm[1]))
					if candP != strings.ToLower(strings.TrimSpace(convID)) {
						cm.SwarmParentConvID = candP
						cm.SwarmMemberName = strings.ToLower(strings.TrimSpace(sm[2]))
					}
				}
			}
			var taskID string
			if fm := reFinishedTaskIDLine.FindStringSubmatch(st.Content); len(fm) == 3 {
				if fm[1] != "" {
					taskID = strings.TrimSpace(fm[1])
				} else {
					taskID = strings.TrimSpace(fm[2])
				}
			}
			var matched *pendingSpawnCall
			if taskID != "" {
				if m, ok := pendingWorkflowTasks[taskID]; ok {
					cp := m
					matched = &cp
					delete(pendingWorkflowTasks, taskID)
				} else if m, ok := pendingAgentAPITasks[taskID]; ok {
					cp := m
					matched = &cp
					delete(pendingAgentAPITasks, taskID)
				}
			}
			if matched == nil && !strings.Contains(st.Content, "<MESSAGE") && !strings.Contains(st.Content, "sender=") {
				if wm := reWorkflowDescLine.FindStringSubmatch(st.Content); len(wm) == 2 {
					matched = &pendingSpawnCall{
						stepIdx:   i,
						createdAt: st.CreatedAt,
						role:      strings.TrimSpace(wm[1]),
						typeName:  "run_workflow",
					}
				}
			}
			if matched != nil {
				appendExpandedSpawnEdges(&cm, recordedEdgeChildren, transcriptPath, convID, st.Content, *matched)
			}
		}

		if transcript.IsStepError(st.Status, st.Content, lastPlannerHadTools, lastPlannerHadRunCmd) {
			curTurn.ToolErrorCount++
		}
		prevCreatedAt = st.CreatedAt
		return true
	}); scanErr != nil {
		return cm, scanErr
	}

	if stepCount == 0 {
		return cm, nil
	}
	if curTurn != nil {
		finishTurn(stepCount-1, prevCreatedAt)
	}

	cm.Turns = turns
	cm.PlannerResponsesSinceCheckpoint = plannerSinceCheckpoint
	cm.Self = RollupTurns(turns, stepCount)
	cm.Tree = cm.Self
	return cm, nil
}

// TurnSliceScanner incrementally computes TurnMetrics over JSONL transcript lines for steps[stepStartIdx:]
// so callers that already stream a transcript file can compute turn token/latency metrics in a single pass.
type TurnSliceScanner struct {
	stepStartIdx           int
	idx                    int
	latTracker             turnLatencyTracker
	latStarted             bool
	plannerSinceCheckpoint int
	lastCheckpointStepIdx  int
	tm                     TurnMetrics
}

// NewTurnSliceScanner creates a single-pass TurnMetrics accumulator starting at stepStartIdx.
func NewTurnSliceScanner(stepStartIdx int) *TurnSliceScanner {
	return &TurnSliceScanner{
		stepStartIdx:          stepStartIdx,
		lastCheckpointStepIdx: -1,
	}
}

// ObserveLine feeds one JSONL line from transcript.jsonl into the accumulator.
func (s *TurnSliceScanner) ObserveLine(raw []byte) {
	var st transcript.RawStep
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	s.ObserveStep(st)
}

// ObserveStep feeds an already-decoded RawStep into the accumulator (avoiding duplicate JSON unmarshal).
func (s *TurnSliceScanner) ObserveStep(st transcript.RawStep) {
	normalizeRawStep(&st)
	curIdx := s.idx
	s.idx++

	ctx := st.InputTokens + st.CacheReadTokens
	if st.Type == "CHECKPOINT" && isCompletedCheckpointStatus(st.Status) {
		s.tm.CurrentContextTokens = 0
		s.tm.CompactedPendingNextTurn = true
		s.lastCheckpointStepIdx = curIdx
		s.plannerSinceCheckpoint = 0
	} else if st.Type == "PLANNER_RESPONSE" {
		if ctx > 0 {
			s.tm.CurrentContextTokens = ctx
			s.tm.CompactedPendingNextTurn = false
		}
		s.plannerSinceCheckpoint++
	}

	if curIdx < s.stepStartIdx {
		return
	}

	if s.tm.StartedAt == "" && st.CreatedAt != "" {
		s.tm.StartedAt = st.CreatedAt
	}
	if st.CreatedAt != "" {
		s.tm.EndedAt = st.CreatedAt
	}
	stTime := transcript.ParseStepTime(st.CreatedAt)
	if !s.latStarted {
		s.latTracker.reset(stTime)
		s.latStarted = true
	}

	if st.InputTokens > 0 || st.CacheReadTokens > 0 || st.OutputTokens > 0 {
		s.tm.InputTokens += st.InputTokens
		s.tm.CacheReadTokens += st.CacheReadTokens
		s.tm.OutputTokens += st.OutputTokens
		s.tm.UncachedTokens += st.InputTokens + st.OutputTokens
		s.tm.GrossTokens += st.InputTokens + st.CacheReadTokens + st.OutputTokens
		if ctx > s.tm.PeakContextTokens {
			s.tm.PeakContextTokens = ctx
		}
	}
	if st.Type == "CHECKPOINT" && isCompletedCheckpointStatus(st.Status) {
		s.tm.CompactionCount++
	}
	switch st.Type {
	case "SYSTEM_MESSAGE":
		s.latTracker.onSystemMessage(&s.tm, stTime)
	case "PLANNER_RESPONSE":
		if s.tm.PlannerSteps == 0 && ctx > 0 {
			s.tm.FirstStepCHR = float64(st.CacheReadTokens) / float64(ctx)
		}
		s.tm.PlannerSteps++
		s.latTracker.onPlannerResponse(&s.tm, st, stTime)
	case "GENERIC":
		s.latTracker.onGeneric(&s.tm, st.Content, stTime)
	default:
		if !stTime.IsZero() {
			s.latTracker.onBoundaryStep(&s.tm, stTime)
		}
	}
}

// Finish finalizes derived step range, cache hit ratio, and active latency fields.
func (s *TurnSliceScanner) Finish() TurnMetrics {
	tm := s.tm
	s.latTracker.finish(&tm)
	if s.idx > s.stepStartIdx {
		tm.StepStartIdx = s.stepStartIdx
		tm.StepEndIdx = s.idx - 1
		tm.StepCount = s.idx - s.stepStartIdx
	}
	denom := tm.InputTokens + tm.CacheReadTokens
	if denom > 0 {
		tm.CacheHitRatio = float64(tm.CacheReadTokens) / float64(denom)
	}
	return tm
}

// ParseSingleTurnSlice extracts token, context, compaction, and latency metrics for steps[stepStartIdx:]
// so HandleStop can enrich JournalEntry in O(1) without scanning all conversations.
func ParseSingleTurnSlice(transcriptPath string, stepStartIdx int) TurnMetrics {
	if transcriptPath == "" {
		return TurnMetrics{}
	}
	acc := NewTurnSliceScanner(stepStartIdx)
	_ = transcript.ScanRawSteps(transcriptPath, 4*1024*1024, func(_ int, st transcript.RawStep) bool {
		acc.ObserveStep(st)
		return true
	})
	return acc.Finish()
}

// ReadLatestContextTokensTail reads only the tail of transcriptPath (256 KB -> 1 MB) to extract
// the latest CurrentContextTokens and CompactedPendingNextTurn in <1ms, avoiding multi-MB full-file
// JSON scans on every PreToolUse hook. Falls back to full ParseSingleTurnSlice only if no
// PLANNER_RESPONSE or CHECKPOINT step appears in the tail window.
func ReadLatestContextTokensTail(transcriptPath string) (currentTokens int64, compactedPending bool) {
	if transcriptPath == "" {
		return 0, false
	}
	f, err := os.Open(transcriptPath)
	if err != nil {
		return 0, false
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return 0, false
	}
	size := st.Size()
	if size <= 0 {
		_ = f.Close()
		return 0, false
	}

	scanTailChunk := func(window int64) (tok int64, comp bool, found bool) {
		offset := int64(0)
		if size > window {
			offset = size - window
		}
		if _, sErr := f.Seek(offset, io.SeekStart); sErr != nil {
			return 0, false, false
		}
		buf, rErr := io.ReadAll(f)
		if rErr != nil || len(buf) == 0 {
			return 0, false, false
		}
		// If we seeked mid-file, discard the partial first line.
		if offset > 0 {
			if nl := strings.IndexByte(string(buf), '\n'); nl >= 0 {
				buf = buf[nl+1:]
			} else {
				return 0, false, false
			}
		}
		for len(buf) > 0 {
			var line []byte
			if nl := indexByte(buf, '\n'); nl >= 0 {
				line = buf[:nl]
				buf = buf[nl+1:]
			} else {
				line = buf
				buf = nil
			}
			if len(line) == 0 {
				continue
			}
			// Fast substring pre-filter before json.Unmarshal so GENERIC tool outputs cost ~0ns.
			if !containsAnyBytes(line, []byte("PLANNER_RESPONSE"), []byte("CHECKPOINT")) {
				continue
			}
			var raw transcript.RawStep
			if json.Unmarshal(line, &raw) != nil {
				continue
			}
			normalizeRawStep(&raw)
			if raw.Type == "CHECKPOINT" && isCompletedCheckpointStatus(raw.Status) {
				tok = 0
				comp = true
				found = true
			} else if raw.Type == "PLANNER_RESPONSE" {
				if ctx := raw.InputTokens + raw.CacheReadTokens; ctx > 0 {
					tok = ctx
					comp = false
					found = true
				}
			}
		}
		return tok, comp, found
	}

	for _, win := range []int64{256 * 1024, 1024 * 1024} {
		tok, comp, found := scanTailChunk(win)
		if found || size <= win {
			_ = f.Close()
			return tok, comp
		}
	}
	_ = f.Close()
	tm := ParseSingleTurnSlice(transcriptPath, 0)
	return tm.CurrentContextTokens, tm.CompactedPendingNextTurn
}

func indexByte(b []byte, c byte) int {
	for i, ch := range b {
		if ch == c {
			return i
		}
	}
	return -1
}

func containsAnyBytes(haystack []byte, needles ...[]byte) bool {
	s := string(haystack)
	for _, n := range needles {
		if strings.Contains(s, string(n)) {
			return true
		}
	}
	return false
}

// TranscriptContextState captures a conversation's latest context window size and uncompacted planner activity.
type TranscriptContextState struct {
	CurrentContextTokens            int64
	PlannerResponsesSinceCheckpoint int
	LastCheckpointStepIdx           int
	CompactionCount                 int
}

// InspectTranscriptContextFile streams transcriptPath once via TurnSliceScanner to extract
// current prompt context tokens and uncompacted PLANNER_RESPONSE steps after the latest DONE CHECKPOINT.
func InspectTranscriptContextFile(transcriptPath string) (TranscriptContextState, bool) {
	if transcriptPath == "" {
		return TranscriptContextState{LastCheckpointStepIdx: -1}, false
	}
	acc := NewTurnSliceScanner(0)
	if err := transcript.ScanRawSteps(transcriptPath, 4*1024*1024, func(_ int, st transcript.RawStep) bool {
		acc.ObserveStep(st)
		return true
	}); err != nil {
		return TranscriptContextState{LastCheckpointStepIdx: -1}, false
	}
	tm := acc.Finish()
	return TranscriptContextState{
		CurrentContextTokens:            tm.CurrentContextTokens,
		PlannerResponsesSinceCheckpoint: acc.plannerSinceCheckpoint,
		LastCheckpointStepIdx:           acc.lastCheckpointStepIdx,
		CompactionCount:                 tm.CompactionCount,
	}, true
}

func normalizeRawStep(st *transcript.RawStep) {
	if st == nil {
		return
	}
	if st.TokenUsage != nil {
		if st.InputTokens == 0 {
			st.InputTokens = st.TokenUsage.InputTokens
		}
		if st.CacheReadTokens == 0 {
			st.CacheReadTokens = st.TokenUsage.CacheReadTokens
		}
		if st.OutputTokens == 0 {
			st.OutputTokens = st.TokenUsage.OutputTokens
		}
	}
	for i := range st.ToolCalls {
		if len(st.ToolCalls[i].Args) == 0 && st.ToolCalls[i].ArgumentsJSON != "" {
			var parsed map[string]interface{}
			if json.Unmarshal([]byte(st.ToolCalls[i].ArgumentsJSON), &parsed) == nil {
				st.ToolCalls[i].Args = parsed
			}
		}
	}
}

// FindSpawnEdgeInActiveSpawners inspects recently active spawner transcripts (from active_spawners.json)
// to see if any parent conversation recorded a ground-truth spawn edge (run_workflow, agentapi, or invoke_subagent)
// for childConvID. Reuses obs/index.json cached SpawnEdges when FileSize/ModTimeNano match to stay O(stat).
func FindSpawnEdgeInActiveSpawners(vaultDir, childConvID string) (SubagentSpawnEdge, bool) {
	cid := strings.ToLower(strings.TrimSpace(childConvID))
	if cid == "" {
		return SubagentSpawnEdge{}, false
	}
	spawners := kernel.ListActiveSpawners(vaultDir, 24*time.Hour)
	if len(spawners) == 0 {
		return SubagentSpawnEdge{}, false
	}
	cachedIdx := loadCachedIndex(vaultDir)
	brainDir := resolveBrainDir(vaultDir)
	for _, sp := range spawners {
		spID := strings.ToLower(strings.TrimSpace(sp.ConversationID))
		if spID == "" || spID == cid {
			continue
		}
		tPath := strings.TrimSpace(sp.TranscriptPath)
		if tPath == "" && brainDir != "" {
			tPath = filepath.Join(brainDir, sp.ConversationID, ".system_generated", "logs", "transcript.jsonl")
		}
		if tPath == "" {
			continue
		}
		var edges []SubagentSpawnEdge
		if info, err := os.Stat(tPath); err == nil {
			if cached, ok := cachedIdx.Conversations[spID]; ok &&
				cached.TranscriptPath == tPath &&
				cached.FileSize == info.Size() &&
				cached.ModTimeNano == info.ModTime().UnixNano() {
				edges = cached.SpawnEdges
			}
		}
		if edges == nil {
			cm, err := ParseTranscriptFile(spID, tPath, "", "")
			if err != nil {
				continue
			}
			edges = cm.SpawnEdges
		}
		for _, edge := range edges {
			if strings.ToLower(strings.TrimSpace(edge.ChildConversationID)) == cid {
				if edge.ParentConversationID == "" {
					edge.ParentConversationID = spID
				}
				return edge, true
			}
		}
	}
	return SubagentSpawnEdge{}, false
}
