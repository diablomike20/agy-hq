package obs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/transcript"
)

func TestAntigravityE2ETurnLatencyWaterfallAndAnatomy(t *testing.T) {
	tmp := t.TempDir()
	brainDir := filepath.Join(tmp, "brain")
	convID := "22222222-3333-4444-5555-666666666666"

	// Real Antigravity transcript timing semantics:
	// - PLANNER_RESPONSE.created_at is LLM call START
	// - GENERIC.created_at / "Created At:" is tool start (after LLM finishes)
	// - Parallel tool batch wall time is max(Completed) - min(Created), not sum of tools
	lines := []string{
		`{"step_index":0,"type":"USER_INPUT","source":"USER_EXPLICIT","created_at":"2026-12-06T10:00:00Z","content":"Run checks"}`,
		`{"step_index":1,"type":"SYSTEM_MESSAGE","source":"SYSTEM_SDK","created_at":"2026-12-06T10:00:01Z","content":"SessionStart context"}`,
		`{"step_index":2,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-06T10:00:01Z","input_tokens":160000,"cache_read_tokens":10000,"output_tokens":300,"tool_calls":[{"id":"1","name":"run_command","args":{"CommandLine":"hq status"}}]}`,
		`{"step_index":3,"type":"GENERIC","source":"MODEL","created_at":"2026-12-06T10:00:09Z","content":"Created At: 2026-12-06T10:00:09Z\nCompleted At: 2026-12-06T10:00:11Z\nOutput: ok"}`,
		`{"step_index":4,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-06T10:00:11Z","input_tokens":5000,"cache_read_tokens":165000,"output_tokens":200,"tool_calls":[{"id":"2","name":"read_file","args":{"Path":"a.go"}},{"id":"3","name":"read_file","args":{"Path":"b.go"}}]}`,
		`{"step_index":5,"type":"GENERIC","source":"MODEL","created_at":"2026-12-06T10:00:17Z","content":"Created At: 2026-12-06T10:00:17Z\nCompleted At: 2026-12-06T10:00:18Z\nContent A"}`,
		`{"step_index":6,"type":"GENERIC","source":"MODEL","created_at":"2026-12-06T10:00:17Z","content":"Created At: 2026-12-06T10:00:17Z\nCompleted At: 2026-12-06T10:00:19Z\nContent B"}`,
		`{"step_index":7,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-06T10:00:19Z","input_tokens":4000,"cache_read_tokens":170000,"output_tokens":250,"content":"All checks passed."}`,
	}
	tPath := writeTranscriptFixture(t, brainDir, convID, lines)

	cm, err := ParseTranscriptFile(convID, tPath, "gemini-4-hydrogen-medium", "routine")
	if err != nil {
		t.Fatalf("ParseTranscriptFile failed: %v", err)
	}
	if len(cm.Turns) != 1 {
		t.Fatalf("expected 1 turn, got %d", len(cm.Turns))
	}
	turn := cm.Turns[0]
	if turn.SessionInitMs != 1000 {
		t.Fatalf("SessionInitMs = %d, want 1000", turn.SessionInitMs)
	}
	// Before Stop-hook span closes step 7: LLM #1 (8s) + LLM #2 (6s) = 14s
	if turn.LLMLatencyMs != 14000 {
		t.Fatalf("LLMLatencyMs = %d, want 14000", turn.LLMLatencyMs)
	}
	if turn.FirstLLMLatencyMs != 8000 {
		t.Fatalf("FirstLLMLatencyMs = %d, want 8000", turn.FirstLLMLatencyMs)
	}
	// Tool #1 (2s) + parallel batch max(18,19)-min(17,17) (2s) = 4s (NOT 5s)
	if turn.ToolLatencyMs != 4000 {
		t.Fatalf("ToolLatencyMs = %d, want 4000 (deduplicated parallel batch)", turn.ToolLatencyMs)
	}
	if turn.FinalPlannerAt != "2026-12-06T10:00:19Z" || turn.FinalLLMClosed {
		t.Fatalf("expected unclosed FinalPlannerAt at 10:00:19Z, got at=%q closed=%v", turn.FinalPlannerAt, turn.FinalLLMClosed)
	}
	if st := turn.ToolTimings["read_file"]; st.Count != 2 || st.TotalMs != 3000 || st.MaxMs != 2000 {
		t.Fatalf("unexpected read_file ToolTimingStat: %+v", st)
	}
	if st := turn.ToolTimings["run_command"]; st.Count != 1 || st.TotalMs != 2000 || st.MaxMs != 2000 {
		t.Fatalf("unexpected run_command ToolTimingStat: %+v", st)
	}

	// Verify TurnSliceScanner matches ParseTranscriptFile exactly.
	sc := NewTurnSliceScanner(0)
	_ = transcript.ScanRawSteps(tPath, 4*1024*1024, func(_ int, st transcript.RawStep) bool {
		sc.ObserveStep(st)
		return true
	})
	sliced := sc.Finish()
	if sliced.SessionInitMs != turn.SessionInitMs || sliced.LLMLatencyMs != turn.LLMLatencyMs || sliced.ToolLatencyMs != turn.ToolLatencyMs || sliced.FirstLLMLatencyMs != turn.FirstLLMLatencyMs {
		t.Fatalf("TurnSliceScanner mismatch: got %+v vs ParseTranscriptFile %+v", sliced, turn)
	}

	// Verify Stop-hook JournalModelSpan closes final tool-less PLANNER_RESPONSE (+5s: 10:00:19Z -> 10:00:24Z).
	spans := []JournalModelSpan{{
		ExecNum:   1,
		StepStart: 0,
		StepEnd:   7,
		Model:     "gemini-4-hydrogen-medium",
		Timestamp: "2026-12-06T10:00:24Z",
	}}
	finalDelta, ok := resolveFinalLLMLatencyFromSpans(turn, spans)
	if !ok || finalDelta != 5000 {
		t.Fatalf("resolveFinalLLMLatencyFromSpans = (%d, %v), want (5000, true)", finalDelta, ok)
	}
	turn.LLMLatencyMs += finalDelta
	turn.ActiveLatencyMs = turn.SessionInitMs + turn.LLMLatencyMs + turn.ToolLatencyMs
	turn.FinalLLMClosed = true

	// Verify BuildTurnAnatomy produces ByKind, ByContext (>=150k), ByCache (cold <20% CHR), and TopTools.
	cm.Kind = "front_desk"
	cm.Turns[0] = turn
	idx := &ObsIndex{
		Version:       currentObsIndexVersion,
		Conversations: map[string]ConversationMetrics{convID: cm},
	}
	anat := BuildTurnAnatomy(idx, time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC))
	if anat == nil {
		t.Fatalf("expected non-nil TurnAnatomySummary")
	}
	if anat.Overall.ActiveP50Ms != 24000 || anat.Overall.LLMP50Ms != 19000 || anat.Overall.ToolP50Ms != 4000 || anat.Overall.RoundsP50 != 3 {
		t.Fatalf("unexpected Overall anatomy: %+v", anat.Overall)
	}
	if len(anat.ByKind) != 1 || anat.ByKind[0].Key != "front_desk" {
		t.Fatalf("unexpected ByKind: %+v", anat.ByKind)
	}
	if len(anat.ByContext) != 1 || anat.ByContext[0].Key != ">=150k" {
		t.Fatalf("unexpected ByContext: %+v", anat.ByContext)
	}
	if len(anat.ByCache) != 1 || anat.ByCache[0].Key != "cold (<20% CHR)" {
		t.Fatalf("unexpected ByCache: %+v", anat.ByCache)
	}
	if len(anat.TopTools) != 2 || anat.TopTools[0].Tool != "read_file" || anat.TopTools[1].Tool != "run_command" {
		t.Fatalf("unexpected TopTools: %+v", anat.TopTools)
	}
}

func TestReadLatestContextTokensTailLargeTranscript(t *testing.T) {
	p := filepath.Join(t.TempDir(), "transcript.jsonl")
	var b strings.Builder
	// Write >350 KB of filler GENERIC steps so the initial 256 KB tail seek skips the beginning.
	b.WriteString(`{"step_index":0,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-06T10:00:00Z","input_tokens":50000,"cache_read_tokens":0,"output_tokens":100}` + "\n")
	pad := strings.Repeat("a", 4096)
	for i := 1; i <= 90; i++ {
		b.WriteString(`{"step_index":1,"type":"GENERIC","source":"MODEL","created_at":"2026-12-06T10:00:01Z","content":"` + pad + `"}` + "\n")
	}
	b.WriteString(`{"step_index":91,"type":"PLANNER_RESPONSE","source":"MODEL","created_at":"2026-12-06T10:00:05Z","input_tokens":45000,"cache_read_tokens":120000,"output_tokens":200}` + "\n")
	if err := os.WriteFile(p, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	tok, comp := ReadLatestContextTokensTail(p)
	if tok != 165000 || comp {
		t.Fatalf("ReadLatestContextTokensTail = (%d, %v), want (165000, false)", tok, comp)
	}

	// Append a completed CHECKPOINT and confirm compactedPending flips to true.
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"step_index":92,"type":"CHECKPOINT","source":"SYSTEM","status":"DONE","created_at":"2026-12-06T10:00:08Z"}` + "\n")
	_ = f.Close()

	tok2, comp2 := ReadLatestContextTokensTail(p)
	if tok2 != 0 || !comp2 {
		t.Fatalf("post-checkpoint ReadLatestContextTokensTail = (%d, %v), want (0, true)", tok2, comp2)
	}
}
