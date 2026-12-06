package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

// CUJ-61: Unified Observability Infrastructure (`internal/obs` + `internal/obs/metrics`),
// Latency Scorecards, Projected Turn Metrics, SLO Checks & Console Surfacing (RFC-0035).
func TestCUJ61_UnifiedObsMetricsLatencyAndSLOs(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	// Seed a realistic brain transcript with LLM & Tool timing + tokens so transcript-projected
	// metrics and turn latency percentiles are verified alongside pushed harness metrics.
	convID := "11111111-2222-3333-4444-555555555555"
	convDir := filepath.Join(filepath.Dir(env.vaultDir), ".brain", convID)
	logsDir := filepath.Join(convDir, ".system_generated", "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	t0 := now.Add(-30 * time.Second).Format(time.RFC3339)
	t1 := now.Add(-28 * time.Second).Format(time.RFC3339)
	t2 := now.Add(-26 * time.Second).Format(time.RFC3339)
	t3 := now.Add(-25 * time.Second).Format(time.RFC3339)
	transcriptPath := filepath.Join(logsDir, "transcript.jsonl")
	transcriptLines := []string{
		fmt.Sprintf(`{"step_index":0,"type":"USER_INPUT","status":"DONE","created_at":%q,"content":"Check unified telemetry"}`, t0),
		fmt.Sprintf(`{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"completed_at":%q,"input_tokens":12000,"cache_read_tokens":48000,"output_tokens":400,"tool_calls":[{"name":"read_file","args":{"Path":"README.md"}}]}`, t1, t1),
		fmt.Sprintf(`{"step_index":2,"type":"GENERIC","status":"DONE","created_at":%q,"content":"Created At: %s\nCompleted At: %s\nShowing lines 1-10"}`, t2, t1, t2),
		fmt.Sprintf(`{"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"completed_at":%q,"input_tokens":1500,"cache_read_tokens":60000,"output_tokens":200,"content":"Done"}`, t3, t3),
	}
	if err := os.WriteFile(transcriptPath, []byte(strings.Join(transcriptLines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Run real hooks & CLI commands so pushed harness metrics flow into memory/obs/metrics/YYYY-MM-DD.jsonl.
	ssIn := fmt.Sprintf(`{"conversationId":%q,"artifactDirectoryPath":%q,"transcriptPath":%q}`, convID, convDir, transcriptPath)
	if out, err := env.run(ssIn, "hook", "session-start"); err != nil {
		t.Fatalf("hook session-start failed: %v (%s)", err, out)
	}
	ptIn := fmt.Sprintf(`{"conversationId":%q,"stepIdx":1,"toolCall":{"name":"read_file","args":{"Path":"README.md"}}}`, convID)
	if out, err := env.run(ptIn, "hook", "pre-tool"); err != nil {
		t.Fatalf("hook pre-tool failed: %v (%s)", err, out)
	}
	stopIn := fmt.Sprintf(`{"conversationId":%q,"artifactDirectoryPath":%q,"transcriptPath":%q,"executionNum":1,"terminationReason":"NO_TOOL_CALL"}`, convID, convDir, transcriptPath)
	if out, err := env.run(stopIn, "hook", "stop"); err != nil {
		t.Fatalf("hook stop failed: %v (%s)", err, out)
	}
	mustRunV3(t, env, "status")
	mustRunV3(t, env, "console")

	// Verify daily JSONL file exists under <vault>/memory/obs/metrics/
	dayFile := metrics.DailyFilePath(env.vaultDir, time.Now().UTC())
	if _, err := os.Stat(dayFile); err != nil {
		t.Fatalf("expected daily metrics JSONL at %s: %v", dayFile, err)
	}

	// 2. Query unified metrics (`hq obs metrics --include-turns --json`) combining pushed harness + projected transcript metrics.
	metricsJSON := mustRunV3(t, env, "obs", "metrics", "--since=24h", "--include-turns", "--json")
	var mRep metrics.QueryReport
	if err := json.Unmarshal([]byte(metricsJSON), &mRep); err != nil {
		t.Fatalf("unmarshal hq obs metrics --json: %v\n%s", err, metricsJSON)
	}
	seen := make(map[string]metrics.MetricSummary, len(mRep.Metrics))
	for _, m := range mRep.Metrics {
		seen[m.Name] = m
	}
	for _, want := range []string{
		"hook.session_start",
		"hook.pre_tool",
		"hook.pre_tool.decision",
		"hook.stop",
		"console.sync",
		"cli.status",
		"agent.turn.uncached_tokens",
		"agent.turn.latency",
	} {
		if _, ok := seen[want]; !ok {
			t.Fatalf("expected metric %q in unified hq obs metrics report, got keys=%v", want, metricNames(mRep.Metrics))
		}
	}

	// 3. Query curated latency scorecard (`hq obs latency --since=24h --json`) joining harness timers + LLM/tool turn percentiles.
	latJSON := mustRunV3(t, env, "obs", "latency", "--since=24h", "--json")
	var latRep obs.LatencyReport
	if err := json.Unmarshal([]byte(latJSON), &latRep); err != nil {
		t.Fatalf("unmarshal hq obs latency --json: %v\n%s", err, latJSON)
	}
	if latRep.Harness.TotalRecords == 0 {
		t.Fatalf("expected harness latency samples > 0, got %+v", latRep.Harness)
	}
	if latRep.TurnSummary == nil || latRep.TurnSummary.Count == 0 || latRep.TurnSummary.ActiveP50Ms <= 0 {
		t.Fatalf("expected transcript-derived TurnSummary with positive ActiveP50Ms, got %+v", latRep.TurnSummary)
	}
	if latRep.TurnSummary.LLMP50Ms <= 0 || latRep.TurnSummary.ToolP50Ms <= 0 {
		t.Fatalf("expected separate LLM and Tool p50 latencies > 0, got %+v", latRep.TurnSummary)
	}

	// 4. Verify `hq doctor` surfaces Harness Telemetry & SLOs and Static Console HTML renders the telemetry card.
	docOut := mustRunV3(t, env, "doctor")
	if !strings.Contains(docOut, "Harness Telemetry & SLOs") {
		t.Fatalf("expected Harness Telemetry & SLOs check in hq doctor, got:\n%s", docOut)
	}
	liveHTMLPath := filepath.Join(env.vaultDir, "living_spaces", "hq-console", "index.html")
	liveHTMLBytes, err := os.ReadFile(liveHTMLPath)
	if err != nil {
		t.Fatalf("read static console HTML: %v", err)
	}
	liveHTML := string(liveHTMLBytes)
	if !strings.Contains(liveHTML, "System Telemetry &amp; Latency (24h)") || !strings.Contains(liveHTML, "Turn p50 (LLM/Tool)") {
		t.Fatalf("expected System Telemetry & Latency card and Turn p50 column in console HTML")
	}
}

func metricNames(list []metrics.MetricSummary) []string {
	out := make([]string, len(list))
	for i, m := range list {
		out[i] = m.Name
	}
	return out
}
