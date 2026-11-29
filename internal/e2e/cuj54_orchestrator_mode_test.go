package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/vault"
)

// CUJ-54: Model-Agnostic Orchestrator Mode — `hq models`, Pinnable `heavy` Tier (`orchestrator` alias),
// Zero-Hook `/swarm` Lineage, `--model=inherit`, & `80%/60%` Budget/Context Guards (RFC-0032).
func TestCUJ54_ModelAgnosticOrchestratorSwarmLineageAndRollout(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	// 1. Fresh `hq init` comments out built-in routing defaults (`source == "builtin"`);
	//    `hq models pin` and `hq models unpin --all` surgically edit `config.yaml` while preserving comments.
	modelsJSON1 := mustRunV3(t, env, "models", "--json")
	var parsedModels1 struct {
		Routing []struct {
			Target  string `json:"target"`
			ModelID string `json:"modelId"`
			Source  string `json:"source"`
		} `json:"routing"`
	}
	if err := json.Unmarshal([]byte(modelsJSON1), &parsedModels1); err != nil {
		t.Fatalf("unmarshal hq models --json: %v\n%s", err, modelsJSON1)
	}
	foundHeavyBuiltin := false
	for _, r := range parsedModels1.Routing {
		if r.Target == "orchestrator" {
			t.Fatalf("expected orchestrator folded into heavy without separate row in hq models, got %+v", parsedModels1.Routing)
		}
		if r.Target == "heavy" && r.ModelID == "gemini-4-neon-high" && r.Source == "builtin" {
			foundHeavyBuiltin = true
		}
		if r.Source != "builtin" {
			t.Fatalf("expected fresh hq init routing target %q to have source=builtin, got %+v", r.Target, r)
		}
	}
	if !foundHeavyBuiltin {
		t.Fatalf("expected heavy -> gemini-4-neon-high (builtin) in hq models, got %+v", parsedModels1.Routing)
	}

	mustRunV3(t, env, "models", "pin", "heavy", "gemini-pro-orchestrator-neon")
	spawnPinnedOut := mustRunV3(t, env, "spawn", "--tier=heavy", "--task=coord-pinned", "--dry-run", "--prompt=Coordinate slices")
	if !strings.Contains(spawnPinnedOut, "--model=gemini-pro-orchestrator-neon") {
		t.Fatalf("expected pinned composite model without -high suffix, got:\n%s", spawnPinnedOut)
	}

	mustRunV3(t, env, "models", "unpin", "--all")
	cfgAfterBytes, err := os.ReadFile(filepath.Join(env.vaultDir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(cfgAfterBytes), "# Built-in tier defaults live in internal/routing") {
		t.Fatalf("expected comments preserved in config.yaml after hq models unpin --all, got:\n%s", string(cfgAfterBytes))
	}

	// 2. `--tier=heavy` (and compatibility `--orchestrator`) default to `gemini-4-neon-high`, and `hq subagent --model=inherit` inherits parent journal model.
	spawnHeavyOut := mustRunV3(t, env, "spawn", "--tier=heavy", "--task=coord-clean", "--dry-run", "--prompt=Coordinate wave build")
	if !strings.Contains(spawnHeavyOut, "--model=gemini-4-neon-high") {
		t.Fatalf("expected default --tier=heavy dry-run on gemini-4-neon-high, got:\n%s", spawnHeavyOut)
	}

	coordConv := "1083238f-8dd3-43b8-97e9-cf9dbbf69172"
	now := time.Now()
	t0, t1, t2, _ := sameLocalDayTurnTimestamps(now)
	todayStr := now.Format("2006-01-02")
	jDir := filepath.Join(env.vaultDir, "memory", "journal", todayStr)
	if err := os.MkdirAll(jDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jDir, coordConv+"-1.json"), []byte(
		fmt.Sprintf(`{"timestamp":%q,"conversationId":%q,"executionNum":1,"modelName":"gemini-4-neon-high","stepStartIdx":0,"stepCount":2}`, t0, coordConv),
	), 0o644); err != nil {
		t.Fatal(err)
	}
	inheritOut := mustRunV3(t, env, "subagent", "--parent="+coordConv, "--model=inherit", "--depth=medium", "--role=[standard] agy-hq: Builder", "--dry-run", "--prompt=Implement slice")
	if !strings.Contains(inheritOut, "--model=gemini-4-neon-medium") {
		t.Fatalf("expected --model=inherit --depth=medium to resolve parent journal model to gemini-4-neon-medium, got:\n%s", inheritOut)
	}

	// 3. `/swarm` worker vacant-desk non-claim guard + 0-hook `/swarm` lineage (`SYSTEM_MESSAGE` sender + PreToolUse `swarm` queue)
	swarmWorkerConv := "9455348f-b868-47e0-b5c9-4b9c3cb7d1a3"
	swarmSSPayload := fmt.Sprintf(`{"conversationId":%q,"artifactDirectoryPath":%q,"lastUserInput":"<swarm_worker>You have just started. Your assignment (recorded on the board as #2 for @kernel-ws):</swarm_worker>"}`,
		swarmWorkerConv, filepath.Join(t.TempDir(), "swarm-art"))
	if _, err := env.run(swarmSSPayload, "hook", "session-start"); err != nil {
		t.Fatalf("swarm worker session-start failed: %v", err)
	}
	if _, claimed := kernel.GetFrontDesk(env.vaultDir); claimed {
		t.Fatalf("expected <swarm_worker> session NOT to claim vacant [HQ] Front Desk")
	}

	// Coordinator records `swarm{action:"add"}` in PreToolUse
	swarmAddPayload := fmt.Sprintf(`{"conversationId":%q,"toolCall":{"name":"swarm","args":{"action":"add","name":"kernel-ws","brief":"Audit internal/kernel and internal/routing"}}}`, coordConv)
	swarmAddOut, err := env.run(swarmAddPayload, "hook", "pre-tool")
	if err != nil || !strings.Contains(swarmAddOut, `"decision":"allow"`) {
		t.Fatalf("expected PreToolUse allow on swarm add, got err=%v out=%s", err, swarmAddOut)
	}

	if err := kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug:       "agy-hq-swarm-refactor",
		Title:          "[Task:agy-hq] Swarm Refactor (orchestrator/gemini-4-neon-high)",
		Kind:           "task",
		Scope:          "agy-hq",
		Tier:           "standard",
		Model:          "gemini-4-neon-high",
		ConversationID: coordConv,
		CreatedAt:      t0,
		LastUpdatedAt:  t1,
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}

	brainDir := filepath.Join(filepath.Dir(env.vaultDir), ".brain")
	mkTranscript := func(cid, body string) string {
		dir := filepath.Join(brainDir, cid, ".system_generated", "logs")
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			t.Fatal(mkErr)
		}
		p := filepath.Join(dir, "transcript.jsonl")
		if wErr := os.WriteFile(p, []byte(body), 0o644); wErr != nil {
			t.Fatal(wErr)
		}
		return p
	}

	coordTrPath := mkTranscript(coordConv, strings.Join([]string{
		fmt.Sprintf(`{"step_index":0,"type":"USER_INPUT","status":"DONE","created_at":%q,"content":"Turn 1 setup"}`, t0),
		fmt.Sprintf(`{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"completed_at":%q,"input_tokens":50000,"cache_read_tokens":0,"output_tokens":1000}`, t0, t0),
		fmt.Sprintf(`{"step_index":2,"type":"USER_INPUT","status":"DONE","created_at":%q,"content":"/swarm refactor slices"}`, t1),
		fmt.Sprintf(`{"step_index":3,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"completed_at":%q,"input_tokens":310000,"cache_read_tokens":0,"output_tokens":2000,"content":"Merged all 4 swarm slices cleanly"}`, t1, t2),
	}, "\n")+"\n")

	// Swarm worker has ZERO journal files (`0` Stop hooks) and starts with real Antigravity `<SYSTEM_MESSAGE>` assignment
	_ = mkTranscript(swarmWorkerConv, strings.Join([]string{
		fmt.Sprintf(`{"step_index":0,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","created_at":%q,"content":"The following is a <SYSTEM_MESSAGE> not actually sent by the user. It is provided by the system as important information to pay attention to.\n\n<SYSTEM_MESSAGE>\n[Message] timestamp=%s sender=6cee4cd3-5014-43ab-99cc-69dc86c7ac0c priority=MESSAGE_PRIORITY_HIGH content=[swarm] new board message #2\n</SYSTEM_MESSAGE>"}`, t1, t1),
		fmt.Sprintf(`{"step_index":1,"source":"SYSTEM","type":"SYSTEM_MESSAGE","status":"DONE","created_at":%q,"content":"The following is a <SYSTEM_MESSAGE> not actually sent by the user. It is provided by the system as important information to pay attention to.\n\n<SYSTEM_MESSAGE>\n[Message] timestamp=%s sender=%s priority=MESSAGE_PRIORITY_HIGH content=You have just started. Your assignment (recorded on the board as #2 for @kernel-ws):\nAudit internal/kernel and internal/routing.\n</SYSTEM_MESSAGE>"}`, t1, t1, coordConv),
		fmt.Sprintf(`{"step_index":2,"source":"MODEL","type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"completed_at":%q,"input_tokens":20000,"cache_read_tokens":80000,"output_tokens":2000}`, t1, t2),
		fmt.Sprintf(`{"step_index":3,"source":"MODEL","type":"GENERIC","status":"DONE","created_at":%q,"content":"{\"members\":[{\"name\":\"kernel-ws\",\"role\":\"worker\",\"model\":\"gemini-4-neon-high\"}]}"}`, t2),
	}, "\n")+"\n")

	mustRunV3(t, env, "obs", "reconcile")
	inspectJSON := mustRunV3(t, env, "obs", "inspect", coordConv, "--children", "--json")
	var inspectRep struct {
		Conversation obs.ConversationMetrics   `json:"conversation"`
		Children     []obs.ConversationMetrics `json:"children"`
	}
	if err := json.Unmarshal([]byte(inspectJSON), &inspectRep); err != nil {
		t.Fatalf("unmarshal obs inspect: %v\n%s", err, inspectJSON)
	}
	if len(inspectRep.Children) != 1 || inspectRep.Children[0].ConversationID != swarmWorkerConv {
		t.Fatalf("expected 0-hook /swarm worker %s linked as child of %s, got %+v", swarmWorkerConv, coordConv, inspectRep.Children)
	}
	swChild := inspectRep.Children[0]
	if swChild.Kind != "nested_subagent" || strings.Contains(swChild.Title, "SYSTEM_MESSAGE") || !strings.Contains(swChild.Title, "Swarm @kernel-ws") || swChild.Model != "gemini-4-neon-high" {
		t.Fatalf("expected clean nested_subagent Swarm @kernel-ws on gemini-4-neon-high, got %+v", swChild)
	}

	// 4. Verify 60% (`>= 307.2k / 512k`) Coordinator Context Watermark nudge + Stop-hook auto `hq progress` refresh,
	//    plus 80% daily deep-budget soft StepDown (`deep -> heavy` unless `--force` or `--tier=deep`).
	pre60Payload := fmt.Sprintf(`{"conversationId":%q,"transcriptPath":%q,"toolCall":{"name":"run_command","args":{"CommandLine":"go version"}}}`, coordConv, coordTrPath)
	pre60Out, err := env.run(pre60Payload, "hook", "pre-tool")
	if err != nil || !strings.Contains(pre60Out, "Coordinator 60% Context Watermark") {
		t.Fatalf("expected 60%% Coordinator Context Watermark nudge at 310k/512k, got err=%v out=%s", err, pre60Out)
	}

	// Seed an older Wave-1 progress checkpoint (>2m old) and verify Stop at 310k refreshes it automatically
	_, _ = vault.SaveProgress(env.vaultDir, vault.ProgressCheckpoint{
		TaskSlug:  "agy-hq-swarm-refactor",
		Goal:      "Refactor slices",
		Completed: "Wave 1 scouts only",
		NextSteps: "Run Wave 2",
	}, now.Add(-10*time.Minute))
	stopPayload := fmt.Sprintf(`{"conversationId":%q,"transcriptPath":%q,"modelName":"gemini-4-neon-high","lastResponse":"Merged all 4 swarm slices cleanly"}`, coordConv, coordTrPath)
	if _, err := env.run(stopPayload, "hook", "stop"); err != nil {
		t.Fatalf("stop hook failed: %v", err)
	}
	cpAfter, _, foundCP, _ := vault.LoadProgress(env.vaultDir, "agy-hq-swarm-refactor")
	if !foundCP || !strings.Contains(cpAfter.Completed, "Merged all 4 swarm slices cleanly") {
		t.Fatalf("expected Stop hook at >=60%% context to refresh existing Wave-1 checkpoint, got %+v", cpAfter)
	}

	// Seed a `deep` turn at 85% of a 1M deep budget -> inferred RFC steps down to `gemini-4-neon-high`, while `--force` keeps `gemini-4-carbon-high`
	if err := obs.SaveBudgetConfig(env.vaultDir, obs.BudgetConfig{
		DailyUncachedBudget:     10_000_000,
		DailyDeepUncachedBudget: 1_000_000,
	}); err != nil {
		t.Fatal(err)
	}
	deepConv := "22222222-3333-4444-8555-666666666666"
	_ = mkTranscript(deepConv, strings.Join([]string{
		fmt.Sprintf(`{"step_index":0,"type":"USER_INPUT","status":"DONE","created_at":%q,"content":"Phase 1 RFC"}`, t1),
		fmt.Sprintf(`{"step_index":1,"type":"PLANNER_RESPONSE","status":"DONE","created_at":%q,"completed_at":%q,"input_tokens":840000,"cache_read_tokens":0,"output_tokens":10000}`, t1, t2),
	}, "\n")+"\n")
	_ = os.WriteFile(filepath.Join(jDir, deepConv+"-1.json"), []byte(
		fmt.Sprintf(`{"timestamp":%q,"conversationId":%q,"executionNum":1,"modelName":"gemini-4-carbon-high","stepStartIdx":0,"stepCount":2}`, t2, deepConv),
	), 0o644)
	mustRunV3(t, env, "obs", "reconcile")

	throttledOut := mustRunV3(t, env, "spawn", "--task=late-rfc", "--dry-run", "--prompt=Phase 1 RFC architecture design")
	if !strings.Contains(throttledOut, "--model=gemini-4-neon-high") || !strings.Contains(throttledOut, "[hq throttle]") {
		t.Fatalf("expected 85%% deep budget to step inferred RFC down to gemini-4-neon-high with [hq throttle] notice, got:\n%s", throttledOut)
	}
	forcedDeepOut := mustRunV3(t, env, "spawn", "--task=forced-rfc", "--force", "--dry-run", "--prompt=Phase 1 RFC architecture design")
	if !strings.Contains(forcedDeepOut, "--model=gemini-4-carbon-high") {
		t.Fatalf("expected --force to preserve gemini-4-carbon-high at 85%% deep budget, got:\n%s", forcedDeepOut)
	}
}
