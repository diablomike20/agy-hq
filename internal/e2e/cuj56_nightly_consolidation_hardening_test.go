package e2e

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode()
	}
	return -1
}

// CUJ-56: Unattended No-Prompt Invariant (`NI-5`) across all authorization profiles & `triggers.yaml` self-tamper guard (RFC-0033).
func TestCUJ56_UnattendedNoPromptBypassSandboxMatrix(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	autoConv := "00000000-0000-4000-8000-0000000056a1"
	autoSubConv := "00000000-0000-4000-8000-0000000056a2"
	clsConv := "00000000-0000-4000-8000-0000000056a3"
	qrConv := "00000000-0000-4000-8000-0000000056a4"
	delConv := "00000000-0000-4000-8000-0000000056a5"
	interConv := "00000000-0000-4000-8000-0000000056a6"

	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-sleep", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: autoConv, Status: "active",
	})
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "sub-of-auto", Title: "[Subagent] Child", Kind: "subagent", ParentConversationID: autoConv, ConversationID: autoSubConv, Status: "active",
	})
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "task-interactive", Title: "[Task:repo] Interactive", Kind: "task", ConversationID: interConv, Status: "active",
	})

	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	_, _ = taint.Mark(context.Background(), env.vaultDir, taint.Record{
		ConvID: clsConv, Source: "spawn_batch:classifier",
		Grant: &taint.SessionGrant{GrantID: "g-cls", Profile: "classifier", AllowedHQVerbs: []string{"watch read"}, ExpiresAt: exp},
	})
	_, _ = taint.Mark(context.Background(), env.vaultDir, taint.Record{
		ConvID: qrConv, Source: "gmail:read-quarantined",
	})
	_, _ = taint.Mark(context.Background(), env.vaultDir, taint.Record{
		ConvID: delConv, Source: "delegate:req-1",
		Grant: &taint.SessionGrant{GrantID: "g-del", Profile: "scoped_delegate", AllowedHQVerbs: []string{"delegate read-request"}, ExpiresAt: exp},
	})

	callPreTool := func(convID, cmdLine string, bypass interface{}) map[string]interface{} {
		payload, _ := json.Marshal(map[string]interface{}{
			"conversationId": convID,
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{
					"BypassSandbox": bypass,
					"CommandLine":   cmdLine,
				},
			},
		})
		out, err := env.run(string(payload), "hook", "pre-tool")
		if err != nil {
			t.Fatalf("hq hook pre-tool failed for %s: %v\n%s", convID, err, out)
		}
		var resp map[string]interface{}
		if err := json.Unmarshal([]byte(out), &resp); err != nil {
			t.Fatalf("decode pre-tool JSON %q: %v", out, err)
		}
		return resp
	}

	// Every non-interactive profile MUST deny BypassSandbox for single AND compound commands alike.
	for _, conv := range []string{autoConv, autoSubConv, clsConv, qrConv, delConv} {
		for _, cmdLine := range []string{
			"hq memory verify-transcript conv-target",
			"hq memory verify-transcript conv-target | head -n 40",
		} {
			resp := callPreTool(conv, cmdLine, true)
			if resp["decision"] != "deny" || !strings.Contains(fmt.Sprint(resp["reason"]), "No-Prompt") {
				t.Fatalf("expected NI-5 deny for conv=%s cmd=%q, got %v", conv, cmdLine, resp)
			}
		}
	}

	// Interactive task remains allowed to request BypassSandbox.
	interResp := callPreTool(interConv, "hq memory verify-transcript conv-target", true)
	if interResp["decision"] == "deny" {
		t.Fatalf("expected interactive BypassSandbox allowed, got %v", interResp)
	}

	// [Auto] worker attempting to edit triggers.yaml MUST be denied (RC-7).
	trigPayload, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "write_file",
			"args": map[string]interface{}{
				"Path":    filepath.Join(env.vaultDir, "triggers.yaml"),
				"Content": "schedules: []\n",
			},
		},
	})
	trigOut, err := env.run(string(trigPayload), "hook", "pre-tool")
	if err != nil {
		t.Fatalf("hook pre-tool triggers.yaml: %v", err)
	}
	var trigResp map[string]interface{}
	_ = json.Unmarshal([]byte(trigOut), &trigResp)
	if trigResp["decision"] != "deny" {
		t.Fatalf("expected [Auto] write_file to triggers.yaml denied, got %v", trigResp)
	}

	// [Auto] sleep-consolidate strict_hq_only blocks shell-write & env-unset bypasses, and `hq adopt` is blocked.
	for _, badCmd := range []string{"echo spoof >> MEMORY.md", "ANTIGRAVITY_CONVERSATION_ID= hq status"} {
		r := callPreTool(autoConv, badCmd, false)
		if r["decision"] != "deny" {
			t.Fatalf("expected strict_hq_only deny for %q, got %v", badCmd, r)
		}
	}
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + autoConv}, "adopt", "--conv="+autoConv, "--task=escaped"); err == nil {
		t.Fatalf("expected [Auto] caller hq adopt denied, succeeded:\n%s", out)
	}
	if out, err := env.run("", "adopt", "--conv="+autoConv, "--task=escaped"); err == nil {
		t.Fatalf("expected adopting [Auto] conversation denied, succeeded:\n%s", out)
	}
	// CLI-level control-plane guards for [Auto] callers (P0-2/P0-4).
	for _, args := range [][]string{
		{"claim-desk", "--conv=" + autoConv},
		{"release-desk"},
		{"triggers", "pause", "core/sleep-consolidate"},
		{"triggers", "fire", "core/morning-brief", "--bypass-precheck"},
		{"obs", "budget", "--reset-circuit"},
		{"rsi", "apply", "rsi-nonexistent"},
		{"cancel", "evt-nonexistent"},
	} {
		if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + autoConv}, args...); err == nil {
			t.Fatalf("expected [Auto] CLI %v denied, succeeded:\n%s", args, out)
		}
	}

	// UUID case-flip after fencing MUST remain fail-closed across hooks and CLI (P0-6).
	if err := kernel.FenceAutoAttempt(env.vaultDir, autoConv, "lease_expired", time.Now().UTC()); err != nil {
		t.Fatalf("FenceAutoAttempt: %v", err)
	}
	upperConv := strings.ToUpper(autoConv)
	if r := callPreTool(upperConv, "hq status", false); r["decision"] != "deny" {
		t.Fatalf("expected upper-cased fenced UUID denied by PreToolUse, got %v", r)
	}
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + upperConv}, "memory", "add-fact", "--verified", "--topic=ops", "--statement=case-flip"); err == nil {
		t.Fatalf("expected upper-cased fenced UUID denied by CLI, succeeded:\n%s", out)
	}
}

// CUJ-57: Incident replay — lease reaping fences W1 before W2 spawns, blocks all W1 post-wake writes,
// ensures single committer W2, and enforces max_attempts=2 drop+fence (RFC-0033).
func TestCUJ57_NightlyCascadeReplayFencingAndSingleCommitter(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	baseNow := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)
	ev, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source:      "gatekeeper",
		ScopeKey:    "gatekeeper:sleep-consolidate",
		Skill:       "sleep-consolidate",
		Title:       "[Auto] sleep-consolidate (/sleep-consolidate)",
		Prompt:      "Run nightly consolidation",
		MaxAttempts: 2,
		Metadata: map[string]string{
			"schedule_id": "sleep-consolidate",
			"delivery":    "silent_ledger",
		},
	}, baseNow)
	if err != nil {
		t.Fatalf("events.Enqueue: %v", err)
	}

	// Lease attempt 1 to W1.
	batches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, baseNow, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("lease W1 failed: len=%d err=%v", len(batches), err)
	}
	w1 := "00000000-0000-4000-8000-0000000057a1"
	if err := events.BindBatchConversation(env.vaultDir, []string{ev.ID}, w1, baseNow, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation W1: %v", err)
	}
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-sleep-cuj57", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: w1, Status: "active",
	})

	// Advance clock past TTL with no renewal and dispatch: W1 MUST be fenced before W2 can lease.
	tReap := baseNow.Add(16 * time.Minute)
	if _, err := kernel.DispatchPendingEvents(env.vaultDir, tReap, false); err != nil {
		t.Fatalf("DispatchPendingEvents at reap: %v", err)
	}
	if src, fenced := kernel.IsConversationFenced(env.vaultDir, w1); !fenced || !strings.Contains(src, "lease_expired") {
		t.Fatalf("expected W1 fenced on lease expiry, got fenced=%v src=%q", fenced, src)
	}

	// Replay W1's post-wake calls: EVERY CLI & hook write MUST be denied!
	w1Env := []string{"ANTIGRAVITY_CONVERSATION_ID=" + w1}
	for _, args := range [][]string{
		{"memory", "add-fact", "--verified", "--topic=ops", "--statement=stale w1 fact"},
		{"outbox", "add", "--tier=brief_rollup", "--title=stale w1 ping", "--summary=should fail"},
		{"memory", "commit", "--message=stale w1 commit"},
	} {
		out, rErr := env.runWithEnv("", w1Env, args...)
		if rErr == nil {
			t.Fatalf("expected fenced W1 call %v to fail, succeeded with:\n%s", args, out)
		}
		if !strings.Contains(out, "fenced/fail-closed") {
			t.Fatalf("expected fail-closed denial for W1 call %v, got:\n%s", args, out)
		}
	}
	writePayload, _ := json.Marshal(map[string]interface{}{
		"conversationId": w1,
		"toolCall": map[string]interface{}{
			"name": "write_file",
			"args": map[string]interface{}{
				"Path":    filepath.Join(env.vaultDir, "MEMORY.md"),
				"Content": "stale w1 edit",
			},
		},
	})
	hookOut, hErr := env.run(string(writePayload), "hook", "pre-tool")
	if hErr != nil {
		t.Fatalf("hook pre-tool for fenced W1: %v", hErr)
	}
	var hookResp map[string]interface{}
	_ = json.Unmarshal([]byte(hookOut), &hookResp)
	if hookResp["decision"] != "deny" || !strings.Contains(fmt.Sprint(hookResp["reason"]), "superseded") {
		t.Fatalf("expected superseded PreToolUse deny for W1, got %v", hookResp)
	}

	// Now lease attempt 2 to W2 (after 5s backoff) and complete the single commit cleanly.
	tW2 := tReap.Add(10 * time.Second)
	batches2, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, tW2, events.DefaultLeaseTTL)
	if err != nil || len(batches2) != 1 {
		t.Fatalf("lease W2 failed: len=%d err=%v", len(batches2), err)
	}
	w2 := "00000000-0000-4000-8000-0000000057a2"
	if err := events.BindBatchConversation(env.vaultDir, []string{ev.ID}, w2, tW2, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation W2: %v", err)
	}
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-sleep-cuj57-w2", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: w2, Status: "active",
	})

	w2Env := []string{"ANTIGRAVITY_CONVERSATION_ID=" + w2}
	beginOut, bErr := env.runWithEnv("", w2Env, "memory", "dream", "begin", "--json")
	if bErr != nil {
		t.Fatalf("W2 dream begin failed: %v\n%s", bErr, beginOut)
	}
	if err := os.WriteFile(filepath.Join(env.vaultDir, "MEMORY.md"), []byte("# Active Priorities\n- Consolidated by W2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commitOut, cErr := env.runWithEnv("", w2Env, "memory", "commit", "--message=memory: nightly consolidation W2", "--verification=full")
	if cErr != nil {
		t.Fatalf("W2 memory commit failed: %v\n%s", cErr, commitOut)
	}

	cur := vault.LoadDreamCursor(env.vaultDir)
	if cur.LastRunConvID != w2 || cur.LastCommittedAt == "" {
		t.Fatalf("expected dream cursor owned by W2, got %+v", cur)
	}
	// Verify exactly one nightly consolidation commit in Vault git history.
	gitCmd := exec.Command("git", "log", "--oneline", "--grep=nightly consolidation")
	gitCmd.Dir = env.vaultDir
	logBytes, err := gitCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git log failed: %v (%s)", err, string(logBytes))
	}
	lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "W2") {
		t.Fatalf("expected exactly 1 consolidation commit from W2, got: %v", lines)
	}

	// Regression checks (P0-1, P0-5):
	// (a) Front Desk after an archived SessionID Morning Brief event MUST remain allowed to mutate memory!
	fdConv := "00000000-0000-4000-8000-0000000057fd"
	if err := kernel.SetFrontDesk(env.vaultDir, fdConv, ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	mbEv, _, _ := events.Enqueue(env.vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "front-desk", SessionID: fdConv, Skill: "morning-brief", Title: "Morning Brief", Prompt: "brief",
	}, baseNow)
	_, _, _, _ = events.LeaseNextBatchesWithReaped(env.vaultDir, baseNow, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(env.vaultDir, []string{mbEv.ID}, fdConv, baseNow, events.DefaultLeaseTTL)
	_, _ = kernel.CompleteConversationEvents(env.vaultDir, fdConv, baseNow.Add(time.Minute))
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + fdConv}, "memory", "add-fact", "--verified", "--topic=ops", "--statement=Front Desk memory write remains allowed"); err != nil {
		t.Fatalf("Front Desk memory add-fact failed after archived SessionID event (P0-5 regression): %v\n%s", err, out)
	}

	// (b) Non-dream [Auto] worker is refused by `dream begin` (exit 4) even if spoofing `--conv`.
	otherAuto := "00000000-0000-4000-8000-0000000057c1"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-gmail-triage", Title: "[Auto] Gmail Triage", Kind: "auto", ConversationID: otherAuto, Status: "active",
	})
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + otherAuto}, "memory", "dream", "begin", "--conv=spoofed-interactive", "--json"); exitCodeOf(err) != 4 {
		t.Fatalf("expected non-dream [Auto] worker dream begin exit 4 (P0-1), got code=%d out=%q", exitCodeOf(err), out)
	}

	// (c) Subagent spawned by an [Auto] worker cannot claim dream begin OR mutate facts (P0-3),
	// and a late-starting child subagent of fenced W1 is transitively blocked at CLI entry.
	subOfW2 := "00000000-0000-4000-8000-0000000057c2"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "sub-of-w2", Title: "[Subagent] Child", Kind: "subagent", ParentConversationID: w2, ConversationID: subOfW2, Status: "active",
	})
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + subOfW2}, "memory", "dream", "begin", "--json"); exitCodeOf(err) != 4 {
		t.Fatalf("expected subagent of [Auto] dream begin refused with exit 4 (P0-3), got code=%d out=%q", exitCodeOf(err), out)
	}
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + subOfW2}, "memory", "add-fact", "--verified", "--topic=ops", "--statement=subagent escape"); exitCodeOf(err) != 4 {
		t.Fatalf("expected subagent of [Auto] add-fact denied with exit 4, got code=%d out=%q", exitCodeOf(err), out)
	}
	lateChildOfW1 := "00000000-0000-4000-8000-0000000057c3"
	_ = kernel.RecordNestedConversation(env.vaultDir, lateChildOfW1, w1)
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + lateChildOfW1}, "memory", "dream", "begin", "--json"); err == nil || !strings.Contains(out, "fenced/fail-closed") {
		t.Fatalf("expected late-starting child of fenced W1 blocked fail-closed at CLI (P0-3), got err=%v out=%q", err, out)
	}

	// Second stall with max_attempts=2 MUST drop the event and fence S2.
	evDrop, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source:      "gatekeeper",
		ScopeKey:    "gatekeeper:drop-check",
		Skill:       "sleep-consolidate",
		Title:       "[Auto] drop-check",
		Prompt:      "run",
		MaxAttempts: 2,
	}, baseNow)
	if err != nil {
		t.Fatalf("enqueue evDrop: %v", err)
	}
	s1 := "00000000-0000-4000-8000-0000000057b1"
	s2 := "00000000-0000-4000-8000-0000000057b2"
	_, _, _, _ = events.LeaseNextBatchesWithReaped(env.vaultDir, baseNow, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(env.vaultDir, []string{evDrop.ID}, s1, baseNow, events.DefaultLeaseTTL)
	_, _ = kernel.DispatchPendingEvents(env.vaultDir, baseNow.Add(16*time.Minute), false)
	if _, fenced := kernel.IsConversationFenced(env.vaultDir, s1); !fenced {
		t.Fatalf("expected S1 fenced after first stall")
	}
	tS2 := baseNow.Add(16*time.Minute + 10*time.Second)
	_, _, _, _ = events.LeaseNextBatchesWithReaped(env.vaultDir, tS2, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(env.vaultDir, []string{evDrop.ID}, s2, tS2, events.DefaultLeaseTTL)
	_, _ = kernel.DispatchPendingEvents(env.vaultDir, tS2.Add(16*time.Minute), false)
	if _, fenced := kernel.IsConversationFenced(env.vaultDir, s2); !fenced {
		t.Fatalf("expected S2 fenced after second stall")
	}
	activeLeft, _ := events.List(env.vaultDir, "", false, 0)
	for _, ae := range activeLeft {
		if ae.ID == evDrop.ID {
			t.Fatalf("expected evDrop dropped after max_attempts=2, still active: %+v", ae)
		}
	}
}

// CUJ-58: Dream Packet staging, 16KB/8KB bounded verify-transcript, hidden-root fallback,
// VERIFY_UNAVAILABLE exit 3, SANDBOX_DEGRADED in rsi mine, and pre-stage failure fallback (RFC-0033).
func TestCUJ58_DreamPacketStagingBoundedVerifyAndSandboxDegraded(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	brainDir := t.TempDir()
	now := time.Now().UTC()
	todayStr := now.Format("2006-01-02")
	jDir := filepath.Join(env.vaultDir, "memory", "journal", todayStr)
	_ = os.MkdirAll(jDir, 0o700)

	writeConv := func(convID string, steps int) string {
		txDir := filepath.Join(brainDir, convID, ".system_generated", "logs")
		_ = os.MkdirAll(txDir, 0o700)
		txPath := filepath.Join(txDir, "transcript.jsonl")
		var sb strings.Builder
		sb.WriteString(`{"step_index":0,"type":"USER_INPUT","content":"Initial user prompt for ` + convID + `"}` + "\n")
		for i := 1; i < steps-1; i++ {
			if i%50 == 0 {
				fmt.Fprintf(&sb, `{"step_index":%d,"type":"PLANNER_RESPONSE","content":"Step %d","tool_calls":[{"id":"tc-%d","name":"run_command","args":{"CommandLine":"go test ./pkg/%d"}}]}`, i, i, i, i)
				sb.WriteByte('\n')
			} else {
				fmt.Fprintf(&sb, `{"step_index":%d,"type":"PLANNER_RESPONSE","content":"Working %d"}`, i, i)
				sb.WriteByte('\n')
			}
		}
		fmt.Fprintf(&sb, `{"step_index":%d,"type":"PLANNER_RESPONSE","content":"Done with %s."}`+"\n", steps-1, convID)
		if err := os.WriteFile(txPath, []byte(sb.String()), 0o600); err != nil {
			t.Fatalf("write transcript %s: %v", convID, err)
		}
		rec := vault.JournalRecord{
			Timestamp:       now.Add(-30 * time.Minute).Format(time.RFC3339),
			ConversationID:  convID,
			ExecutionNum:    1,
			TranscriptPath:  txPath,
			StepStartIdx:    0,
			StepCount:       steps,
			UserPrompt:      "Work on " + convID,
			ResponseSummary: "Completed " + convID,
			FilesModified:   []string{"pkg/" + convID + ".go"},
		}
		jb, _ := json.Marshal(rec)
		if err := os.WriteFile(filepath.Join(jDir, convID+"-1.json"), jb, 0o600); err != nil {
			t.Fatal(err)
		}
		return txPath
	}

	c1 := "conv-cuj58-normal-1"
	c2 := "conv-cuj58-normal-2"
	cBig := "conv-cuj58-big-3000"
	cTaint := "conv-cuj58-tainted"
	cEphem := "conv-cuj58-ephemeral"
	txPaths := []string{
		writeConv(c1, 8),
		writeConv(c2, 10),
		writeConv(cBig, 3000),
		writeConv(cTaint, 6),
		writeConv(cEphem, 6),
	}

	_, _ = taint.Mark(context.Background(), env.vaultDir, taint.Record{ConvID: cTaint, Source: "gmail:read-quarantined"})
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "ephem-cuj58", Title: "Ephemeral", Kind: "subagent", ConversationID: cEphem, Ephemeral: true, Status: "active",
	})

	// 1. Run `hq memory dream-stage` with brain dir visible.
	stageOut, sErr := env.runWithEnv("", []string{"HQ_BRAIN_DIR=" + brainDir}, "memory", "dream-stage", "--event=evt-cuj58", "--json")
	if sErr != nil {
		t.Fatalf("hq memory dream-stage failed: %v\n%s", sErr, stageOut)
	}
	var stageResp struct {
		PacketDir string                    `json:"packetDir"`
		Manifest  vault.DreamPacketManifest `json:"manifest"`
	}
	if err := json.Unmarshal([]byte(stageOut), &stageResp); err != nil {
		t.Fatalf("unmarshal dream-stage JSON: %v\n%s", err, stageOut)
	}
	if stageResp.Manifest.TotalBytes > vault.MaxDreamPacketBytes {
		t.Fatalf("packet exceeds 128 KB: %d", stageResp.Manifest.TotalBytes)
	}
	if len(stageResp.Manifest.Digests) != 3 {
		t.Fatalf("expected 3 staged digests (excluding tainted & ephemeral), got %d (%+v)", len(stageResp.Manifest.Digests), stageResp.Manifest.Digests)
	}
	for _, d := range stageResp.Manifest.Digests {
		if d.ConversationID == cTaint || d.ConversationID == cEphem {
			t.Fatalf("tainted or ephemeral conversation leaked into staged digests: %+v", d)
		}
		if d.Bytes > vault.MaxDreamDigestBytes {
			t.Fatalf("digest %s exceeded 16 KB: %d", d.ConversationID, d.Bytes)
		}
	}

	// 2. Hide conversation root (simulate sandboxed [Auto] worker where transcripts return ENOENT)
	// and bind an [Auto] sleep-consolidate dream holder to the staged packet.
	for _, p := range txPaths {
		_ = os.Remove(p)
	}
	hiddenBrain := filepath.Join(t.TempDir(), "nonexistent-brain")
	dreamConv := "00000000-0000-4000-8000-0000000058a1"
	otherAuto := "00000000-0000-4000-8000-0000000058a2"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-sleep-cuj58", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: dreamConv, Status: "active",
	})
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-other-cuj58", Title: "[Auto] Other Worker", Kind: "auto", ConversationID: otherAuto, Status: "active",
	})
	evDream, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:sleep-consolidate", Skill: "sleep-consolidate",
		Title: "[Auto] sleep-consolidate", Prompt: "run",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate", "packet_dir": stageResp.PacketDir},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = events.LeaseNextBatchesWithReaped(env.vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(env.vaultDir, []string{evDream.ID}, dreamConv, now, events.DefaultLeaseTTL)
	dreamEnv := []string{"HQ_BRAIN_DIR=" + hiddenBrain, "ANTIGRAVITY_CONVERSATION_ID=" + dreamConv}
	if bOut, bErr := env.runWithEnv("", dreamEnv, "memory", "dream", "begin", "--json"); bErr != nil {
		t.Fatalf("dream begin failed: %v\n%s", bErr, bOut)
	}

	// Staged verify-transcript for the 3000-step conversation succeeds unpiped as [Auto] holder and strictly <= 8192 bytes!
	verOut, vErr := env.runWithEnv("", dreamEnv, "memory", "verify-transcript", cBig)
	if vErr != nil {
		t.Fatalf("staged verify-transcript failed: %v\n%s", vErr, verOut)
	}
	if len(strings.TrimSpace(verOut)) > vault.DefaultVerifyMaxBytes {
		t.Fatalf("verify-transcript output exceeded strict 8192B cap: %d bytes", len(strings.TrimSpace(verOut)))
	}
	var verDigest vault.DreamStagedDigest
	if err := json.Unmarshal([]byte(verOut), &verDigest); err != nil {
		t.Fatalf("decode verify-transcript JSON: %v\n%s", err, verOut)
	}
	if verDigest.Source != "staged" || verDigest.ConversationID != cBig {
		t.Fatalf("expected staged digest for %s, got %+v", cBig, verDigest)
	}

	// Space-separated `--max-bytes 4096` works and enforces strict <= 4096 bytes.
	ver4k, v4Err := env.runWithEnv("", dreamEnv, "memory", "verify-transcript", "--max-bytes", "4096", cBig)
	if v4Err != nil || len(strings.TrimSpace(ver4k)) > 4096 {
		t.Fatalf("expected strict <=4096B verify-transcript with space-separated flag, err=%v len=%d", v4Err, len(strings.TrimSpace(ver4k)))
	}
	// [Auto] holder cannot pass `--full` or raw file paths, and non-holder [Auto] is denied (exit 4).
	if _, err := env.runWithEnv("", dreamEnv, "memory", "verify-transcript", "--full", cBig); err == nil {
		t.Fatalf("expected [Auto] verify-transcript --full denied")
	}
	if _, err := env.runWithEnv("", dreamEnv, "memory", "verify-transcript", "/etc/passwd"); err == nil {
		t.Fatalf("expected [Auto] verify-transcript raw path denied")
	}
	if out, err := env.runWithEnv("", []string{"HQ_BRAIN_DIR=" + hiddenBrain, "ANTIGRAVITY_CONVERSATION_ID=" + otherAuto}, "memory", "verify-transcript", cBig); exitCodeOf(err) != 4 {
		t.Fatalf("expected non-holder [Auto] verify-transcript exit 4, got code=%d out=%q", exitCodeOf(err), out)
	}

	// 3. No packet entry + hidden root -> exit code 3 + VERIFY_UNAVAILABLE.
	unavailOut, uErr := env.runWithEnv("", dreamEnv, "memory", "verify-transcript", "conv-never-staged")
	if code := exitCodeOf(uErr); code != 3 || !strings.Contains(unavailOut, "VERIFY_UNAVAILABLE") {
		t.Fatalf("expected exit 3 + VERIFY_UNAVAILABLE, got code=%d err=%v out=%q", code, uErr, unavailOut)
	}

	// 4. `hq rsi mine --json` reports degraded=true and plain `hq rsi mine` prints SANDBOX_DEGRADED when brain root is hidden.
	mineOut, mErr := env.runWithEnv("", []string{"HQ_BRAIN_DIR=" + hiddenBrain}, "rsi", "mine", "--json")
	if mErr != nil {
		t.Fatalf("hq rsi mine --json failed: %v\n%s", mErr, mineOut)
	}
	if !strings.Contains(mineOut, `"degraded": true`) {
		t.Fatalf("expected degraded=true in rsi mine --json output, got:\n%s", mineOut)
	}
	mineText, mTextErr := env.runWithEnv("", []string{"HQ_BRAIN_DIR=" + hiddenBrain}, "rsi", "mine")
	if mTextErr != nil {
		t.Fatalf("hq rsi mine failed: %v\n%s", mTextErr, mineText)
	}
	if !strings.Contains(mineText, "SANDBOX_DEGRADED") {
		t.Fatalf("expected SANDBOX_DEGRADED in rsi mine text output, got:\n%s", mineText)
	}

	// 5. Failed in-process dream pre-stage marks packet_status=unavailable + emits brief_rollup alert with IncidentKey == eventID.
	_, _ = kernel.CompleteConversationEvents(env.vaultDir, dreamConv, now.Add(time.Minute))
	prevPrestage := kernel.RegisteredDreamPrestage
	kernel.RegisteredDreamPrestage = func(vDir, evID string, at time.Time) (string, error) {
		return "", errors.New("simulated prestage failure")
	}
	t.Cleanup(func() { kernel.RegisteredDreamPrestage = prevPrestage })

	evFail, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "gatekeeper:sleep-consolidate",
		Skill:    "sleep-consolidate",
		Title:    "[Auto] sleep-consolidate",
		Prompt:   "run",
		Metadata: map[string]string{"schedule_id": "sleep-consolidate"},
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kernel.DispatchPendingEvents(env.vaultDir, now.Add(2*time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents with failed prestage: %v", err)
	}
	inspected, err := events.Inspect(env.vaultDir, evFail.ID)
	if err != nil || inspected.Metadata["packet_status"] != "unavailable" {
		t.Fatalf("expected packet_status=unavailable after failed prestage, got ev=%+v err=%v", inspected, err)
	}
	items, _ := outbox.List(env.vaultDir, outbox.TierBriefRollup, outbox.StatusPending, now.Add(3*time.Minute))
	foundAlert := false
	for _, it := range items {
		if it.IncidentKey == evFail.ID && strings.Contains(it.Title, "Dream Packet pre-stage unavailable") {
			foundAlert = true
		}
	}
	if !foundAlert {
		t.Fatalf("expected brief_rollup prestage failure alert with IncidentKey=%s, got %+v", evFail.ID, items)
	}
}

// CUJ-59: Dream cursor protection from non-holders, CAS DREAM_STALE_PLAN, cursor=planGeneratedAt,
// silent delivery ceiling (`silent_delivery_ceiling`), and `hq triggers` two-layer display (RFC-0033).
func TestCUJ59_DreamCursorProtectionCASAndSilentDeliveryCeiling(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	cursorPath := filepath.Join(env.vaultDir, "memory", "dream_cursor.json")
	t0 := "2026-12-01T07:30:00Z"
	if err := store.WriteJSONAtomic(cursorPath, vault.DreamCursor{LastCommittedAt: t0, LastRunConvID: "conv-prev"}, 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Morning Brief-style `hq memory commit` from non-holder commits Vault WITHOUT moving dream_cursor.json!
	_ = os.WriteFile(filepath.Join(env.vaultDir, "notes", "brief-sample.md"), []byte("# Morning Brief\n"), 0o600)
	mbEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=conv-morning-brief"}
	if out, err := env.runWithEnv("", mbEnv, "memory", "commit", "--message=brief: morning"); err != nil {
		t.Fatalf("non-holder memory commit failed: %v\n%s", err, out)
	}
	if cur := vault.LoadDreamCursor(env.vaultDir); cur.LastCommittedAt != t0 {
		t.Fatalf("non-holder commit MUST NOT move dream_cursor.json; want %s, got %+v", t0, cur)
	}

	// 2. Holder commit on stale base cursor -> exit 5 (`DREAM_STALE_PLAN`) with zero git commit!
	h1 := "00000000-0000-4000-8000-0000000059a1"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-dream-h1", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: h1, Status: "active",
	})
	h1Env := []string{"ANTIGRAVITY_CONVERSATION_ID=" + h1}
	if out, err := env.runWithEnv("", h1Env, "memory", "dream", "begin", "--json"); err != nil {
		t.Fatalf("h1 dream begin failed: %v\n%s", err, out)
	}
	// Simulate concurrent cursor movement while h1 was running.
	t1 := "2026-12-02T07:30:00Z"
	_ = store.WriteJSONAtomic(cursorPath, vault.DreamCursor{LastCommittedAt: t1, LastRunConvID: "conv-other"}, 0o600)
	_ = os.WriteFile(filepath.Join(env.vaultDir, "MEMORY.md"), []byte("# Stale edit\n"), 0o600)
	staleOut, staleErr := env.runWithEnv("", h1Env, "memory", "commit", "--message=memory: stale commit", "--verification=full")
	if code := exitCodeOf(staleErr); code != 5 || !strings.Contains(staleOut, "DREAM_STALE_PLAN") {
		t.Fatalf("expected exit 5 + DREAM_STALE_PLAN, got code=%d err=%v out=%q", code, staleErr, staleOut)
	}
	if cur := vault.LoadDreamCursor(env.vaultDir); cur.LastCommittedAt != t1 {
		t.Fatalf("stale commit must not overwrite cursor, got %+v", cur)
	}

	// 3. Fresh holder commit -> advances cursor strictly to planGeneratedAt!
	_ = kernel.FenceAutoAttempt(env.vaultDir, h1, "superseded", time.Now().UTC())
	h2 := "00000000-0000-4000-8000-0000000059a2"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-dream-h2", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: h2, Status: "active",
	})
	h2Env := []string{"ANTIGRAVITY_CONVERSATION_ID=" + h2}
	beginOut2, err := env.runWithEnv("", h2Env, "memory", "dream", "begin", "--json")
	if err != nil {
		t.Fatalf("h2 dream begin failed: %v\n%s", err, beginOut2)
	}
	var beginPayload struct {
		Run vault.DreamRun `json:"run"`
	}
	if err := json.Unmarshal([]byte(beginOut2), &beginPayload); err != nil {
		t.Fatalf("unmarshal dream begin JSON: %v\n%s", err, beginOut2)
	}
	_ = os.WriteFile(filepath.Join(env.vaultDir, "MEMORY.md"), []byte("# Active Priorities\n- Fresh commit H2\n"), 0o600)
	if out, err := env.runWithEnv("", h2Env, "memory", "commit", "--message=memory: fresh H2", "--verification=full", "--note=verified ok"); err != nil {
		t.Fatalf("h2 fresh commit failed: %v\n%s", err, out)
	}
	if cur := vault.LoadDreamCursor(env.vaultDir); cur.LastCommittedAt != beginPayload.Run.PlanGeneratedAt || cur.LastRunConvID != h2 {
		t.Fatalf("expected cursor == planGeneratedAt (%s) by %s, got %+v", beginPayload.Run.PlanGeneratedAt, h2, cur)
	}

	// 4. `hq outbox add --tier=interrupt` from a silent-delivery worker -> clamped to silent_ledger + silent_delivery_ceiling!
	now := time.Now().UTC()
	evSil, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "gatekeeper:sleep-consolidate",
		Skill:    "sleep-consolidate",
		Title:    "[Auto] sleep-consolidate",
		Prompt:   "run",
		Metadata: map[string]string{"delivery": "silent_ledger"},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = events.LeaseNextBatchesWithReaped(env.vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(env.vaultDir, []string{evSil.ID}, h2, now, events.DefaultLeaseTTL)

	obOut, obErr := env.runWithEnv("", h2Env, "outbox", "add", "--tier=interrupt", "--title=Nightly update", "--summary=Noisy ping", "--json")
	if obErr != nil {
		t.Fatalf("hq outbox add failed: %v\n%s", obErr, obOut)
	}
	var obResp struct {
		Item outbox.OutboxItem `json:"item"`
	}
	if err := json.Unmarshal([]byte(obOut), &obResp); err != nil {
		t.Fatalf("unmarshal outbox add JSON: %v\n%s", err, obOut)
	}
	if obResp.Item.Tier != outbox.TierSilentLedger || obResp.Item.DowngradedBy != outbox.SilentDeliveryCeilingReason || obResp.Item.IncidentKey != evSil.ID {
		t.Fatalf("expected silent_ledger + silent_delivery_ceiling + incidentKey=%s, got %+v", evSil.ID, obResp.Item)
	}

	// Critical flag from silent worker clamps to brief_rollup (never interrupt).
	critOut, critErr := env.runWithEnv("", h2Env, "outbox", "add", "--tier=interrupt", "--critical", "--title=Nightly error", "--summary=Disk issue", "--json")
	if critErr != nil {
		t.Fatalf("hq outbox add --critical failed: %v\n%s", critErr, critOut)
	}
	var critResp struct {
		Item outbox.OutboxItem `json:"item"`
	}
	_ = json.Unmarshal([]byte(critOut), &critResp)
	if critResp.Item.Tier != outbox.TierBriefRollup || critResp.Item.DowngradedBy != outbox.SilentDeliveryCeilingReason {
		t.Fatalf("expected critical silent worker clamped to brief_rollup + silent_delivery_ceiling, got %+v", critResp.Item)
	}

	// Silent delivery ceiling persists on child subagents AND after event completion,
	// while events drop/enqueue & timers set cannot escape silent containment (P1-5).
	subH2 := "00000000-0000-4000-8000-0000000059a3"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{
		TaskSlug: "sub-h2", Title: "[Subagent] Child", Kind: "subagent", ParentConversationID: h2, ConversationID: subH2, Status: "active",
	})
	_ = kernel.RecordNestedConversation(env.vaultDir, subH2, h2)
	subOut, subErr := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + subH2}, "outbox", "add", "--tier=interrupt", "--title=Subagent ping", "--summary=Noisy child", "--json")
	if subErr != nil {
		t.Fatalf("subagent outbox add failed: %v\n%s", subErr, subOut)
	}
	var subResp struct {
		Item outbox.OutboxItem `json:"item"`
	}
	_ = json.Unmarshal([]byte(subOut), &subResp)
	if subResp.Item.Tier != outbox.TierSilentLedger || subResp.Item.DowngradedBy != outbox.SilentDeliveryCeilingReason {
		t.Fatalf("expected child subagent clamped to silent_ledger, got %+v", subResp.Item)
	}
	if _, err := env.runWithEnv("", h2Env, "events", "drop", evSil.ID); err == nil {
		t.Fatalf("expected [Auto] hq events drop denied (P1-5)")
	}
	if _, err := env.runWithEnv("", h2Env, "events", "enqueue", "--session=front-desk", "--title=escape", "--prompt=wake"); err == nil {
		t.Fatalf("expected [Auto] hq events enqueue denied (P1-5)")
	}
	if _, err := env.runWithEnv("", h2Env, "timers", "set", "--in=5m", "--session=front-desk", "--title=escape", "--prompt=wake"); err == nil {
		t.Fatalf("expected [Auto] hq timers set denied (P1-5)")
	}
	_, _ = kernel.CompleteConversationEvents(env.vaultDir, h2, now.Add(time.Minute))
	postOut, postErr := env.runWithEnv("", h2Env, "outbox", "add", "--tier=interrupt", "--title=Post-stop ping", "--summary=Still silent", "--json")
	if postErr != nil {
		t.Fatalf("post-stop outbox add failed: %v\n%s", postErr, postOut)
	}
	var postResp struct {
		Item outbox.OutboxItem `json:"item"`
	}
	_ = json.Unmarshal([]byte(postOut), &postResp)
	if postResp.Item.Tier != outbox.TierSilentLedger || postResp.Item.DowngradedBy != outbox.SilentDeliveryCeilingReason {
		t.Fatalf("expected post-stop silent worker STILL clamped to silent_ledger, got %+v", postResp.Item)
	}

	// Generic non-sleep-consolidate delivery=silent_ledger schedule also stays clamped post-Stop (P1-2).
	otherSilConv := "00000000-0000-4000-8000-0000000059a4"
	evOtherSil, _, err := events.Enqueue(env.vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:custom-silent", Skill: "custom-silent",
		Title: "[Auto] custom-silent", Prompt: "run",
		Metadata: map[string]string{"delivery": "silent_ledger"},
	}, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, _ = events.LeaseNextBatchesWithReaped(env.vaultDir, now.Add(2*time.Minute), events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(env.vaultDir, []string{evOtherSil.ID}, otherSilConv, now.Add(2*time.Minute), events.DefaultLeaseTTL)
	_, _ = kernel.CompleteConversationEvents(env.vaultDir, otherSilConv, now.Add(3*time.Minute))
	genOut, genErr := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + otherSilConv}, "outbox", "add", "--tier=interrupt", "--title=Custom silent ping", "--summary=Noisy", "--json")
	if genErr != nil {
		t.Fatalf("generic silent outbox add failed: %v\n%s", genErr, genOut)
	}
	var genResp struct {
		Item outbox.OutboxItem `json:"item"`
	}
	_ = json.Unmarshal([]byte(genOut), &genResp)
	if genResp.Item.Tier != outbox.TierSilentLedger || genResp.Item.DowngradedBy != outbox.SilentDeliveryCeilingReason {
		t.Fatalf("expected generic silent_ledger worker clamped post-Stop (P1-2), got %+v", genResp.Item)
	}

	// 5. `hq triggers` two-layer display when override differs from declared triggers.yaml.
	_ = os.WriteFile(filepath.Join(env.vaultDir, "triggers.yaml"), []byte(`schedules:
  - id: sleep-consolidate
    enabled: false
    cron: "30 23 * * *"
    mode: daemon_gatekeeper
    skill: sleep-consolidate
    delivery: silent_ledger
`), 0o600)
	if out, err := env.run("", "triggers", "resume", "core/sleep-consolidate"); err != nil {
		t.Fatalf("hq triggers resume failed: %v\n%s", err, out)
	}
	trigListOut, err := env.run("", "triggers", "list")
	if err != nil {
		t.Fatalf("hq triggers list failed: %v\n%s", err, trigListOut)
	}
	if !strings.Contains(trigListOut, "core/sleep-consolidate (override; declared: disabled)") {
		t.Fatalf("expected two-layer override note in hq triggers list, got:\n%s", trigListOut)
	}
}
