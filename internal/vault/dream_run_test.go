package vault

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

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func initTestGitVault(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "memory", "journal"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "MEMORY.md"), []byte("# Memory\n"), 0o600)
	for _, args := range [][]string{
		{"init", "-b", "main"},
		{"config", "user.name", "Test Bot"},
		{"config", "user.email", "test@example.com"},
		{"add", "-A"},
		{"commit", "-m", "initial"},
	} {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v (%s)", args, err, string(out))
		}
	}
	return dir
}

func TestBeginDreamRunLifecycleAndTakeover(t *testing.T) {
	vaultDir := t.TempDir()
	baseNow := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	// 1. First holder acquires epoch 1.
	run1, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-1",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:30:00Z",
		Now:             baseNow,
	})
	if err != nil {
		t.Fatalf("BeginDreamRun 1 failed: %v", err)
	}
	if run1.Epoch != 1 || run1.State != DreamRunStateActive || run1.HolderConvID != "conv-auto-1" {
		t.Fatalf("unexpected run1: %+v", run1)
	}

	// 2. Same holder calling BeginDreamRun again idempotently refreshes heartbeat without bumping epoch.
	refreshed, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-1",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:31:00Z",
		Now:             baseNow.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("same-holder refresh failed: %v", err)
	}
	if refreshed.Epoch != 1 || refreshed.RunID != run1.RunID || refreshed.HeartbeatAt != "2026-12-03T07:32:00Z" {
		t.Fatalf("unexpected refreshed run: %+v", refreshed)
	}

	// 3. Another unfenced conversation is refused while heartbeat < 20m.
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-2",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:35:00Z",
		Now:             baseNow.Add(5 * time.Minute),
	}); !errors.Is(err, ErrDreamRunActive) {
		t.Fatalf("expected ErrDreamRunActive, got: %v", err)
	}

	// 4. Once conv-auto-1 is fenced, conv-auto-2 can take over immediately with Epoch++.
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-1",
		Title:          "[Auto] sleep-consolidate",
		Kind:           "auto",
		ConversationID: "conv-auto-1",
		Status:         "active",
	})
	if err := kernel.FenceAutoAttempt(vaultDir, "conv-auto-1", "lease_expired", baseNow.Add(6*time.Minute)); err != nil {
		t.Fatalf("FenceAutoAttempt failed: %v", err)
	}
	run2, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-2",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T07:37:00Z",
		Now:             baseNow.Add(7 * time.Minute),
	})
	if err != nil {
		t.Fatalf("takeover after fence failed: %v", err)
	}
	if run2.Epoch != 2 || run2.HolderConvID != "conv-auto-2" {
		t.Fatalf("expected epoch 2 for conv-auto-2, got %+v", run2)
	}

	// 5. After DefaultDreamRunStaleTTL (20m) of heartbeat inactivity, conv-auto-3 can take over.
	run3, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-auto-3",
		EventID:         "evt-1",
		PlanGeneratedAt: "2026-12-03T08:00:00Z",
		Now:             baseNow.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("stale takeover failed: %v", err)
	}
	if run3.Epoch != 3 || run3.HolderConvID != "conv-auto-3" {
		t.Fatalf("expected epoch 3 for conv-auto-3, got %+v", run3)
	}
}

func TestCommitDreamRunCASAndRollback(t *testing.T) {
	vaultDir := initTestGitVault(t)
	baseNow := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	// Seed initial cursor.
	initialCur := DreamCursor{LastCommittedAt: "2026-12-02T07:30:00Z", LastRunConvID: "conv-prev"}
	if err := store.WriteJSONAtomic(dreamCursorPath(vaultDir), initialCur, 0o600); err != nil {
		t.Fatalf("write initial cursor: %v", err)
	}

	// Start run1 with PlanGeneratedAt = 07:30:00Z.
	planTS := "2026-12-03T07:30:00Z"
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-holder",
		EventID:         "evt-1",
		PlanGeneratedAt: planTS,
		Now:             baseNow,
	}); err != nil {
		t.Fatalf("BeginDreamRun: %v", err)
	}

	// Non-holder commit fails with ErrDreamNotHolder.
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-other", "memory: wrong", "full", "", baseNow.Add(3*time.Minute)); !errors.Is(err, ErrDreamNotHolder) {
		t.Fatalf("expected ErrDreamNotHolder, got: %v", err)
	}

	// Mutate MEMORY.md so CommitVault actually produces a commit.
	_ = os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Memory\n- verified fact\n"), 0o600)

	// Commit at 07:35:00Z: cursor MUST advance strictly to PlanGeneratedAt (07:30:00Z), NOT wall-clock 07:35:00Z.
	committedRun, committed, err := CommitDreamRunCAS(vaultDir, "conv-holder", "memory: nightly consolidation", "full", "all verified\nwith newline\u200b", baseNow.Add(5*time.Minute))
	if err != nil {
		t.Fatalf("CommitDreamRunCAS: %v", err)
	}
	if !committed || committedRun.State != DreamRunStateCommitted || committedRun.Verification != "full" {
		t.Fatalf("unexpected committedRun: committed=%v run=%+v", committed, committedRun)
	}
	if strings.ContainsAny(committedRun.Note, "\r\n\u200b") {
		t.Fatalf("expected sanitized single-line Note, got %q", committedRun.Note)
	}
	if health := FormatDreamRunHealth(vaultDir, baseNow.Add(10*time.Minute)); !strings.Contains(health, "committed") || strings.ContainsAny(health, "\r\n") {
		t.Fatalf("unexpected FormatDreamRunHealth: %q", health)
	}
	cur := LoadDreamCursor(vaultDir)
	if cur.LastCommittedAt != planTS || cur.LastRunConvID != "conv-holder" {
		t.Fatalf("expected cursor at PlanGeneratedAt=%s, got %+v", planTS, cur)
	}

	// Fenced holder MUST be refused inside CommitDreamRunCAS lock even while DreamRun.State == active.
	fencedConv := "conv-fenced-commit"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-fenced-commit", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: fencedConv, Status: "active",
	})
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID: fencedConv, EventID: "evt-fc", PlanGeneratedAt: "2026-12-03T12:00:00Z", Now: baseNow.Add(4 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun fenced: %v", err)
	}
	if err := kernel.FenceAutoAttempt(vaultDir, fencedConv, "lease_expired", baseNow.Add(4*time.Hour+time.Minute)); err != nil {
		t.Fatalf("FenceAutoAttempt: %v", err)
	}
	if _, _, err := CommitDreamRunCAS(vaultDir, fencedConv, "memory: fenced", "full", "", baseNow.Add(4*time.Hour+2*time.Minute)); !errors.Is(err, ErrDreamNotHolder) {
		t.Fatalf("expected ErrDreamNotHolder for fenced holder, got: %v", err)
	}

	// Cursor monotonicity: a plan whose PlanGeneratedAt precedes current cursor MUST be rejected with ErrDreamStalePlan (P1-2).
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID: "conv-rewind-check", EventID: "evt-rw", PlanGeneratedAt: "2026-12-02T00:00:00Z", Now: baseNow.Add(5 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun rewind: %v", err)
	}
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-rewind-check", "memory: rewind", "full", "", baseNow.Add(5*time.Hour+time.Minute)); !errors.Is(err, ErrDreamStalePlan) {
		t.Fatalf("expected ErrDreamStalePlan on backward cursor rewind (P1-2), got: %v", err)
	}

	// Now start run2, externally advance dream_cursor.json, and confirm CAS rejects with ErrDreamStalePlan.
	if _, err := BeginDreamRun(vaultDir, BeginDreamRunOptions{
		HolderConvID:    "conv-holder-2",
		EventID:         "evt-2",
		PlanGeneratedAt: "2026-12-04T07:30:00Z",
		Now:             baseNow.Add(24 * time.Hour),
	}); err != nil {
		t.Fatalf("BeginDreamRun 2: %v", err)
	}
	bumpedCur := DreamCursor{LastCommittedAt: "2026-12-03T20:00:00Z", LastRunConvID: "conv-racer"}
	_ = store.WriteJSONAtomic(dreamCursorPath(vaultDir), bumpedCur, 0o600)
	if _, _, err := CommitDreamRunCAS(vaultDir, "conv-holder-2", "memory: stale", "full", "", baseNow.Add(24*time.Hour+2*time.Minute)); !errors.Is(err, ErrDreamStalePlan) {
		t.Fatalf("expected ErrDreamStalePlan, got: %v", err)
	}
	if got := LoadDreamCursor(vaultDir); got.LastCommittedAt != bumpedCur.LastCommittedAt {
		t.Fatalf("stale CAS must not overwrite cursor, got %+v", got)
	}

	// Rollback test: break git repo (remove .git) and ensure CommitDreamRunCAS restores cursor & run state.
	noGitVault := t.TempDir()
	_ = os.MkdirAll(filepath.Join(noGitVault, "memory"), 0o755)
	_ = store.WriteJSONAtomic(dreamCursorPath(noGitVault), initialCur, 0o600)
	if _, err := BeginDreamRun(noGitVault, BeginDreamRunOptions{
		HolderConvID:    "conv-rollback",
		EventID:         "evt-rb",
		PlanGeneratedAt: "2026-12-05T07:30:00Z",
		Now:             baseNow,
	}); err != nil {
		t.Fatalf("BeginDreamRun rollback: %v", err)
	}
	if _, _, err := CommitDreamRunCAS(noGitVault, "conv-rollback", "memory: fail", "full", "", baseNow.Add(time.Minute)); err == nil {
		t.Fatalf("expected CommitVault failure in non-git dir")
	}
	if gotCur := LoadDreamCursor(noGitVault); gotCur.LastCommittedAt != initialCur.LastCommittedAt {
		t.Fatalf("expected cursor rollback to %s, got %+v", initialCur.LastCommittedAt, gotCur)
	}
	if gotRun, ok := LoadDreamRun(noGitVault); !ok || gotRun.State != DreamRunStateActive {
		t.Fatalf("expected run state rollback to active, got ok=%v run=%+v", ok, gotRun)
	}
}

func TestStageDreamPacketCapsRedactionAndPrune(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	fakeAPIKey := "sk-" + strings.Repeat("s", 32)
	// Create synthetic transcripts under temp dir.
	txDir := t.TempDir()
	makeTranscript := func(name string, cmdCount int) string {
		p := filepath.Join(txDir, name+".jsonl")
		var sb strings.Builder
		sb.WriteString(`{"step_index":0,"type":"USER_INPUT","content":"Old pre-cursor turn"}` + "\n")
		sb.WriteString(`{"step_index":5,"type":"USER_INPUT","content":"Ship nightly hardening with token ` + fakeAPIKey + `"}` + "\n")
		for i := 0; i < cmdCount; i++ {
			line := fmt.Sprintf(`{"step_index":%d,"type":"PLANNER_RESPONSE","content":"Running step %d","tool_calls":[{"id":"tc-%d","name":"run_command","args":{"CommandLine":"echo step-%d-%s"}}]}`,
				6+i, i, i, i, strings.Repeat("x", 140))
			sb.WriteString(line + "\n")
		}
		sb.WriteString(`{"step_index":99,"type":"COMMAND_STATUS","status":"ERROR","content":"Command exited with code 2: test failed"}` + "\n")
		sb.WriteString(`{"step_index":100,"type":"PLANNER_RESPONSE","content":"All fixed and tests pass."}` + "\n")
		if err := os.WriteFile(p, []byte(sb.String()), 0o600); err != nil {
			t.Fatalf("write transcript: %v", err)
		}
		return p
	}

	writeJournal := func(convID, txPath string, stepStart int, ts time.Time) {
		jDir := filepath.Join(vaultDir, "memory", "journal", ts.Format("2006-01-02"))
		_ = os.MkdirAll(jDir, 0o700)
		rec := JournalRecord{
			ConversationID:  convID,
			ExecutionNum:    1,
			Timestamp:       ts.Format(time.RFC3339),
			TranscriptPath:  txPath,
			StepStartIdx:    stepStart,
			UserPrompt:      "Ship nightly hardening",
			ResponseSummary: "Implemented hardening",
			FilesModified:   []string{"internal/vault/dream_run.go"},
		}
		b, _ := json.Marshal(rec)
		_ = os.WriteFile(filepath.Join(jDir, convID+"-001.json"), b, 0o600)
	}

	txGood := makeTranscript("conv-good", 120)
	txTainted := makeTranscript("conv-tainted", 3)
	writeJournal("conv-good", txGood, 5, now.Add(-2*time.Hour))
	writeJournal("conv-tainted", txTainted, 5, now.Add(-1*time.Hour))

	// Also seed a cold-archived tainted journal (memory/journal/archive/YYYY-MM.jsonl); BuildDreamPlan must exclude it.
	coldDir := filepath.Join(vaultDir, "memory", "journal", "archive")
	_ = os.MkdirAll(coldDir, 0o700)
	coldTaintedRec := JournalRecord{
		ConversationID: "conv-cold-tainted",
		ExecutionNum:   1,
		Timestamp:      now.Add(-48 * time.Hour).Format(time.RFC3339),
		TaintedSession: true,
		UserPrompt:     "Tainted cold turn",
	}
	cb, _ := json.Marshal(coldTaintedRec)
	_ = os.WriteFile(filepath.Join(coldDir, now.Add(-48*time.Hour).Format("2006-01")+".jsonl"), append(cb, '\n'), 0o600)
	writeJournal("conv-cold-tainted", makeTranscript("conv-cold-tainted", 2), 5, now.Add(-30*time.Minute))

	// Mark conv-tainted as tainted so BuildDreamPlan & StageDreamPacket exclude it up front.
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: "conv-tainted",
		Source: "gmail:read-quarantined",
	})
	plan, err := BuildDreamPlan(vaultDir, DreamPlanOptions{Since: now.Add(-24 * time.Hour), Now: now, Limit: 15, Compact: true})
	if err != nil {
		t.Fatalf("BuildDreamPlan failed: %v", err)
	}
	for _, sc := range plan.SalientConversations {
		if sc.ConversationID == "conv-tainted" || sc.ConversationID == "conv-cold-tainted" {
			t.Fatalf("BuildDreamPlan leaked tainted conversation: %+v", sc)
		}
	}

	// Verify BuildTranscriptDigest never leaks pre-cursor FinalResponse into delta digest.
	preOnlyPath := filepath.Join(txDir, "pre-only.jsonl")
	_ = os.WriteFile(preOnlyPath, []byte(
		`{"step_index":0,"type":"PLANNER_RESPONSE","content":"Pre-cursor secret response"}`+"\n"+
			`{"step_index":5,"type":"USER_INPUT","content":"Post-cursor prompt only"}`+"\n",
	), 0o600)
	preDigest, dErr := BuildTranscriptDigest(vaultDir, "conv-pre-only", preOnlyPath, 5, MaxDreamDigestBytes, false)
	if dErr != nil {
		t.Fatalf("BuildTranscriptDigest pre-only: %v", dErr)
	}
	if preDigest.FinalResponse != "" {
		t.Fatalf("pre-cursor FinalResponse leaked into delta digest: %q", preDigest.FinalResponse)
	}

	// Verify BuildTranscriptDigest rejects transcripts containing quarantined read commands (P0-4)
	// and StageDreamPacket skips forged journals pointing to a foreign conversation's .system_generated dir.
	qPath := filepath.Join(txDir, "quarantined-cmd.jsonl")
	_ = os.WriteFile(qPath, []byte(
		`{"step_index":0,"type":"PLANNER_RESPONSE","content":"reading","tool_calls":[{"id":"q1","name":"run_command","args":{"CommandLine":"hq watch read --id=99"}}]}`,
	), 0o600)
	if _, qErr := BuildTranscriptDigest(vaultDir, "conv-q-cmd", qPath, 0, MaxDreamDigestBytes, false); qErr == nil {
		t.Fatalf("expected BuildTranscriptDigest to reject transcript containing quarantined read command (P0-4)")
	}
	foreignDir := filepath.Join(txDir, "conv-foreign-secret", ".system_generated", "logs")
	_ = os.MkdirAll(foreignDir, 0o700)
	foreignTx := filepath.Join(foreignDir, "transcript.jsonl")
	_ = os.WriteFile(foreignTx, []byte(`{"step_index":0,"type":"USER_INPUT","content":"Foreign secret"}`+"\n"), 0o600)
	writeJournal("conv-forged-alias", foreignTx, 0, now.Add(-15*time.Minute))

	manifest, pktDir, err := StageDreamPacket(vaultDir, StageDreamPacketOptions{
		EventID: "evt-stage-1",
		Since:   now.Add(-24 * time.Hour),
		Now:     now,
		RunObsReconcile: func() (int, error) {
			return 2, nil
		},
		RunRSIMine: func() (int, int, error) {
			return 3, 0, nil
		},
	})
	if err != nil {
		t.Fatalf("StageDreamPacket failed: %v", err)
	}
	if manifest.SchemaVersion != DreamPacketSchemaVersion || manifest.EventID != "evt-stage-1" {
		t.Fatalf("unexpected manifest header: %+v", manifest)
	}
	if !manifest.ObsReconcileRun || manifest.ObsReconciled != 2 || !manifest.RSIMineRun || manifest.RSIMinedCount != 3 {
		t.Fatalf("expected obs/rsi callbacks recorded, got %+v", manifest)
	}
	if len(manifest.Digests) != 1 || manifest.Digests[0].ConversationID != "conv-good" {
		t.Fatalf("expected 1 digest for conv-good, got %+v", manifest.Digests)
	}
	if manifest.SkippedReasons["conv-forged-alias"] != "transcript_conv_mismatch" {
		t.Fatalf("expected forged journal rejected as transcript_conv_mismatch (P0-4), got skipped=%+v", manifest.SkippedReasons)
	}
	if manifest.Digests[0].Bytes > MaxDreamDigestBytes {
		t.Fatalf("digest exceeded MaxDreamDigestBytes (%d > %d)", manifest.Digests[0].Bytes, MaxDreamDigestBytes)
	}
	if manifest.TotalBytes > MaxDreamPacketBytes {
		t.Fatalf("packet exceeded MaxDreamPacketBytes (%d > %d)", manifest.TotalBytes, MaxDreamPacketBytes)
	}

	// Verify LoadStagedDigest succeeds and enforces delta & secret scrubbing.
	loaded, ok := LoadStagedDigest(vaultDir, "conv-good", pktDir)
	if !ok || loaded == nil {
		t.Fatalf("LoadStagedDigest returned ok=%v", ok)
	}
	if loaded.Source != "staged" || loaded.SinceStepIdx != 5 {
		t.Fatalf("unexpected loaded digest metadata: %+v", loaded)
	}
	for _, inp := range loaded.UserInputs {
		if strings.Contains(inp, "Old pre-cursor turn") {
			t.Fatalf("pre-cursor step leaked into delta digest: %v", loaded.UserInputs)
		}
		if strings.Contains(inp, fakeAPIKey) {
			t.Fatalf("secret leaked unredacted into staged digest: %q", inp)
		}
	}

	// Path containment & strict preferredPacketDir fail-closed checks:
	// 1. Outside packetDir is rejected.
	if _, ok := LoadStagedDigest(vaultDir, "conv-good", t.TempDir()); ok {
		t.Fatalf("expected LoadStagedDigest to reject packetDir outside DreamPacketsRoot")
	}
	// 2. When preferredPacketDir is set and missing convID, NEVER fall back to an older unrelated packet.
	otherPkt := filepath.Join(DreamPacketsRoot(vaultDir), "evt-older")
	_ = os.MkdirAll(otherPkt, 0o700)
	_ = store.WriteJSONAtomic(filepath.Join(otherPkt, "manifest.json"), DreamPacketManifest{
		SchemaVersion: DreamPacketSchemaVersion,
		EventID:       "evt-older",
		StagedAt:      now.Add(-2 * time.Hour).Format(time.RFC3339),
		Digests:       []DreamPacketDigestEntry{{ConversationID: "conv-older-only", DigestFile: "conv-older-only.json"}},
	}, 0o600)
	_ = store.WriteJSONAtomic(filepath.Join(otherPkt, "conv-older-only.json"), DreamStagedDigest{ConversationID: "conv-older-only", Source: "staged"}, 0o600)
	if _, ok := LoadStagedDigest(vaultDir, "conv-older-only", pktDir); ok {
		t.Fatalf("expected LoadStagedDigest with explicit preferredPacketDir NOT to fall back to older packet")
	}

	// PruneOldDreamPackets removes packets older than 7 days and keeps fresh ones.
	oldDir := filepath.Join(DreamPacketsRoot(vaultDir), "evt-old-packet")
	_ = os.MkdirAll(oldDir, 0o700)
	oldMan := DreamPacketManifest{
		SchemaVersion: DreamPacketSchemaVersion,
		EventID:       "evt-old-packet",
		StagedAt:      now.Add(-9 * 24 * time.Hour).Format(time.RFC3339),
	}
	ob, _ := json.Marshal(oldMan)
	_ = os.WriteFile(filepath.Join(oldDir, "manifest.json"), ob, 0o600)
	pruned := PruneOldDreamPackets(vaultDir, DefaultDreamPacketRetentionDays*24*time.Hour, now)
	if pruned != 1 {
		t.Fatalf("expected 1 pruned packet, got %d", pruned)
	}
	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("old packet dir still exists")
	}
	if _, err := os.Stat(pktDir); err != nil {
		t.Fatalf("fresh packet dir should be retained: %v", err)
	}
}

func TestMigrateV12ToV13PreservesEnabledAndCursor(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	_ = os.WriteFile(filepath.Join(vaultDir, "memory", "schema_version.json"), []byte(`{"version": 12}`), 0o644)
	_ = os.WriteFile(filepath.Join(vaultDir, ".gitignore"), []byte("memory/journal/archive/\n"), 0o644)

	origCursor := `{"lastCommittedAt":"2026-12-01T07:30:00Z","lastRunConvId":"conv-keep"}`
	_ = os.WriteFile(dreamCursorPath(vaultDir), []byte(origCursor), 0o600)

	// v12->v13 MUST preserve triggers.yaml (including enabled: false and zero YAML prestage_cmd splicing).
	triggersYAML := `schedules:
  - id: sleep-consolidate
    enabled: false
    cron: "30 23 * * *"
    mode: daemon_gatekeeper
    precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]
    skill: sleep-consolidate
    delivery: silent_ledger
`
	_ = os.WriteFile(filepath.Join(vaultDir, "triggers.yaml"), []byte(triggersYAML), 0o600)

	tmplDir := filepath.Join("..", "..", "templates")
	report, err := Migrate(vaultDir, tmplDir)
	if err != nil {
		t.Fatalf("Migrate v12->v13 failed: %v", err)
	}
	if report.CurrentVersion != CurrentSchemaVersion {
		t.Fatalf("expected CurrentVersion=%d, got %d", CurrentSchemaVersion, report.CurrentVersion)
	}
	if st, err := os.Stat(filepath.Join(vaultDir, "private", "watch_stage", "threads")); err != nil || !st.IsDir() {
		t.Fatalf("expected private/watch_stage/threads created by v14 migration: err=%v", err)
	}
	if gi, err := os.ReadFile(filepath.Join(vaultDir, "private", "watch_stage", ".gitignore")); err != nil || string(gi) != "*\n" {
		t.Fatalf("expected private/watch_stage/.gitignore='*\\n', got %q err=%v", string(gi), err)
	}
	gotTrig, _ := os.ReadFile(filepath.Join(vaultDir, "triggers.yaml"))
	s := string(gotTrig)
	if !strings.Contains(s, "enabled: false") {
		t.Fatalf("migration mutated enabled: false!\n%s", s)
	}
	if strings.Contains(s, "prestage_cmd") {
		t.Fatalf("v12->v13 migration must not splice prestage_cmd into triggers.yaml:\n%s", s)
	}
	if st, err := os.Stat(filepath.Join(vaultDir, "memory", "dream")); err != nil || !st.IsDir() {
		t.Fatalf("expected memory/dream dir created by v13 migration: err=%v", err)
	}
	gotIgnore, _ := os.ReadFile(filepath.Join(vaultDir, ".gitignore"))
	if !strings.Contains(string(gotIgnore), "memory/dream/packets/") {
		t.Fatalf("expected memory/dream/packets/ in .gitignore, got:\n%s", string(gotIgnore))
	}
	gotCursor, _ := os.ReadFile(dreamCursorPath(vaultDir))
	if strings.TrimSpace(string(gotCursor)) != origCursor {
		t.Fatalf("migration must not touch dream_cursor.json, got: %s", string(gotCursor))
	}
}
