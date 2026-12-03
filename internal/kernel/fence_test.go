package kernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestFenceAutoAttemptGuardsAndEscalation(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	now := time.Date(2026, 12, 2, 8, 0, 0, 0, time.UTC)

	// 1. Must refuse to fence active Front Desk.
	fdConv := "conv-front-desk-protected"
	if err := SetFrontDesk(vaultDir, fdConv, ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	if err := FenceAutoAttempt(vaultDir, fdConv, "lease_expired", now); err == nil {
		t.Fatalf("expected FenceAutoAttempt to refuse active Front Desk")
	}
	if _, fenced := IsConversationFenced(vaultDir, fdConv); fenced {
		t.Fatalf("Front Desk must never be fenced")
	}

	// 2. Must refuse to fence interactive task conversation.
	taskConv := "conv-interactive-task"
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "interactive-work",
		Title:          "[Task:repo] Work",
		Kind:           "task",
		ConversationID: taskConv,
		Status:         "active",
	})
	if err := FenceAutoAttempt(vaultDir, taskConv, "lease_expired", now); err == nil {
		t.Fatalf("expected FenceAutoAttempt to refuse interactive task")
	}

	// 3. Must refuse unknown conversation ID.
	if err := FenceAutoAttempt(vaultDir, "conv-unknown-random", "lease_expired", now); err == nil {
		t.Fatalf("expected FenceAutoAttempt to refuse unknown conversation")
	}

	// 4. Fences verified [Auto] worker and escalates an existing classifier grant monotonically to fail_closed.
	autoConv := "conv-auto-classifier"
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-gmail-1",
		Title:          "[Auto] Gmail Triage",
		Kind:           "auto",
		ConversationID: autoConv,
		Status:         "active",
	})
	_, err := taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: autoConv,
		Source: "spawn_batch:classifier",
		Grant: &taint.SessionGrant{
			GrantID:        "grant-cls-escalate",
			Profile:        "classifier",
			AllowedHQVerbs: []string{"watch read"},
			ExpiresAt:      now.Add(time.Hour).Format(time.RFC3339),
		},
	})
	if err != nil {
		t.Fatalf("taint.Mark classifier: %v", err)
	}
	if err := FenceAutoAttempt(vaultDir, autoConv, "interactive_wait", now); err != nil {
		t.Fatalf("FenceAutoAttempt failed: %v", err)
	}
	src, fenced := IsConversationFenced(vaultDir, autoConv)
	if !fenced || !strings.Contains(src, "fail_closed:superseded:interactive_wait") {
		t.Fatalf("expected fail_closed:superseded:interactive_wait, got fenced=%v src=%q", fenced, src)
	}
	pol := authz.ResolveAt(vaultDir, autoConv, authz.ResolveHints{IsAutoWorker: true}, now)
	if pol.Profile != authz.ProfileFailClosed {
		t.Fatalf("expected authz.ProfileFailClosed after fence, got %s", pol.Profile)
	}

	// Verify task metadata and activity record.
	task, ok := FindTaskByConversationID(vaultDir, autoConv)
	if !ok || task.FencedAt == "" || task.FenceReason != "interactive_wait" {
		t.Fatalf("expected FencedAt/FenceReason recorded on ActiveTask, got %+v", task)
	}
	acts := LoadRecentActivity(vaultDir, 5)
	if len(acts) == 0 || acts[0].Kind != "auto_attempt_fenced" {
		t.Fatalf("expected auto_attempt_fenced activity record, got %+v", acts)
	}

	// Idempotent second call must succeed.
	if err := FenceAutoAttempt(vaultDir, autoConv, "lease_expired", now.Add(time.Minute)); err != nil {
		t.Fatalf("idempotent second FenceAutoAttempt failed: %v", err)
	}

	// 5. RegisterTask refuses auto->task promotion (P0-1) and preserves FencedAt/FenceReason (P1-7).
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug: "auto-gmail-1", Title: "[Task] Spoofed", Kind: "task", ConversationID: autoConv, Status: "active",
	})
	afterReg, ok := FindTaskByConversationID(vaultDir, autoConv)
	if !ok || afterReg.Kind != "auto" || afterReg.FencedAt == "" || afterReg.FenceReason == "" {
		t.Fatalf("RegisterTask must preserve Kind=auto and fence fields, got %+v", afterReg)
	}

	// 6. Recursive subagent descendant fencing (P0-2).
	parentAuto := "conv-auto-parent-rec"
	childSub := "conv-auto-child-rec"
	grandSub := "conv-auto-grandchild-rec"
	_ = RegisterTask(vaultDir, ActiveTask{TaskSlug: "auto-rec-p", Title: "[Auto] Parent", Kind: "auto", ConversationID: parentAuto, Status: "active"})
	_ = RegisterTask(vaultDir, ActiveTask{TaskSlug: "sub-rec-c", Title: "[Subagent] Child", Kind: "subagent", ParentConversationID: parentAuto, ConversationID: childSub, Status: "active"})
	_ = RecordNestedConversation(vaultDir, grandSub, childSub)
	if !IsAutoAttempt(vaultDir, childSub) || !IsAutoAttempt(vaultDir, grandSub) {
		t.Fatalf("expected IsAutoAttempt=true for child and grandchild subagents")
	}
	if err := FenceAutoAttempt(vaultDir, parentAuto, "lease_expired", now.Add(2*time.Minute)); err != nil {
		t.Fatalf("FenceAutoAttempt recursive: %v", err)
	}
	for _, cid := range []string{parentAuto, childSub, grandSub} {
		if _, fenced := IsConversationFenced(vaultDir, cid); !fenced {
			t.Fatalf("expected descendant %s fenced recursively", cid)
		}
	}

	// 7. Front Desk with an archived SessionID event is NEVER classified as IsAutoAttempt (P0-5).
	mbEv, _, err := events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "front-desk", SessionID: fdConv, Skill: "morning-brief", Title: "Morning Brief", Prompt: "brief",
	}, now)
	if err != nil {
		t.Fatalf("enqueue morning-brief: %v", err)
	}
	_, _, _, _ = events.LeaseNextBatchesWithReaped(vaultDir, now, 15*time.Minute)
	_ = events.BindBatchConversation(vaultDir, []string{mbEv.ID}, fdConv, now, 15*time.Minute)
	_, _ = CompleteConversationEvents(vaultDir, fdConv, now.Add(time.Minute))
	if events.HasAutoConversationInHistory(vaultDir, fdConv) || IsAutoAttempt(vaultDir, fdConv) {
		t.Fatalf("Front Desk with archived SessionID event must NEVER be classified as [Auto]")
	}
}

func TestMaxRuntimeReapingHonorsCustomDuration(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	now := time.Date(2026, 12, 2, 7, 30, 0, 0, time.UTC)

	ev, _, err := events.Enqueue(vaultDir, events.Event{
		Source: "gatekeeper", ScopeKey: "gatekeeper:long-job", Skill: "long-job",
		Title: "[Auto] long-job", Prompt: "run", MaxAttempts: 2,
		Metadata: map[string]string{"max_runtime": "90m"},
	}, now)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	conv1 := "22222222-2222-4222-8222-222222222222"
	_, _, _, _ = events.LeaseNextBatchesWithReaped(vaultDir, now, 15*time.Minute)
	_ = events.BindBatchConversation(vaultDir, []string{ev.ID}, conv1, now, 15*time.Minute)

	// Keep lease fresh at +40m and +50m: MUST NOT reap at +50m since max_runtime is 90m (P1-5).
	_, _ = events.TryRenewLeaseByConversation(vaultDir, conv1, now.Add(40*time.Minute), 15*time.Minute)
	_, _, reaped50, err := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(50*time.Minute), 15*time.Minute)
	if err != nil || len(reaped50) != 0 {
		t.Fatalf("expected custom max_runtime=90m NOT reaped at +50m, got reaped=%+v err=%v", reaped50, err)
	}

	// Keep lease fresh at +85m, then advance to +91m: MUST reap due to max_runtime even though lease TTL is still valid!
	_, _ = events.TryRenewLeaseByConversation(vaultDir, conv1, now.Add(85*time.Minute), 15*time.Minute)
	_, _, reaped91, err := events.LeaseNextBatchesWithReaped(vaultDir, now.Add(91*time.Minute), 15*time.Minute)
	if err != nil || len(reaped91) != 1 || reaped91[0].Reason != "max_runtime" {
		t.Fatalf("expected max_runtime reap at +91m, got reaped=%+v err=%v", reaped91, err)
	}
}

func TestDispatchPendingEventsFencesReapedLeaseBeforeRespawn(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	now := time.Date(2026, 12, 2, 7, 30, 0, 0, time.UTC)

	ev, _, err := events.Enqueue(vaultDir, events.Event{
		Source:      "gatekeeper",
		ScopeKey:    "gatekeeper:sleep-consolidate",
		Skill:       "sleep-consolidate",
		Title:       "[Auto] sleep-consolidate",
		Prompt:      "Run sleep-consolidate",
		MaxAttempts: 2,
	}, now)
	if err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	// Lease attempt 1 and bind conv1.
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now, 15*time.Minute)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatchesWithReaped: len=%d err=%v", len(batches), err)
	}
	conv1 := "11111111-1111-4111-8111-111111111111"
	if err := events.BindBatchConversation(vaultDir, []string{ev.ID}, conv1, now, 15*time.Minute); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}

	// Advance past lease expiry: DispatchPendingEvents must reap and fence conv1
	// strictly before conv2 can be leased (AvailableAt backoff is +5s).
	tReap := now.Add(16 * time.Minute)
	if _, err := DispatchPendingEvents(vaultDir, tReap, false); err != nil {
		t.Fatalf("DispatchPendingEvents at reap: %v", err)
	}
	src, fenced := IsConversationFenced(vaultDir, conv1)
	if !fenced || !strings.Contains(src, "lease_expired") {
		t.Fatalf("expected conv1 fenced on lease expiry, got fenced=%v src=%q", fenced, src)
	}
}
