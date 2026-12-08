package kernel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func enableHostPresetBridge(t *testing.T, vaultDir string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\n"), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
}

func TestDispatchWatchPrestageOutageVsPermanentAndDesktopDeferred(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	enableHostPresetBridge(t, vaultDir)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	origPrestage := RegisteredWatchPrestage
	t.Cleanup(func() { RegisteredWatchPrestage = origPrestage })

	// 1. Connector-wide auth_expired outage -> defers WITHOUT incrementing AttemptCount, 0 ActiveTasks, brief_rollup emitted.
	RegisteredWatchPrestage = func(_ context.Context, _ string, batch events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusUnavailable,
			TotalThreads:   1,
			MissingThreads: []string{"th-outage"},
			ErrorCode:      "auth_expired",
			ErrorSummary:   "token expired",
			StagedAt:       ts.UTC().Format(time.RFC3339),
		}
	}
	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{{
		Source:   "connector:gmail",
		ScopeKey: "watch:gmail:work",
		Skill:    "inbox-triage",
		Title:    "Outage Mail",
		Prompt:   "Read th-outage",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-outage", "item_id": "m-out"},
	}}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	actions, err := DispatchPendingEvents(vaultDir, now, false)
	if err != nil {
		t.Fatalf("DispatchPendingEvents(outage): %v", err)
	}
	if HasMaterialDispatchActions(actions) || len(actions) != 1 || !strings.Contains(actions[0], " (deferred: ") {
		t.Fatalf("expected non-material deferred action, got %v", actions)
	}
	if tasks, _ := ListTasks(vaultDir); len(tasks) != 0 {
		t.Fatalf("expected 0 ActiveTasks on prestage deferral (runs before RegisterTask), got %+v", tasks)
	}
	pending, _ := events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pending) != 1 || pending[0].AttemptCount != 0 {
		t.Fatalf("expected AttemptCount=0 on connector-wide outage, got %+v", pending)
	}
	obItems, _ := outbox.List(vaultDir, "", "", now)
	if len(obItems) != 1 || obItems[0].Tier != outbox.TierBriefRollup {
		t.Fatalf("expected 1 brief_rollup notice on connector-wide outage, got %+v", obItems)
	}

	// 2. Per-thread permanent error -> increments AttemptCount (and drops at MaxAttempts).
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusUnavailable,
			TotalThreads:   1,
			MissingThreads: []string{"th-outage"},
			ErrorCode:      "permanent",
			PermanentOnly:  true,
			ErrorSummary:   "thread deleted",
			StagedAt:       ts.UTC().Format(time.RFC3339),
		}
	}
	if _, err := DispatchPendingEvents(vaultDir, now.Add(3*time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(permanent): %v", err)
	}
	pending, _ = events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pending) != 1 || pending[0].AttemptCount != 1 {
		t.Fatalf("expected AttemptCount=1 on permanent error, got %+v", pending)
	}

	// 3. desktop_deferred: AttemptCount unchanged within 7d; drops once CreatedAt >= 7d.
	v2 := t.TempDir()
	_ = os.MkdirAll(filepath.Join(v2, "memory"), 0o700)
	enableHostPresetBridge(t, v2)
	RegisteredWatchPrestage = func(_ context.Context, _ string, _ events.LeasedBatch, ts time.Time) watcher.BatchPrestageReport {
		return watcher.BatchPrestageReport{
			Status:         watcher.PrestageStatusDesktopDeferred,
			TotalThreads:   1,
			MissingThreads: []string{"th-desk"},
			ErrorCode:      "desktop_deferred",
			ErrorSummary:   "no active desktop conversation",
			StagedAt:       ts.UTC().Format(time.RFC3339),
		}
	}
	_, _, _ = events.EnqueueBatch(v2, []events.Event{{
		Source:   "connector:gchat",
		ScopeKey: "watch:gchat:work",
		Skill:    "inbox-triage",
		Title:    "Desktop Chat",
		Prompt:   "Read th-desk",
		Metadata: map[string]string{"connector": "gchat", "account": "work", "thread_key": "th-desk", "item_id": "m-d"},
	}}, now)
	if _, err := DispatchPendingEvents(v2, now.Add(time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(desktop <7d): %v", err)
	}
	pend2, _ := events.ListPendingWatcherEvents(v2, "gchat", "work")
	if len(pend2) != 1 || pend2[0].AttemptCount != 0 {
		t.Fatalf("expected desktop_deferred AttemptCount=0 before 7d, got %+v", pend2)
	}
	if _, err := DispatchPendingEvents(v2, now.Add(watcher.DesktopDeferredMaxAge+time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(desktop >7d): %v", err)
	}
	pend2, _ = events.ListPendingWatcherEvents(v2, "gchat", "work")
	if len(pend2) != 0 {
		t.Fatalf("expected desktop_deferred dropped past 7d cap, still pending: %+v", pend2)
	}
}

func TestDispatchWatchPrestagePartialLeaseSplit(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	enableHostPresetBridge(t, vaultDir)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// Enqueue 3 events in one ScopeKey: t1 (staged), t2 (transient missing), t3 (permanent missing).
	_, _, err := events.EnqueueBatch(vaultDir, []events.Event{
		{
			Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
			Title: "Mail 1", Prompt: "Read th-1",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-1", "item_id": "m1"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
			Title: "Mail 2", Prompt: "Read th-2",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-2", "item_id": "m2"},
		},
		{
			Source: "connector:gmail", ScopeKey: "watch:gmail:work", Skill: "inbox-triage",
			Title: "Mail 3", Prompt: "Read th-3",
			Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-3", "item_id": "m3"},
		},
	}, now)
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 3 {
		t.Fatalf("LeaseNextBatchesWithReaped: %+v err=%v", batches, err)
	}
	var id2, id3 string
	for _, ev := range batches[0].Events {
		switch ev.Metadata["thread_key"] {
		case "th-2":
			id2 = ev.ID
		case "th-3":
			id3 = ev.ID
		}
	}
	kept, dropped, err := events.SplitLeasedBatch(vaultDir, batches[0], map[string]events.SplitReleaseRule{
		id2: {Reason: "transient failure", Delay: watcher.OutageDeferDelay, CountAttempt: false},
		id3: {Reason: "permanent failure", CountAttempt: true},
	}, now)
	if err != nil || len(dropped) != 0 {
		t.Fatalf("SplitLeasedBatch: dropped=%d err=%v", len(dropped), err)
	}
	if len(kept.Events) != 1 || kept.Events[0].Metadata["thread_key"] != "th-1" {
		t.Fatalf("expected kept batch strictly th-1, got %+v", kept.Events)
	}
	if strings.Contains(kept.Prompt, "th-2") || strings.Contains(kept.Prompt, "th-3") || !strings.Contains(kept.Prompt, "th-1") {
		t.Fatalf("kept prompt leaked released threads: %q", kept.Prompt)
	}
	pend, _ := events.ListPendingWatcherEvents(vaultDir, "gmail", "work")
	if len(pend) != 2 {
		t.Fatalf("expected 2 released pending events, got %d", len(pend))
	}
	for _, ev := range pend {
		switch ev.ID {
		case id2:
			if ev.AttemptCount != 0 {
				t.Fatalf("expected transient released event AttemptCount=0, got %d", ev.AttemptCount)
			}
		case id3:
			if ev.AttemptCount != 1 {
				t.Fatalf("expected permanent released event AttemptCount=1, got %d", ev.AttemptCount)
			}
		}
	}
}

func TestDispatchCompletedAckedLeaseReapCleansStageWithoutFencing(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o700)
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	convID := "00000000-0000-4000-8000-000000006299"

	qt := connector.QuarantinedThread{HeadItemID: "m1", Messages: []connector.QuarantinedMessage{{ItemID: "m1", Body: "done"}}}
	if _, err := watcher.SaveStagedThread(vaultDir, "gmail", "work", "th-acked", qt, now, now, "daemon_dispatch"); err != nil {
		t.Fatalf("SaveStagedThread: %v", err)
	}
	_, _, _ = events.EnqueueBatch(vaultDir, []events.Event{{
		Source:   "connector:gmail",
		ScopeKey: "watch:gmail:work",
		Skill:    "inbox-triage",
		Title:    "Acked Mail",
		Prompt:   "Read th-acked",
		Metadata: map[string]string{"connector": "gmail", "account": "work", "thread_key": "th-acked", "item_id": "m1"},
	}}, now)
	batches, _, _, _ := events.LeaseNextBatchesWithReaped(vaultDir, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, batches[0].EventIDs(), convID, now, events.DefaultLeaseTTL)

	// Ack leaves staged file untouched (zero rewrite on ack).
	if n, err := watcher.Ack(context.Background(), vaultDir, nil, convID, now.Add(time.Minute)); err != nil || n != 1 {
		t.Fatalf("Ack: n=%d err=%v", n, err)
	}
	if _, _, ok := watcher.LoadStagedThread(vaultDir, "gmail", "work", "th-acked", now.Add(time.Minute)); !ok {
		t.Fatalf("Ack should not delete staged thread before Stop/reap")
	}

	// Simulate missed Stop: lease expires >15m later and DispatchPendingEvents reaps it.
	if _, err := DispatchPendingEvents(vaultDir, now.Add(events.DefaultLeaseTTL+2*time.Minute), false); err != nil {
		t.Fatalf("DispatchPendingEvents(reap): %v", err)
	}
	if _, err := os.Stat(watcher.StagedThreadPath(vaultDir, "gmail", "work", "th-acked")); !os.IsNotExist(err) {
		t.Fatalf("expected completedAcked lease reap to unlink staged file")
	}
	if _, fenced := IsConversationFenced(vaultDir, convID); fenced {
		t.Fatalf("completedAcked worker %s must NOT be fenced!", convID)
	}
}
