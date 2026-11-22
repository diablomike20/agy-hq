package hooks

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
)

type capturedOneShotDelivery struct {
	SessionID string
	Title     string
	Text      string
}

func stubOneShotDelivery(t *testing.T) *[]capturedOneShotDelivery {
	t.Helper()
	var deliveries []capturedOneShotDelivery
	prev := kernel.DeliverOneShotMessageFn
	kernel.DeliverOneShotMessageFn = func(_, sessionID, title, text string, _ bool) (string, error) {
		deliveries = append(deliveries, capturedOneShotDelivery{
			SessionID: sessionID,
			Title:     title,
			Text:      text,
		})
		return "ok", nil
	}
	t.Cleanup(func() { kernel.DeliverOneShotMessageFn = prev })
	return &deliveries
}

func runStopHookJSON(t *testing.T, vaultDir string, payload map[string]interface{}) {
	t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal stop payload: %v", err)
	}
	var out bytes.Buffer
	if err := HandleStop(bytes.NewReader(raw), &out, vaultDir); err != nil {
		t.Fatalf("HandleStop: %v", err)
	}
}

func TestOneShotStopWaitsForBackgroundSubagentsThenNotifiesOnceAndArchives(t *testing.T) {
	vaultDir := t.TempDir()
	deliveries := stubOneShotDelivery(t)

	const deskConv = "11111111-1111-4111-8111-111111111100"
	const bgConv = "11111111-1111-4111-8111-111111111101"
	if err := kernel.SetFrontDesk(vaultDir, deskConv, ""); err != nil {
		t.Fatalf("SetFrontDesk: %v", err)
	}
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "bg-fix",
		Title:                "[Task:core] bg-fix",
		Kind:                 "task",
		ConversationID:       bgConv,
		Status:               "active",
		Ephemeral:            true,
		OneShot:              true,
		NotifyConversationID: deskConv,
	}); err != nil {
		t.Fatalf("RegisterTask: %v", err)
	}

	// 1. Intermediate Stop while child native subagent is still running (fullyIdle=false):
	//    must stay active, must NOT notify, must NOT queue sidebar archive.
	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId":    bgConv,
		"executionNum":      1,
		"fullyIdle":         false,
		"terminationReason": "NO_TOOL_CALL",
		"lastResponse":      "Waiting on child research subagent...",
	})
	if len(*deliveries) != 0 {
		t.Fatalf("expected 0 deliveries while awaitingBackgroundTurn, got %+v", *deliveries)
	}
	task1, ok := kernel.FindTaskByConversationID(vaultDir, bgConv)
	if !ok || task1.Status != "active" || task1.NotifiedAt != "" {
		t.Fatalf("expected task to remain active and un-notified while fullyIdle=false, got %+v", task1)
	}
	if kernel.HasQueuedSidebarArchive(vaultDir, bgConv) {
		t.Fatalf("expected no sidebar archive queued while fullyIdle=false")
	}

	// 2. Final clean idle Stop (fullyIdle=true):
	//    must archive, queue SidebarSync, set NotifiedAt, and deliver concise takeaway once.
	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId":    bgConv,
		"executionNum":      2,
		"fullyIdle":         true,
		"terminationReason": "NO_TOOL_CALL",
		"lastResponse":      "Fixed the race condition and all tests pass.",
	})
	if len(*deliveries) != 1 {
		t.Fatalf("expected 1 delivery on clean idle Stop, got %+v", *deliveries)
	}
	d := (*deliveries)[0]
	if d.SessionID != deskConv || !strings.Contains(d.Text, "bg-fix") || !strings.Contains(d.Text, "Fixed the race condition") || !strings.Contains(d.Text, "conversation://"+bgConv) {
		t.Fatalf("unexpected delivery payload: %+v", d)
	}
	task2, ok := kernel.FindTaskByConversationID(vaultDir, bgConv)
	if !ok || task2.Status != "archived" || task2.NotifiedAt == "" {
		t.Fatalf("expected OneShot task archived with NotifiedAt set, got %+v", task2)
	}
	if !kernel.HasQueuedSidebarArchive(vaultDir, bgConv) {
		t.Fatalf("expected SidebarSync archive queued for clean unpinned OneShot task")
	}

	// 3. Duplicate Stop must NOT re-notify.
	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId":    bgConv,
		"executionNum":      3,
		"fullyIdle":         true,
		"terminationReason": "NO_TOOL_CALL",
		"lastResponse":      "Duplicate turn.",
	})
	if len(*deliveries) != 1 {
		t.Fatalf("expected exactly-once delivery on duplicate Stop, got %d", len(*deliveries))
	}
}

func TestOneShotStopOnErrorNotifiesAndSkipsSidebarArchive(t *testing.T) {
	vaultDir := t.TempDir()
	deliveries := stubOneShotDelivery(t)

	const deskConv = "22222222-2222-4222-8222-222222222200"
	const bgConv = "22222222-2222-4222-8222-222222222201"
	_ = kernel.SetFrontDesk(vaultDir, deskConv, "")
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "bg-err",
		Title:                "[Task:core] bg-err",
		Kind:                 "task",
		ConversationID:       bgConv,
		Status:               "active",
		Ephemeral:            true,
		OneShot:              true,
		NotifyConversationID: deskConv,
	})

	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId": bgConv,
		"executionNum":   1,
		"fullyIdle":      true,
		"error":          "unit tests failed in internal/foo",
		"lastResponse":   "Hit a compilation error.",
	})
	if len(*deliveries) != 1 || !strings.Contains((*deliveries)[0].Text, "stopped with an error") || !strings.Contains((*deliveries)[0].Text, "unit tests failed") {
		t.Fatalf("expected error notification to Front Desk, got %+v", *deliveries)
	}
	task, ok := kernel.FindTaskByConversationID(vaultDir, bgConv)
	if !ok || task.Status != "completed" {
		t.Fatalf("expected errored OneShot task status=completed (not archived), got %+v", task)
	}
	if kernel.HasQueuedSidebarArchive(vaultDir, bgConv) {
		t.Fatalf("expected errored OneShot task to skip sidebar archiving so user can inspect")
	}
}

func TestMultiTurnSpawnNeverAutoNotifiesOrArchivesOnStop(t *testing.T) {
	vaultDir := t.TempDir()
	deliveries := stubOneShotDelivery(t)

	const deskConv = "33333333-3333-4333-8333-333333333300"
	const taskConv = "33333333-3333-4333-8333-333333333301"
	_ = kernel.SetFrontDesk(vaultDir, deskConv, "")
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "rfc-review",
		Title:          "[Task:core] rfc-review",
		Kind:           "task",
		ConversationID: taskConv,
		Status:         "active",
	})

	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId":    taskConv,
		"executionNum":      1,
		"fullyIdle":         true,
		"terminationReason": "NO_TOOL_CALL",
		"lastResponse":      "Drafted RFC-0028; waiting for your review.",
	})
	if len(*deliveries) != 0 {
		t.Fatalf("expected 0 deliveries for multi-turn task, got %+v", *deliveries)
	}
	task, ok := kernel.FindTaskByConversationID(vaultDir, taskConv)
	if !ok || task.Status != "active" {
		t.Fatalf("expected multi-turn task to stay active on Stop, got %+v", task)
	}
	if kernel.HasQueuedSidebarArchive(vaultDir, taskConv) {
		t.Fatalf("expected multi-turn task not to enqueue sidebar archive")
	}
}

func TestOneShotStopRedactsTaintedSessionResponse(t *testing.T) {
	vaultDir := t.TempDir()
	deliveries := stubOneShotDelivery(t)

	const deskConv = "44444444-4444-4444-8444-444444444400"
	const bgConv = "44444444-4444-4444-8444-444444444401"
	_ = kernel.SetFrontDesk(vaultDir, deskConv, "")
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "bg-tainted",
		Title:                "[Task:inbox] bg-tainted",
		Kind:                 "task",
		ConversationID:       bgConv,
		Status:               "active",
		Ephemeral:            true,
		OneShot:              true,
		NotifyConversationID: deskConv,
	})
	if err := taint.MarkSession(vaultDir, bgConv, "untrusted_email"); err != nil {
		t.Fatalf("MarkSession: %v", err)
	}

	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId":    bgConv,
		"executionNum":      1,
		"fullyIdle":         true,
		"terminationReason": "NO_TOOL_CALL",
		"lastResponse":      "RAW_PROMPT_INJECTION_SECRET_PAYLOAD",
	})
	if len(*deliveries) != 1 {
		t.Fatalf("expected 1 redacted delivery, got %+v", *deliveries)
	}
	if strings.Contains((*deliveries)[0].Text, "RAW_PROMPT_INJECTION_SECRET_PAYLOAD") {
		t.Fatalf("tainted OneShot delivery must never forward raw response text: %s", (*deliveries)[0].Text)
	}
	if !strings.Contains((*deliveries)[0].Text, "tainted session") {
		t.Fatalf("expected redacted tainted notice, got: %s", (*deliveries)[0].Text)
	}
}

func TestOneShotExplicitCompleteDoesNotDoubleNotifyOnStop(t *testing.T) {
	vaultDir := t.TempDir()
	deliveries := stubOneShotDelivery(t)

	const deskConv = "55555555-5555-4555-8555-555555555500"
	const bgConv = "55555555-5555-4555-8555-555555555501"
	_ = kernel.SetFrontDesk(vaultDir, deskConv, "")
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "bg-explicit",
		Title:                "[Task:core] bg-explicit",
		Kind:                 "task",
		ConversationID:       bgConv,
		Status:               "active",
		Ephemeral:            true,
		OneShot:              true,
		NotifyConversationID: deskConv,
	})

	if err := kernel.CompleteTask(vaultDir, "bg-explicit", "Explicit concise takeaway."); err != nil {
		t.Fatalf("CompleteTask: %v", err)
	}
	if len(*deliveries) != 1 || !strings.Contains((*deliveries)[0].Text, "Explicit concise takeaway.") {
		t.Fatalf("expected CompleteTask to deliver explicit takeaway once, got %+v", *deliveries)
	}

	runStopHookJSON(t, vaultDir, map[string]interface{}{
		"conversationId":    bgConv,
		"executionNum":      1,
		"fullyIdle":         true,
		"terminationReason": "NO_TOOL_CALL",
		"lastResponse":      "All done.",
	})
	if len(*deliveries) != 1 {
		t.Fatalf("expected Stop after CompleteTask NOT to double-notify, got %d deliveries", len(*deliveries))
	}
	task, ok := kernel.FindTaskByConversationID(vaultDir, bgConv)
	if !ok || task.Status != "archived" {
		t.Fatalf("expected Stop after CompleteTask to archive unpinned OneShot task, got %+v", task)
	}
	if !kernel.HasQueuedSidebarArchive(vaultDir, bgConv) {
		t.Fatalf("expected SidebarSync archive queued on Stop after explicit CompleteTask")
	}
}
