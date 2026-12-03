package hooks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func TestDreamMemoryWriteGuardAndProtectedStore(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "topics"), 0o755)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "entities"), 0o755)
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "dream"), 0o700)
	_ = os.WriteFile(filepath.Join(vaultDir, "MEMORY.md"), []byte("# Memory\n"), 0o600)

	autoConv1 := "conv-auto-holder"
	autoConv2 := "conv-auto-nonholder"
	interConv := "conv-interactive-user"
	for _, tc := range []struct {
		slug, conv, kind string
	}{
		{"auto-dream-1", autoConv1, "auto"},
		{"auto-dream-2", autoConv2, "auto"},
		{"task-interactive", interConv, "task"},
	} {
		_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
			TaskSlug:       tc.slug,
			Title:          tc.slug,
			Kind:           tc.kind,
			ConversationID: tc.conv,
			Status:         "active",
		})
	}

	makeWriteCall := func(convID, targetPath string) []byte {
		b, _ := json.Marshal(map[string]interface{}{
			"conversationId": convID,
			"toolCall": map[string]interface{}{
				"name": "write_file",
				"args": map[string]interface{}{
					"Path":    targetPath,
					"Content": "updated",
				},
			},
		})
		return b
	}

	memTargets := []string{
		filepath.Join(vaultDir, "MEMORY.md"),
		filepath.Join(vaultDir, "memory", "topics", "architecture.md"),
		filepath.Join(vaultDir, "memory", "entities", "team.md"),
	}

	// 1. Before dream begin, [Auto] workers are denied edits to MEMORY.md, topics/, entities/.
	for _, target := range memTargets {
		resp := runPreToolRaw(t, vaultDir, makeWriteCall(autoConv1, target))
		if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "DREAM_NOT_HOLDER") {
			t.Fatalf("expected DREAM_NOT_HOLDER deny for %s, got: %v", target, resp)
		}
	}

	// 2. Interactive session is unrestricted on MEMORY.md, topics/, entities/.
	for _, target := range memTargets {
		resp := runPreToolRaw(t, vaultDir, makeWriteCall(interConv, target))
		if resp["decision"] == "deny" {
			t.Fatalf("expected interactive write allowed for %s, got: %v", target, resp)
		}
	}

	// 3. Direct writes to memory/dream/ and memory/dream_cursor.json are denied for ALL sessions.
	for _, conv := range []string{interConv, autoConv1} {
		for _, prot := range []string{
			filepath.Join(vaultDir, "memory", "dream", "run.json"),
			filepath.Join(vaultDir, "memory", "dream_cursor.json"),
		} {
			resp := runPreToolRaw(t, vaultDir, makeWriteCall(conv, prot))
			if resp["decision"] != "deny" {
				t.Fatalf("expected protected-store deny for conv=%s path=%s, got: %v", conv, prot, resp)
			}
		}
	}

	// 4. Once autoConv1 acquires dream run, autoConv1 is allowed and refreshes heartbeat, while autoConv2 stays denied.
	oldHB := time.Date(2026, 12, 3, 7, 0, 0, 0, time.UTC)
	if _, err := vault.BeginDreamRun(vaultDir, vault.BeginDreamRunOptions{
		HolderConvID:    autoConv1,
		EventID:         "evt-guard",
		PlanGeneratedAt: oldHB.Format(time.RFC3339),
		Now:             oldHB,
	}); err != nil {
		t.Fatalf("BeginDreamRun: %v", err)
	}
	resp := runPreToolRaw(t, vaultDir, makeWriteCall(autoConv1, memTargets[0]))
	if resp["decision"] == "deny" {
		t.Fatalf("expected active holder allowed to write MEMORY.md, got: %v", resp)
	}
	if run, ok := vault.LoadDreamRun(vaultDir); !ok || run.HeartbeatAt == oldHB.Format(time.RFC3339) {
		t.Fatalf("expected holder write to refresh HeartbeatAt, got: %+v", run)
	}
	resp2 := runPreToolRaw(t, vaultDir, makeWriteCall(autoConv2, memTargets[0]))
	if resp2["decision"] != "deny" || !strings.Contains(resp2["reason"].(string), "DREAM_NOT_HOLDER") {
		t.Fatalf("expected non-holder autoConv2 denied, got: %v", resp2)
	}
}
