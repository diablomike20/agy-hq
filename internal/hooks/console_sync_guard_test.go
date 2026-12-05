package hooks

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zjshen14/agy-hq/internal/kernel"
)

func TestPreToolDeniesColdUnhydratedConsoleSyncPlaceholder(t *testing.T) {
	vaultDir := t.TempDir()
	artDir := t.TempDir()
	convID := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if err := kernel.SetFrontDesk(vaultDir, convID, artDir); err != nil {
		t.Fatal(err)
	}
	// Intentionally leave CONSOLE.md and hq_console.md absent.
	payload := map[string]interface{}{
		"conversation_id": convID,
		"artifact_dir":    artDir,
		"tool_call": map[string]interface{}{
			"name": "write_file",
			"args": map[string]interface{}{
				"Path":      filepath.Join(artDir, "hq_console.md"),
				"Content":   "{{HQ_SYNC}}",
				"Overwrite": true,
			},
		},
	}
	inBytes, _ := json.Marshal(payload)
	var out bytes.Buffer
	if _, err := HandlePreToolUseWithSync(bytes.NewReader(inBytes), &out, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUseWithSync failed: %v", err)
	}
	if !strings.Contains(out.String(), `"decision":"deny"`) && !strings.Contains(out.String(), `"decision": "deny"`) {
		t.Fatalf("expected cold unhydrated {{HQ_SYNC}} to be denied rather than writing literal placeholder, got: %s", out.String())
	}
}
