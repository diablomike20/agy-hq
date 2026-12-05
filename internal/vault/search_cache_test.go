package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestJournalSearchCachePermissionsInPlaceRewriteTaintAndForget(t *testing.T) {
	forceSearchCacheForTest.Store(true)
	defer forceSearchCacheForTest.Store(false)

	vaultDir := t.TempDir()
	dateDir := filepath.Join(vaultDir, "memory", "journal", "2026-12-01")
	hiddenDir := filepath.Join(vaultDir, "memory", "journal", ".hidden")
	if err := os.MkdirAll(dateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(hiddenDir, 0o700); err != nil {
		t.Fatal(err)
	}

	jFile := filepath.Join(dateDir, "conv-1-1.json")
	hiddenFile := filepath.Join(hiddenDir, "conv-h-1.json")
	rec := JournalRecord{
		Timestamp:       "2026-12-01T10:00:00Z",
		ConversationID:  "conv-1",
		ExecutionNum:    1,
		UserPrompt:      "Find quarterly alpha widget benchmarks",
		ResponseSummary: "Completed alpha widget analysis",
		TaintedSession:  false,
	}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(jFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hiddenFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// Backdate mtimes past the 50ms clock guard so the bucket is eligible to be persisted.
	past := time.Now().Add(-5 * time.Second)
	_ = os.Chtimes(jFile, past, past)
	_ = os.Chtimes(dateDir, past, past)

	docs, ok := collectJournalSearchDocsCached(vaultDir)
	if !ok || len(docs) != 1 {
		t.Fatalf("expected 1 journal search doc (skipping .hidden), got ok=%v len=%d", ok, len(docs))
	}

	cachePath := filepath.Join(vaultDir, "memory", "obs", "journal_search_cache.json")
	st, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("expected journal_search_cache.json to exist: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected journal_search_cache.json mode 0600, got %04o", perm)
	}

	// Simulate an in-place rewrite (O_TRUNC, keeping dateDir mtime unchanged) that flips TaintedSession=true.
	rec.TaintedSession = true
	rawTainted, _ := json.Marshal(rec)
	if err := os.WriteFile(jFile, rawTainted, 0o600); err != nil {
		t.Fatal(err)
	}
	t2 := time.Now().Add(-2 * time.Second)
	_ = os.Chtimes(jFile, t2, t2)
	_ = os.Chtimes(dateDir, past, past) // explicitly preserve old dir mtime to prove bucket fingerprint catches file rewrite

	docsAfterTaint, ok := collectJournalSearchDocsCached(vaultDir)
	if !ok || len(docsAfterTaint) != 0 {
		t.Fatalf("expected tainted in-place rewrite to be excluded immediately, got ok=%v len=%d", ok, len(docsAfterTaint))
	}

	// Seed sibling derived cache files and verify ForgetMemory unconditionally deletes all of them.
	obsDir := filepath.Join(vaultDir, "memory", "obs")
	derivedCaches := []string{
		"journal_search_cache.json",
		"journal_hints_cache.json",
		"summary_cache.json",
		"worktree_status_cache.json",
		"fd_reconcile_stamp.json",
	}
	for _, name := range derivedCaches {
		if err := os.WriteFile(filepath.Join(obsDir, name), []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := ForgetMemory(vaultDir, "alpha widget", "", "", false, false); err != nil {
		t.Fatalf("ForgetMemory failed: %v", err)
	}
	for _, name := range derivedCaches {
		if _, err := os.Stat(filepath.Join(obsDir, name)); !os.IsNotExist(err) {
			t.Fatalf("expected ForgetMemory to delete derived cache %s", name)
		}
	}
}
