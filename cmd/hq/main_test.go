package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/taint"
)

func TestResolveBodyInput(t *testing.T) {
	// 1. Inline --body
	got, err := resolveBodyInput("hello", false, "", strings.NewReader(""))
	if err != nil || got != "hello" {
		t.Fatalf("inline body: got (%q, %v)", got, err)
	}

	// 2. --body-stdin preserves '$' and multi-line content
	stdinMsg := "Total reimbursement: $382.34\nSecond line with $100 and $VAR."
	got, err = resolveBodyInput("", true, "", strings.NewReader(stdinMsg))
	if err != nil || got != stdinMsg {
		t.Fatalf("body-stdin: got (%q, %v), want %q", got, err, stdinMsg)
	}

	// 3. --body-file preserves '$' and multi-line content
	tmpFile := filepath.Join(t.TempDir(), "msg.txt")
	if err := os.WriteFile(tmpFile, []byte(stdinMsg), 0o600); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	got, err = resolveBodyInput("", false, tmpFile, strings.NewReader(""))
	if err != nil || got != stdinMsg {
		t.Fatalf("body-file: got (%q, %v), want %q", got, err, stdinMsg)
	}

	// 4. Conflicting flags fail cleanly
	if _, err := resolveBodyInput("inline", true, "", strings.NewReader("stdin")); err == nil {
		t.Fatalf("expected error combining --body and --body-stdin")
	}
	if _, err := resolveBodyInput("inline", false, tmpFile, strings.NewReader("")); err == nil {
		t.Fatalf("expected error combining --body and --body-file")
	}
	if _, err := resolveBodyInput("", true, tmpFile, strings.NewReader("stdin")); err == nil {
		t.Fatalf("expected error combining --body-stdin and --body-file")
	}
}

func TestFormatBodyVerificationSummary(t *testing.T) {
	single := formatBodyVerificationSummary("Amount is $382.34")
	if !strings.Contains(single, "17 bytes, 17 runes, 1 '$' chars") || !strings.Contains(single, `line: "Amount is $382.34"`) {
		t.Fatalf("unexpected single-line summary: %s", single)
	}

	multi := formatBodyVerificationSummary("Line one $10\nLine two $20\nLine three $30")
	if !strings.Contains(multi, "3 '$' chars") || !strings.Contains(multi, `first: "Line one $10"`) || !strings.Contains(multi, `last: "Line three $30"`) {
		t.Fatalf("unexpected multi-line summary: %s", multi)
	}
}

func TestPreToolHookConcurrencyAndWatchPruneCLI(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	wsRoot := t.TempDir()
	vaultDir := filepath.Join(wsRoot, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory", "gmail", "mock"), 0o755); err != nil {
		t.Fatalf("mkdir mock gmail: %v", err)
	}
	mockMsgs := []map[string]interface{}{
		{
			"id":       "m-auto-1",
			"threadId": "th-bulk-1",
			"from":     "news@example.com",
			"subject":  "Weekly Digest",
			"payload": map[string]interface{}{
				"headers": []map[string]string{
					{"name": "Precedence", "value": "bulk"},
					{"name": "List-Unsubscribe", "value": "<https://example.com/unsub>"},
				},
			},
		},
		{
			"id":       "m-human-1",
			"threadId": "th-human-1",
			"from":     "alice@example.com",
			"subject":  "Review notes",
		},
		{
			"id":       "m-human-2",
			"threadId": "th-human-2",
			"from":     "bob@example.com",
			"subject":  "Launch checklist",
		},
	}
	rawMock, _ := json.Marshal(mockMsgs)
	if err := os.WriteFile(filepath.Join(vaultDir, "memory", "gmail", "mock", "messages.json"), rawMock, 0o644); err != nil {
		t.Fatalf("write mock messages: %v", err)
	}

	// 1. Run 8 concurrent `hq hook pre-tool` invocations; verify all succeed well under the 5s hook timeout
	// and do NOT regenerate CONSOLE.md on the PreToolUse hot path.
	start := time.Now()
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(binPath, "hook", "pre-tool")
			cmd.Dir = wsRoot
			cmd.Env = append(os.Environ(), "HQ_VAULT_DIR="+vaultDir, "ANTIGRAVITY_CONVERSATION_ID=00000000-0000-0000-0000-000000000111")
			cmd.Stdin = strings.NewReader(`{"conversationId":"00000000-0000-0000-0000-000000000111","toolCall":{"name":"run_command","args":{"CommandLine":"echo ok"}}}`)
			var out bytes.Buffer
			cmd.Stdout = &out
			cmd.Stderr = &out
			if err := cmd.Run(); err != nil || !strings.Contains(out.String(), `"decision":"allow"`) {
				errs <- os.ErrInvalid
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatalf("concurrent hq hook pre-tool failed: %v", e)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("expected 8 concurrent hq hook pre-tool calls to finish <3s, took %s", elapsed)
	}
	if _, stErr := os.Stat(filepath.Join(vaultDir, "CONSOLE.md")); !os.IsNotExist(stErr) {
		t.Fatalf("hq hook pre-tool must not regenerate CONSOLE.md on hot path")
	}

	// 2. Seed pending backlog (2 automated + 2 duplicate human-1 + 1 human-2) and verify `hq watch prune-backlog` + multi-thread `hq watch read`.
	now := time.Date(2026, 11, 17, 4, 0, 0, 0, time.UTC)
	mkEv := func(itemID, threadID string) events.Event {
		return events.Event{
			Source:       "connector:gmail",
			DedupKey:     "watch:gmail:default:" + itemID,
			ScopeKey:     "watch:gmail:default",
			Skill:        "inbox-triage",
			Title:        "[Auto] Channel Triage",
			Prompt:       "Triage " + itemID,
			TaintOnSpawn: true,
			Metadata: map[string]string{
				"requires_ack": "1",
				"connector":    "gmail",
				"account":      "default",
				"item_id":      itemID,
				"item_key":     itemID,
				"thread_key":   threadID,
			},
		}
	}
	_, _, _ = events.EnqueueBatch(vaultDir, []events.Event{
		mkEv("m-auto-1", "th-bulk-1"),
		mkEv("m-auto-2", "th-bulk-1"),
		mkEv("m-human-1", "th-human-1"),
		mkEv("m-human-1b", "th-human-1"),
		mkEv("m-human-2", "th-human-2"),
	}, now)

	pruneCmd := exec.Command(binPath, "watch", "prune-backlog", "--connector=gmail", "--json")
	pruneCmd.Dir = wsRoot
	pruneCmd.Env = append(os.Environ(), "HQ_VAULT_DIR="+vaultDir, "ANTIGRAVITY_CONVERSATION_ID=")
	pruneOut, err := pruneCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hq watch prune-backlog failed: %v (%s)", err, string(pruneOut))
	}
	var pruneRep struct {
		AutomatedPruned     int `json:"automated_pruned"`
		DuplicatesCoalesced int `json:"duplicates_coalesced"`
		RemainingPending    int `json:"remaining_pending"`
	}
	if err := json.Unmarshal(pruneOut, &pruneRep); err != nil {
		t.Fatalf("decode prune-backlog JSON: %v (%s)", err, string(pruneOut))
	}
	if pruneRep.AutomatedPruned != 2 || pruneRep.DuplicatesCoalesced != 1 || pruneRep.RemainingPending != 2 {
		t.Fatalf("unexpected prune-backlog counts: %+v (%s)", pruneRep, string(pruneOut))
	}

	// 3. Multi-thread `hq watch read --connector=gmail --thread=th-human-1,th-human-2 --json`
	readCmd := exec.Command(binPath, "watch", "read", "--connector=gmail", "--thread=th-human-1,th-human-2", "--conv=00000000-0000-0000-0000-000000000222", "--json")
	readCmd.Dir = wsRoot
	readCmd.Env = append(os.Environ(), "HQ_VAULT_DIR="+vaultDir)
	readOut, err := readCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hq watch read multi-thread failed: %v (%s)", err, string(readOut))
	}
	var readResp struct {
		Fenced  string                   `json:"fenced"`
		Threads []map[string]interface{} `json:"threads"`
	}
	if err := json.Unmarshal(readOut, &readResp); err != nil {
		t.Fatalf("decode read JSON: %v (%s)", err, string(readOut))
	}
	if len(readResp.Threads) != 2 || strings.Count(readResp.Fenced, "<<<HQ_UNTRUSTED_NONCE_") != 2 {
		t.Fatalf("expected 2 threads and 2 nonce fences in multi-thread CLI output, got %+v", readResp)
	}

	// 4. Verify `hq hook pre-tool` on manage_subagents(kill) and manage_task(kill) allows cleanly and quickly.
	for _, tc := range []struct {
		name    string
		payload string
	}{
		{
			name:    "manage_subagents_kill",
			payload: `{"conversationId":"00000000-0000-0000-0000-000000000111","toolCall":{"name":"manage_subagents","args":{"Action":"kill","ConversationIds":["00000000-0000-0000-0000-000000000333"]}}}`,
		},
		{
			name:    "manage_task_kill",
			payload: `{"conversationId":"00000000-0000-0000-0000-000000000111","toolCall":{"name":"manage_task","args":{"Action":"kill","TaskId":"00000000-0000-0000-0000-000000000111/task-99"}}}`,
		},
	} {
		tStart := time.Now()
		killCmd := exec.Command(binPath, "hook", "pre-tool")
		killCmd.Dir = wsRoot
		killCmd.Env = append(os.Environ(), "HQ_VAULT_DIR="+vaultDir, "ANTIGRAVITY_CONVERSATION_ID=00000000-0000-0000-0000-000000000111")
		killCmd.Stdin = strings.NewReader(tc.payload)
		killOut, kErr := killCmd.CombinedOutput()
		if kErr != nil || !strings.Contains(string(killOut), `"decision":"allow"`) {
			t.Fatalf("%s hook pre-tool failed: err=%v out=%s", tc.name, kErr, string(killOut))
		}
		if elapsed := time.Since(tStart); elapsed > 5*time.Second {
			t.Fatalf("%s hook pre-tool exceeded 5s budget: took %s", tc.name, elapsed)
		}
	}
}

func TestStatusCLIJSONAndQuiet(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-status-test-bin")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	wsRoot := t.TempDir()
	vaultDir := filepath.Join(wsRoot, "local")
	if err := os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755); err != nil {
		t.Fatalf("mkdir memory: %v", err)
	}

	baseEnv := make([]string, 0, len(os.Environ())+11)
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HQ_") || strings.HasPrefix(kv, "ANTIGRAVITY_") {
			continue
		}
		baseEnv = append(baseEnv, kv)
	}
	baseEnv = append(baseEnv,
		"HQ_VAULT_DIR="+vaultDir,
		"HQ_ROOT_DIR="+wsRoot,
		"HQ_DISABLE_LS=1",
		"HQ_BRAIN_DIR="+filepath.Join(wsRoot, "brain"),
		"HQ_HOME_DIR="+wsRoot,
		"HQ_GEMINI_DIR="+filepath.Join(wsRoot, ".gemini"),
		"HQ_CONFIG_DIR="+filepath.Join(wsRoot, ".config"),
		"HQ_APP_DATA_DIR="+filepath.Join(wsRoot, ".appdata"),
		"ANTIGRAVITY_CONVERSATION_ID=",
		"ANTIGRAVITY_LS_ADDRESS=",
		"ANTIGRAVITY_CSRF_TOKEN=",
	)

	runStatus := func(extraEnv []string, args ...string) (string, string, int) {
		cmd := exec.Command(binPath, args...)
		cmd.Dir = wsRoot
		cmd.Env = append(append([]string{}, baseEnv...), extraEnv...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		exitCode := 0
		if err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				t.Fatalf("exec %v unexpected error: %v", args, err)
			}
		}
		return stdout.String(), stderr.String(), exitCode
	}

	// a. Empty Vault with `hq status --json`
	stdout, stderr, code := runStatus(nil, "status", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("empty status --json failed: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &raw); err != nil {
		t.Fatalf("decode raw status --json: %v\n%s", err, stdout)
	}
	for _, key := range []string{"vaultDir", "pendingCount", "activeWorktrees", "worktrees", "monitorHealth", "channelBridges", "pendingApprovals"} {
		if _, ok := raw[key]; !ok {
			t.Fatalf("missing required JSON key %q in output:\n%s", key, stdout)
		}
	}
	if _, ok := raw["workspaceSummary"]; ok {
		t.Fatalf("expected workspaceSummary to be omitted when ledger is empty, got:\n%s", stdout)
	}
	for _, arrKey := range []string{"worktrees", "channelBridges", "pendingApprovals"} {
		if got := string(bytes.TrimSpace(raw[arrKey])); got != "[]" {
			t.Fatalf("expected empty array %q == [], got %s", arrKey, got)
		}
	}
	var emptyRep statusReport
	if err := json.Unmarshal([]byte(stdout), &emptyRep); err != nil {
		t.Fatalf("unmarshal empty statusReport: %v\n%s", err, stdout)
	}
	if emptyRep.VaultDir != vaultDir || emptyRep.PendingCount != 0 || emptyRep.ActiveWorktrees != 0 || emptyRep.MonitorHealth.DaemonAlive {
		t.Fatalf("unexpected empty statusReport: %+v", emptyRep)
	}

	// b. Populated Vault (1 pending approval + 1 worktree + connector error) with `hq status --json`
	wtDir := filepath.Join(vaultDir, "worktrees", "issue-38-demo")
	if err := os.MkdirAll(wtDir, 0o755); err != nil {
		t.Fatalf("mkdir worktree: %v", err)
	}
	const (
		secretCommand      = "gh release create v1.2.3 --notes dummy-notes"
		secretArgv0        = "gh-dummy-cli"
		secretTargetAcc    = "user@example.com"
		secretDraftPayload = "synthetic draft payload body"
		secretConnectorErr = "synthetic connector error detail"
	)
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:    "release_publish",
		Summary:       "Publish v1.2.3 release",
		Command:       secretCommand,
		CommandArgv:   []string{secretArgv0, "release", "create"},
		TargetAccount: secretTargetAcc,
		Metadata: map[string]string{
			"draftPayload": secretDraftPayload,
		},
	})
	if err != nil {
		t.Fatalf("approvals.CreateWithOptions: %v", err)
	}
	gmailDir := filepath.Join(vaultDir, "memory", "gmail")
	if err := os.MkdirAll(gmailDir, 0o755); err != nil {
		t.Fatalf("mkdir gmail watermark dir: %v", err)
	}
	wmBytes, err := json.Marshal(connector.AccountWatermark{
		Account:             "default",
		LastCheckedAt:       "2026-12-03T10:00:00Z",
		LastError:           secretConnectorErr,
		LastErrorAt:         "2026-12-03T10:05:00Z",
		ConsecutiveFailures: 2,
	})
	if err != nil {
		t.Fatalf("marshal AccountWatermark: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gmailDir, "state-default.json"), wmBytes, 0o600); err != nil {
		t.Fatalf("write gmail watermark: %v", err)
	}

	stdout, stderr, code = runStatus(nil, "status", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("populated status --json failed: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var popRep statusReport
	if err := json.Unmarshal([]byte(stdout), &popRep); err != nil {
		t.Fatalf("unmarshal populated statusReport: %v\n%s", err, stdout)
	}
	if popRep.PendingCount != 1 || popRep.ActiveWorktrees != 1 {
		t.Fatalf("expected pendingCount=1 activeWorktrees=1, got %+v", popRep)
	}
	if len(popRep.Worktrees) != 1 || popRep.Worktrees[0] != "issue-38-demo" ||
		strings.ContainsAny(popRep.Worktrees[0], `/\`) || strings.Contains(popRep.Worktrees[0], vaultDir) {
		t.Fatalf("expected worktrees=[%q] without path separators or vaultDir, got %+v", "issue-38-demo", popRep.Worktrees)
	}
	wantPrefix := shortPrefix(prop.SHA256, 12)
	if len(popRep.PendingApprovals) != 1 {
		t.Fatalf("expected 1 pendingApproval, got %+v", popRep.PendingApprovals)
	}
	gotApp := popRep.PendingApprovals[0]
	if gotApp.ID != prop.ID || gotApp.ActionType != "release_publish" || gotApp.Summary != "Publish v1.2.3 release" ||
		gotApp.Status != prop.Status || gotApp.RiskTier != prop.RiskTier ||
		gotApp.CreatedAt != prop.CreatedAt || gotApp.ExpiresAt != prop.ExpiresAt || gotApp.SHA256Prefix != wantPrefix {
		t.Fatalf("unexpected projected statusApproval: got %+v, want ID=%s Status=%s RiskTier=%s CreatedAt=%s ExpiresAt=%s SHA256Prefix=%s",
			gotApp, prop.ID, prop.Status, prop.RiskTier, prop.CreatedAt, prop.ExpiresAt, wantPrefix)
	}
	var popRaw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(stdout), &popRaw); err != nil {
		t.Fatalf("decode populated raw status --json: %v\n%s", err, stdout)
	}
	var rawApprovals []map[string]json.RawMessage
	if err := json.Unmarshal(popRaw["pendingApprovals"], &rawApprovals); err != nil || len(rawApprovals) != 1 {
		t.Fatalf("decode raw pendingApprovals: err=%v raw=%s", err, string(popRaw["pendingApprovals"]))
	}
	for _, k := range []string{"id", "actionType", "summary", "status", "riskTier", "createdAt", "expiresAt", "sha256Prefix"} {
		if _, ok := rawApprovals[0][k]; !ok {
			t.Fatalf("pendingApprovals[0] missing expected key %q in %s", k, string(popRaw["pendingApprovals"]))
		}
	}
	for _, forbiddenKey := range []string{"metadata", "draftPayload", "targetAccount", "command", "commandArgv", "sha256"} {
		if _, ok := rawApprovals[0][forbiddenKey]; ok {
			t.Fatalf("pendingApprovals[0] leaked forbidden key %q in %s", forbiddenKey, string(popRaw["pendingApprovals"]))
		}
	}
	for _, leaked := range []string{`"metadata":`, `"draftPayload":`, `"targetAccount":`, `"command":`, `"commandArgv":`, secretDraftPayload, secretTargetAcc, secretCommand, secretArgv0} {
		if strings.Contains(stdout, leaked) {
			t.Fatalf("status --json leaked %q in raw output:\n%s", leaked, stdout)
		}
	}
	if len(popRep.MonitorHealth.Connectors) != 1 || popRep.MonitorHealth.Connectors[0].Connector != "gmail" || popRep.MonitorHealth.Connectors[0].LastError != "" {
		t.Fatalf("expected 1 sanitized gmail connector health item with empty LastError, got %+v", popRep.MonitorHealth.Connectors)
	}
	if strings.Contains(stdout, `"lastError"`) || strings.Contains(stdout, secretConnectorErr) {
		t.Fatalf("status --json leaked connector lastError in raw output:\n%s", stdout)
	}

	// c. `hq status -quiet` (empty stdout), `hq status` default text, and `--quiet --json`
	stdout, stderr, code = runStatus(nil, "status", "-quiet")
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("status -quiet: code=%d stdout=%q stderr=%q (want code=0 and empty stdout/stderr)", code, stdout, stderr)
	}

	stdout, stderr, code = runStatus(nil, "status")
	if code != 0 || stderr != "" {
		t.Fatalf("default status failed: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	for _, want := range []string{"Vault:", vaultDir, "Pending Actions:  1", "Active Worktrees: 1", "Monitor Health:", prop.ID} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("default status stdout missing %q:\n%s", want, stdout)
		}
	}

	stdout, stderr, code = runStatus(nil, "status", "--quiet", "--json")
	if code != 0 || stderr != "" {
		t.Fatalf("status --quiet --json failed: code=%d stderr=%q stdout=%q", code, stderr, stdout)
	}
	var quietJSONRep statusReport
	if err := json.Unmarshal([]byte(stdout), &quietJSONRep); err != nil || quietJSONRep.PendingCount != 1 {
		t.Fatalf("status --quiet --json expected valid JSON with pendingCount=1: err=%v out=%q", err, stdout)
	}

	// d. Tainted caller with `hq status --json` must be denied with empty stdout
	const taintedConv = "conv-status-tainted-1"
	if err := taint.MarkSession(vaultDir, taintedConv, "gmail:read-quarantined"); err != nil {
		t.Fatalf("taint.MarkSession: %v", err)
	}
	stdout, stderr, code = runStatus([]string{"ANTIGRAVITY_CONVERSATION_ID=" + taintedConv}, "status", "--json")
	if code == 0 || stdout != "" || !strings.Contains(stderr, "quarantined") {
		t.Fatalf("tainted status --json: code=%d stdout=%q stderr=%q (want non-zero exit, empty stdout, quarantined stderr)", code, stdout, stderr)
	}
}
