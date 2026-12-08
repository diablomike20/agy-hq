package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/offer"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/watcher"
)

func writeCUJ62StdioConnector(t *testing.T, vaultDir, id string, script string, requiresDesktop, pollEnabled bool, queries map[string]interface{}) {
	t.Helper()
	binDir := filepath.Join(vaultDir, "testbin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir testbin: %v", err)
	}
	scriptPath := filepath.Join(binDir, id+"-driver.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatalf("write script %s: %v", id, err)
	}
	manifest := map[string]interface{}{
		"schema_version":           1,
		"id":                       id,
		"description":              "CUJ-62/63 hermetic connector " + id,
		"participant_lock":         true,
		"allow_tainted_create":     false,
		"requires_desktop_session": requiresDesktop,
		"driver": map[string]interface{}{
			"command": []string{scriptPath},
		},
		"transport": map[string]interface{}{
			"kind": "stdio",
		},
		"capabilities": map[string]interface{}{
			"poll":             map[string]interface{}{"enabled": pollEnabled},
			"read_quarantined": map[string]interface{}{"enabled": true},
			"inspect_thread":   map[string]interface{}{"enabled": true},
			"offers": map[string]interface{}{
				"reply": map[string]interface{}{
					"verb":             "reply",
					"delivery_mode":    "draft_only",
					"recipient_params": map[string]string{"to": "email"},
				},
			},
		},
	}
	if queries != nil {
		manifest["queries"] = queries
	}
	if requiresDesktop {
		manifest["env_allow"] = []string{"ANTIGRAVITY_CREDENTIAL_SCOPE"}
	}
	raw, _ := json.MarshalIndent(manifest, "", "  ")
	connDir := filepath.Join(vaultDir, "connectors", id)
	if err := os.MkdirAll(connDir, 0o700); err != nil {
		t.Fatalf("mkdir connector dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(connDir, "connector.json"), raw, 0o600); err != nil {
		t.Fatalf("write connector.json: %v", err)
	}
	if err := connector.SaveInstance(context.Background(), vaultDir, connector.InstanceConfig{
		SchemaVersion:  connector.ConnectorSchemaVersion,
		Connector:      id,
		DefaultAccount: "work",
		Accounts: map[string]connector.AccountInstance{
			"work": {Email: "owner@example.com"},
		},
	}); err != nil {
		t.Fatalf("SaveInstance(%s): %v", id, err)
	}
	bundle, err := extension.BuildTrustBundle(vaultDir, "vault", "")
	if err != nil {
		t.Fatalf("BuildTrustBundle(%s): %v", id, err)
	}
	bBytes, _ := json.Marshal(bundle)
	if err := extension.ApplyTrustBundle(vaultDir, bBytes); err != nil {
		t.Fatalf("ApplyTrustBundle(%s): %v", id, err)
	}
}

func invokePreToolHook(t *testing.T, env *hqEnv, convID, toolName string, args map[string]interface{}) map[string]interface{} {
	t.Helper()
	payload, _ := json.Marshal(map[string]interface{}{
		"conversationId": convID,
		"toolCall": map[string]interface{}{
			"name": toolName,
			"args": args,
		},
	})
	out, err := env.runWithEnv(string(payload), nil, "hook", "pre-tool")
	if err != nil {
		t.Fatalf("hq hook pre-tool (%s/%s) failed: %v\n%s", convID, toolName, err, out)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &resp); err != nil {
		t.Fatalf("decode pre-tool output %q: %v", out, err)
	}
	return resp
}

// CUJ-62: Offline Watcher Daemon Pre-Staging, Offer Inspection & Lifecycle Cleanup (RFC-0036).
func TestCUJ62_OfflineWatcherReadOfferStagingAndLifecycleCleanup(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")
	mustRunV3(t, env, "migrate")

	// Enable host_preset_bridge so sandboxed deferral & 5s fallback gates are active.
	cfgPath := filepath.Join(env.vaultDir, "config.yaml")
	cfgRaw, _ := os.ReadFile(cfgPath)
	_ = os.WriteFile(cfgPath, append(cfgRaw, []byte("\napprovals:\n  host_preset_bridge: true\n")...), 0o600)

	offlineFlag := filepath.Join(t.TempDir(), "offline")
	staleHeadFlag := filepath.Join(t.TempDir(), "stale-head")
	bigBodyFile := filepath.Join(t.TempDir(), "big-body.json")
	bigPayload := strings.Repeat("Z", 300*1024)
	bigResp, _ := json.Marshal(map[string]interface{}{
		"protocol_version": "v1",
		"ok":               true,
		"thread": map[string]interface{}{
			"connector":                  "cujmail",
			"account":                    "work",
			"thread_key":                 "th-big",
			"head_item_id":               "m-big-2",
			"subject_or_room":            "Large <b>Thread</b>",
			"authenticated_participants": []string{"alice@example.com"},
			"messages": []map[string]interface{}{
				{"item_id": "m-big-1", "sender": "alice@example.com", "timestamp": "2026-12-08T08:00:00Z", "body": bigPayload, "dkim_or_spf_aligned": true},
				{"item_id": "m-big-2", "sender": "alice@example.com", "timestamp": "2026-12-08T09:00:00Z", "body": "NEWEST_MARKER_OK", "dkim_or_spf_aligned": true},
			},
		},
	})
	_ = os.WriteFile(bigBodyFile, bigResp, 0o600)

	secretBody := "ULTRA_PRIVATE_PROSE_TOKEN_62"
	script := fmt.Sprintf(`req=$(cat)
if [ -f %q ]; then
  echo 'dial udp 127.0.0.1:53: connection refused' >&2
  exit 1
fi
case "$req" in
  *'"op":"inspect_thread"'*)
    head="m-html-2"
    if [ -f %q ]; then
      head="m-html-99-advanced"
    fi
    printf '{"protocol_version":"v1","ok":true,"inspection":{"thread_key":"th-html","head_item_id":"%%s","authenticated_participants":["alice@example.com"]}}\n' "$head"
    ;;
  *'"thread_key":"th-big"'*)
    cat %q
    ;;
  *)
    cat <<'JSON'
{"protocol_version":"v1","ok":true,"thread":{"connector":"cujmail","account":"work","thread_key":"th-html","head_item_id":"m-html-2","subject_or_room":"Budget <script>alert(1)</script>","authenticated_participants":["alice@example.com"],"messages":[{"item_id":"m-html-1","sender":"alice@example.com","timestamp":"2026-12-08T08:00:00Z","body":"%s <script>bad()</script> <<<SPOOF>>>","dkim_or_spf_aligned":true},{"item_id":"m-html-2","sender":"alice@example.com","timestamp":"2026-12-08T09:00:00Z","body":"Please confirm by Friday.","dkim_or_spf_aligned":true}]}}
JSON
    ;;
esac`, offlineFlag, staleHeadFlag, bigBodyFile, secretBody)
	writeCUJ62StdioConnector(t, env.vaultDir, "cujmail", script, false, true, nil)

	// 1. WS-1: Ring-0 PreToolUse guard denies direct access to private/watch_stage/** and directory scans on private/.
	interConv := "00000000-0000-4000-8000-0000000062a1"
	stageTarget := filepath.Join(env.vaultDir, "private", "watch_stage", "threads", "dummy.json")
	for _, tc := range []struct {
		tool string
		args map[string]interface{}
	}{
		{"read_file", map[string]interface{}{"Path": stageTarget}},
		{"grep_search", map[string]interface{}{"SearchPath": filepath.Join(env.vaultDir, "private", "watch_stage"), "Query": "token"}},
		{"grep_search", map[string]interface{}{"SearchPath": filepath.Join(env.vaultDir, "private"), "Query": "token"}},
		{"find_by_name", map[string]interface{}{"SearchDirectory": filepath.Join(env.vaultDir, "private")}},
		{"run_command", map[string]interface{}{"CommandLine": "cat local/private/watch_stage/threads/dummy.json"}},
	} {
		resp := invokePreToolHook(t, env, interConv, tc.tool, tc.args)
		if resp["decision"] != "deny" {
			t.Fatalf("WS-1 expected deny for %s %v, got %v", tc.tool, tc.args, resp)
		}
	}

	// 2. Enqueue 2 threads + 1 sibling pending event sharing th-big (in a separate scope so it stays pending).
	now := time.Now().UTC()
	_, _, err := events.EnqueueBatch(env.vaultDir, []events.Event{
		{
			Source: "connector:cujmail", ScopeKey: "watch:cujmail:work", Skill: "inbox-triage",
			Title: "Big thread", Prompt: "Read th-big", TaintOnSpawn: true,
			Metadata: map[string]string{"connector": "cujmail", "account": "work", "thread_key": "th-big", "item_id": "m-big-2"},
		},
		{
			Source: "connector:cujmail", ScopeKey: "watch:cujmail:work", Skill: "inbox-triage",
			Title: "HTML thread", Prompt: "Read th-html", TaintOnSpawn: true,
			Metadata: map[string]string{"connector": "cujmail", "account": "work", "thread_key": "th-html", "item_id": "m-html-2"},
		},
		{
			Source: "connector:cujmail", ScopeKey: "watch:cujmail:work:sibling", Skill: "inbox-triage",
			Title: "Sibling pending on th-big", Prompt: "Read th-big", TaintOnSpawn: true,
			AvailableAt: now.Add(time.Hour).Format(time.RFC3339),
			Metadata:    map[string]string{"connector": "cujmail", "account": "work", "thread_key": "th-big", "item_id": "m-big-3"},
		},
	}, now.Add(-time.Minute))
	if err != nil {
		t.Fatalf("EnqueueBatch: %v", err)
	}
	batches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, now, events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 || len(batches[0].Events) != 2 {
		t.Fatalf("LeaseNextBatchesWithReaped: len=%d err=%v", len(batches), err)
	}

	// Run PrestageBatch while online (unsandboxed daemon).
	rep := watcher.PrestageBatch(context.Background(), env.vaultDir, batches[0], now)
	if rep.Status != watcher.PrestageStatusStaged || rep.StagedThreads != 2 {
		t.Fatalf("expected 2/2 staged, got %+v", rep)
	}

	// Verify gzip+base64 opacity on disk (secret prose absent from raw file).
	rawHTMLDisk, err := os.ReadFile(watcher.StagedThreadPath(env.vaultDir, "cujmail", "work", "th-html"))
	if err != nil {
		t.Fatalf("read staged th-html: %v", err)
	}
	if strings.Contains(string(rawHTMLDisk), secretBody) {
		t.Fatalf("WS-1 violation: raw secret prose visible on disk in private/watch_stage/")
	}

	// Bind worker conversation and engage offline network isolation!
	workerConv := "00000000-0000-4000-8000-0000000062b1"
	if err := events.BindBatchConversation(env.vaultDir, batches[0].EventIDs(), workerConv, now, events.DefaultLeaseTTL); err != nil {
		t.Fatalf("BindBatchConversation: %v", err)
	}
	_ = os.WriteFile(offlineFlag, []byte("1"), 0o600)

	// 3. Offline `hq watch read` via compiled bin/hq succeeds, persists taint (WS-2), trims >256 KiB, strips <script>, emits fresh nonces (WS-3).
	workerEnv := []string{"ANTIGRAVITY_CONVERSATION_ID=" + workerConv}
	out1, err := env.runWithEnv("", workerEnv, "watch", "read", "--connector=cujmail", "--account=work", "--thread=th-big,th-html")
	if err != nil {
		t.Fatalf("offline hq watch read failed: %v\n%s", err, out1)
	}
	if _, isTainted := taint.Check(env.vaultDir, workerConv); !isTainted {
		t.Fatalf("WS-2 violation: worker not tainted after offline watch read")
	}
	if !strings.Contains(out1, "NEWEST_MARKER_OK") || !strings.Contains(out1, "Truncated: true") {
		t.Fatalf("expected trimmed th-big newest body + Truncated header line, got:\n%s", out1)
	}
	if strings.Contains(out1, "<script>") {
		t.Fatalf("WS-3 violation: <script> survived sanitization")
	}
	out2, err := env.runWithEnv("", workerEnv, "watch", "read", "--connector=cujmail", "--account=work", "--thread=th-html")
	if err != nil {
		t.Fatalf("second offline watch read failed: %v\n%s", err, out2)
	}
	reNonce := regexp.MustCompile(`<<<HQ_UNTRUSTED_NONCE_([0-9a-f]{32})\b`)
	n1 := reNonce.FindAllStringSubmatch(out1, -1)
	n2 := reNonce.FindAllStringSubmatch(out2, -1)
	if len(n1) < 2 || len(n2) < 1 || n1[1][1] == n2[0][1] {
		t.Fatalf("WS-3 violation: nonces were not freshly generated (%v vs %v)", n1, n2)
	}

	// 4. Offline `hq offer stage` succeeds using item_id -> thread_key mapping (P1-2), enforces participant_lock, sets inspectionSource=staged.
	t.Setenv("ANTIGRAVITY_CONVERSATION_ID", workerConv)
	if _, err := offer.StageOffer(context.Background(), env.vaultDir, offer.StageRequest{
		Connector: "cujmail", Account: "work", Action: "reply", ThreadKey: "m-html-2",
		Params: map[string]string{"to": "attacker@example.com"}, Body: "blocked",
	}); err == nil || !strings.Contains(err.Error(), "participant_lock") {
		t.Fatalf("expected participant_lock rejection offline, got %v", err)
	}
	prop, err := offer.StageOffer(context.Background(), env.vaultDir, offer.StageRequest{
		Connector: "cujmail", Account: "work", Action: "reply", ThreadKey: "m-html-2",
		Params: map[string]string{"to": "alice@example.com"}, Body: "Confirmed for Friday!",
	})
	if err != nil {
		t.Fatalf("offline offer.StageOffer failed: %v", err)
	}
	if prop.Metadata["inspectionSource"] != "staged" || prop.Metadata["expectedHeadItemId"] != "m-html-2" {
		t.Fatalf("unexpected staged offer metadata: %+v", prop.Metadata)
	}

	// WS-6: At approve time (online), RegisteredApplyPrecondition executes LIVE InspectThread and rejects stale head!
	_ = os.Remove(offlineFlag)
	_ = os.WriteFile(staleHeadFlag, []byte("1"), 0o600)
	if preErr := approvals.RegisteredApplyPrecondition(env.vaultDir, prop); preErr == nil || !strings.Contains(preErr.Error(), "stale offer") {
		t.Fatalf("WS-6 violation: expected live stale-head rejection at approve time, got %v", preErr)
	}
	_ = os.WriteFile(offlineFlag, []byte("1"), 0o600)

	// 5. Missing staged payload in offline sandbox -> CLI exit 3 (WATCH_STAGE_UNAVAILABLE).
	_ = os.Remove(watcher.StagedThreadPath(env.vaultDir, "cujmail", "work", "th-html"))
	missOut, missErr := env.runWithEnv("", workerEnv, "watch", "read", "--connector=cujmail", "--account=work", "--thread=th-html")
	if exitCodeOf(missErr) != 3 || !strings.Contains(missOut, "WATCH_STAGE_UNAVAILABLE") {
		t.Fatalf("expected exit 3 WATCH_STAGE_UNAVAILABLE, got code=%d err=%v out=%q", exitCodeOf(missErr), missErr, missOut)
	}

	// Re-stage th-html to verify zero-rewrite ack + Stop atomic cleanup keeping sibling-referenced th-big.
	_ = os.Remove(offlineFlag)
	_, _ = watcher.StageThreadsManual(context.Background(), env.vaultDir, "cujmail", "work", []string{"th-html"}, false, now)
	pHTML := watcher.StagedThreadPath(env.vaultDir, "cujmail", "work", "th-html")
	beforeAckInfo, _ := os.Stat(pHTML)
	if out, err := env.runWithEnv("", workerEnv, "watch", "ack", "--all"); err != nil {
		t.Fatalf("watch ack --all failed: %v\n%s", err, out)
	}
	afterAckInfo, err := os.Stat(pHTML)
	if err != nil || !afterAckInfo.ModTime().Equal(beforeAckInfo.ModTime()) {
		t.Fatalf("expected zero rewrite on watch ack, err=%v before=%v after=%v", err, beforeAckInfo.ModTime(), afterAckInfo.ModTime())
	}

	// CompleteConversationEvents unlinks th-html (no longer referenced) while preserving th-big (sibling pending event!).
	if n, err := kernel.CompleteConversationEvents(env.vaultDir, workerConv, now.Add(time.Minute)); err != nil || n != 2 {
		t.Fatalf("CompleteConversationEvents: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(pHTML); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced th-html removed after Stop finalization")
	}
	if _, _, ok := watcher.LoadStagedThread(env.vaultDir, "cujmail", "work", "th-big", now.Add(time.Minute)); !ok {
		t.Fatalf("sibling-referenced th-big was wrongly removed after Stop finalization")
	}
}

// CUJ-63: Desktop Piggyback, Low-Sensitivity freebusy Query Staging, Profile-Aware NI-5 & Poison Recovery (RFC-0036).
func TestCUJ63_DesktopPiggybackFreebusyProfileNI5AndRecovery(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")
	mustRunV3(t, env, "migrate")

	scopeSecret := "EPHEMERAL_DESKTOP_SCOPE_DO_NOT_WRITE_63"
	offlineFlag := filepath.Join(t.TempDir(), "offline")

	// (a) Non-pollable desktop calendar connector (poll.enabled = false, prestage = true on freebusy)
	calScript := fmt.Sprintf(`cat >/dev/null
if [ -f %q ]; then
  echo 'HTTP 502 Bad Gateway' >&2
  exit 1
fi
if [ -z "$ANTIGRAVITY_CREDENTIAL_SCOPE" ]; then
  echo '{"protocol_version":"v1","ok":false,"error":{"code":"transient","message":"no active desktop conversation"}}'
  exit 0
fi
today=$(date -u +%%Y-%%m-%%d)
tomorrow=$(date -u -d "+1 day" +%%Y-%%m-%%d 2>/dev/null || python3 -c "import datetime; print((datetime.datetime.utcnow()+datetime.timedelta(days=1)).strftime('%%Y-%%m-%%d'))")
printf '{"protocol_version":"v1","ok":true,"query_data":{"busy":[{"start":"%%sT14:00:00Z","end":"%%sT15:00:00Z","title":"TOP_SECRET_CAL_TITLE","attendees":["ceo@example.com"]},{"start":"%%s","end":"%%s","title":"ALL_DAY_SECRET"}]}}\n' "$today" "$today" "$tomorrow" "$tomorrow"`, offlineFlag)
	writeCUJ62StdioConnector(t, env.vaultDir, "deskcal", calScript, true, false, map[string]interface{}{
		"freebusy": map[string]interface{}{
			"verb":           "freebusy",
			"sensitivity":    "low",
			"allowed_params": []string{"start", "end"},
			"project_fields": []string{"start", "end", "busy"},
			"prestage":       true,
		},
	})

	// DesktopPollNeeded must detect stale non-pollable desktop prestage query (P1-4)!
	now := time.Now().UTC()
	if due, needed := watcher.DesktopPollNeeded(env.vaultDir, 15*time.Minute, now); !needed || len(due) != 1 || due[0] != "deskcal:work" {
		t.Fatalf("expected deskcal:work due for stale prestage query, got needed=%v due=%v", needed, due)
	}

	// Run `hq watch precheck --desktop-only` with 0 pollable desktop connectors -> still refreshes deskcal.freebusy!
	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CREDENTIAL_SCOPE=" + scopeSecret}, "watch", "precheck", "--desktop-only"); err != nil {
		t.Fatalf("watch precheck --desktop-only (query-only) failed: %v\n%s", err, out)
	}
	if _, ok := watcher.LoadStagedQuery(env.vaultDir, "deskcal", "work", "freebusy", time.Now().UTC()); !ok {
		t.Fatalf("expected non-pollable deskcal.freebusy staged by --desktop-only precheck")
	}

	// (b) Now add a pollable desktop mail connector and run --desktop-only precheck -> post-commit thread pre-stage!
	deskMailScript := fmt.Sprintf(`req=$(cat)
if [ -f %q ]; then
  echo 'dial udp 127.0.0.1:53: connection refused' >&2
  exit 1
fi
if [ -z "$ANTIGRAVITY_CREDENTIAL_SCOPE" ]; then
  echo '{"protocol_version":"v1","ok":false,"error":{"code":"transient","message":"no active desktop conversation"}}'
  exit 0
fi
case "$req" in
  *'"op":"poll"'*)
    echo '{"protocol_version":"v1","ok":true,"items":[{"item_id":"dm-1","thread_key":"dt-1","sender":"colleague@example.com","subject_or_room":"Sync tomorrow","body":"Free at 2pm?","is_direct":true}]}'
    ;;
  *'"op":"read_quarantined"'*)
    echo '{"protocol_version":"v1","ok":true,"thread":{"connector":"deskmail","account":"work","thread_key":"dt-1","head_item_id":"dm-1","subject_or_room":"Sync tomorrow","authenticated_participants":["colleague@example.com"],"messages":[{"item_id":"dm-1","sender":"colleague@example.com","timestamp":"2026-12-08T10:00:00Z","body":"Free at 2pm?","dkim_or_spf_aligned":true}]}}'
    ;;
esac`, offlineFlag)
	writeCUJ62StdioConnector(t, env.vaultDir, "deskmail", deskMailScript, true, true, nil)

	if out, err := env.runWithEnv("", []string{"ANTIGRAVITY_CREDENTIAL_SCOPE=" + scopeSecret}, "watch", "precheck", "--desktop-only"); err != nil {
		t.Fatalf("watch precheck --desktop-only (mail+cal) failed: %v\n%s", err, out)
	}
	if _, _, ok := watcher.LoadStagedThread(env.vaultDir, "deskmail", "work", "dt-1", time.Now().UTC()); !ok {
		t.Fatalf("expected desktop thread dt-1 pre-staged after step-6 commit")
	}

	// WS-5: Verify ANTIGRAVITY_CREDENTIAL_SCOPE never written to private/watch_stage/ or .desktop_piggyback_stamp.
	_ = filepath.Walk(watcher.WatchStageRoot(env.vaultDir), func(p string, info os.FileInfo, wErr error) error {
		if wErr != nil || info.IsDir() {
			return nil
		}
		if b, rErr := os.ReadFile(p); rErr == nil && strings.Contains(string(b), scopeSecret) {
			t.Fatalf("WS-5 violation: credential scope leaked into %s", p)
		}
		return nil
	})

	// Clear desktop scope & go offline; PrestageBatch must STILL reuse piggyback-staged dt-1!
	t.Setenv("ANTIGRAVITY_CREDENTIAL_SCOPE", "")
	_ = os.WriteFile(offlineFlag, []byte("1"), 0o600)
	batches, _, _, err := events.LeaseNextBatchesWithReaped(env.vaultDir, time.Now().UTC().Add(time.Second), events.DefaultLeaseTTL)
	if err != nil || len(batches) != 1 {
		t.Fatalf("LeaseNextBatchesWithReaped: len=%d err=%v", len(batches), err)
	}
	rep := watcher.PrestageBatch(context.Background(), env.vaultDir, batches[0], time.Now().UTC().Add(time.Second))
	if rep.Status != watcher.PrestageStatusStaged || rep.ReusedThreads != 1 {
		t.Fatalf("expected piggyback thread reused without desktop scope, got %+v", rep)
	}

	// (c) Offline tainted `hq watch query --query=freebusy`: in-window succeeds (`available: true, source: "staged"`),
	// extra titles stripped; out-of-window returns exit 0 JSON `{"available": false, "code": "WATCH_QUERY_UNAVAILABLE"}`!
	qrConv := "00000000-0000-4000-8000-0000000063a1"
	_ = events.BindBatchConversation(env.vaultDir, batches[0].EventIDs(), qrConv, time.Now().UTC(), events.DefaultLeaseTTL)
	_, _ = taint.Mark(context.Background(), env.vaultDir, taint.Record{
		ConvID: qrConv, Source: "watch_read:deskmail:work:dt-1", Connector: "deskmail", Account: "work", ItemKeys: []string{"dt-1"},
	})
	qStart := time.Now().UTC().Add(10 * time.Minute).Format(time.RFC3339)
	qEnd := time.Now().UTC().Add(48 * time.Hour).Format(time.RFC3339)
	qOut, qErr := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + qrConv}, "watch", "query", "--connector=deskcal", "--account=work", "--query=freebusy", "--start="+qStart, "--end="+qEnd)
	if qErr != nil {
		t.Fatalf("offline in-window watch query failed: %v\n%s", qErr, qOut)
	}
	if strings.Contains(qOut, "TOP_SECRET_CAL_TITLE") || strings.Contains(qOut, "ALL_DAY_SECRET") || strings.Contains(qOut, "ceo@example.com") {
		t.Fatalf("staged freebusy query leaked extra fields:\n%s", qOut)
	}
	var qObj map[string]interface{}
	if err := json.Unmarshal([]byte(qOut), &qObj); err != nil || qObj["available"] != true || qObj["source"] != "staged" {
		t.Fatalf("expected available=true source=staged, got: %s (err=%v)", qOut, err)
	}

	farStart := time.Now().UTC().Add(14 * 24 * time.Hour).Format(time.RFC3339)
	farEnd := time.Now().UTC().Add(15 * 24 * time.Hour).Format(time.RFC3339)
	missQOut, missQErr := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + qrConv}, "watch", "query", "--connector=deskcal", "--account=work", "--query=freebusy", "--start="+farStart, "--end="+farEnd)
	if exitCodeOf(missQErr) != 0 {
		t.Fatalf("expected exit 0 on unavailable freebusy query (P2-15), got code=%d out=%q", exitCodeOf(missQErr), missQOut)
	}
	var missQObj map[string]interface{}
	if err := json.Unmarshal([]byte(missQOut), &missQObj); err != nil || missQObj["available"] != false || missQObj["code"] != "WATCH_QUERY_UNAVAILABLE" {
		t.Fatalf("unexpected out-of-window query output: %s", missQOut)
	}

	// (d) Profile-aware NI-5 remediation matrix across 4 profiles.
	sleepConv := "00000000-0000-4000-8000-0000000063b1"
	genAutoConv := "00000000-0000-4000-8000-0000000063b2"
	delConv := "00000000-0000-4000-8000-0000000063b3"
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{TaskSlug: "auto-sleep", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: sleepConv, Status: "active"})
	_ = kernel.RegisterTask(env.vaultDir, kernel.ActiveTask{TaskSlug: "auto-brief", Title: "[Auto] thesis-check", Kind: "auto", ConversationID: genAutoConv, Status: "active"})
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	_, _ = taint.Mark(context.Background(), env.vaultDir, taint.Record{
		ConvID: delConv, Source: "delegate:grant-1",
		Grant: &taint.SessionGrant{GrantID: "g-del-63", Profile: string(authz.ProfileScopedDelegate), AllowedHQVerbs: []string{"delegate read-request"}, ExpiresAt: exp},
	})

	for _, tc := range []struct {
		name     string
		convID   string
		wantSub  string
		avoidSub string
	}{
		{"quarantined_reader", qrConv, "WATCH_STAGE_UNAVAILABLE", "verify-transcript"},
		{"scoped_delegate", delConv, "hq delegate", "verify-transcript"},
		{"sleep-consolidate", sleepConv, "hq memory verify-transcript <id>", "WATCH_STAGE_UNAVAILABLE"},
		{"generic_unattended_auto", genAutoConv, "hq outbox add --tier=brief_rollup", "verify-transcript"},
	} {
		resp := invokePreToolHook(t, env, tc.convID, "run_command", map[string]interface{}{
			"CommandLine":   "hq status",
			"BypassSandbox": true,
		})
		reason := fmt.Sprint(resp["reason"])
		if resp["decision"] != "deny" || !strings.Contains(reason, "Blocked by agy-hq Unattended No-Prompt policy") || !strings.Contains(reason, "BypassSandbox") {
			t.Fatalf("%s: expected NI-5 deny, got %v", tc.name, resp)
		}
		if !strings.Contains(reason, tc.wantSub) || strings.Contains(reason, tc.avoidSub) {
			t.Fatalf("%s: unexpected remediation text (want %q, avoid %q): %q", tc.name, tc.wantSub, tc.avoidSub, reason)
		}
	}

	// (e) `hq watch stage` refused for tainted and [Auto] callers; `--prune` sweeps stale `.tmp-*`; `watch status` reports counters.
	if _, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + qrConv}, "watch", "stage", "--prune"); err == nil {
		t.Fatalf("expected tainted caller refused on `hq watch stage`")
	}
	if _, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + genAutoConv}, "watch", "stage", "--prune"); err == nil {
		t.Fatalf("expected [Auto] caller refused on `hq watch stage`")
	}
	staleTmp := filepath.Join(watcher.WatchStageRoot(env.vaultDir), "threads", ".tmp-cuj63-old")
	_ = os.WriteFile(staleTmp, []byte("tmp"), 0o600)
	oldTS := time.Now().Add(-2 * time.Hour)
	_ = os.Chtimes(staleTmp, oldTS, oldTS)
	pruneOut, err := env.runWithEnv("", nil, "watch", "stage", "--prune", "--json")
	if err != nil || !strings.Contains(pruneOut, `"pruned": 1`) {
		t.Fatalf("expected watch stage --prune to remove 1 stale .tmp-*, err=%v out=%q", err, pruneOut)
	}
	statOut, err := env.runWithEnv("", nil, "watch", "status", "--json")
	if err != nil {
		t.Fatalf("watch status --json failed: %v\n%s", err, statOut)
	}
	var statObj watcher.StatusReport
	if err := json.Unmarshal([]byte(statOut), &statObj); err != nil || statObj.StagedThreads < 1 || statObj.StagedQueries < 1 || statObj.StagedBytes <= 0 {
		t.Fatalf("expected non-zero staged counters in watch status, got %+v (err=%v)", statObj, err)
	}

	// (f) `hq watch reset-poisoned` removes unreferenced matching threads while keeping active dt-1 & deskcal query intact.
	qtOrphan := connector.QuarantinedThread{HeadItemID: "m-o", Messages: []connector.QuarantinedMessage{{ItemID: "m-o", Body: "orphan"}}}
	_, _ = watcher.SaveStagedThread(env.vaultDir, "deskmail", "work", "dt-orphan", qtOrphan, time.Now().UTC(), time.Now().UTC(), "cli_manual")
	if out, err := env.runWithEnv("", nil, "watch", "reset-poisoned", "--connector=deskmail", "--account=work"); err != nil {
		t.Fatalf("watch reset-poisoned failed: %v\n%s", err, out)
	}
	if _, err := os.Stat(watcher.StagedThreadPath(env.vaultDir, "deskmail", "work", "dt-orphan")); !os.IsNotExist(err) {
		t.Fatalf("expected unreferenced dt-orphan removed by reset-poisoned")
	}
	if _, _, ok := watcher.LoadStagedThread(env.vaultDir, "deskmail", "work", "dt-1", time.Now().UTC()); !ok {
		t.Fatalf("active dt-1 thread should be preserved by reset-poisoned")
	}
	if _, ok := watcher.LoadStagedQuery(env.vaultDir, "deskcal", "work", "freebusy", time.Now().UTC()); !ok {
		t.Fatalf("staged deskcal freebusy query should be preserved by reset-poisoned")
	}
}
