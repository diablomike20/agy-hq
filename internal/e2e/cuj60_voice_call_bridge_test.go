package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/hooks"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/voice"
	"github.com/zjshen14/agy-hq/internal/webui"
	"github.com/zjshen14/agy-hq/internal/ws"
)

// CUJ-60: Gemini Live Voice-Call Bridge — In-Binary Approval Proof, Non-Blocking Setsid Worker,
// Barge-In, Authenticated Steering, Dual Takeover, Personal Voice Replication & Transport Swap Parity (RFC-0034).
func TestCUJ60_VoiceCallApprovalGateBargeInAndTransportParity(t *testing.T) {
	env := setupHQEnv(t)
	mustRunV3(t, env, "init")

	// 1. Verify Ring-0 non-disableable voice_call policy (even if config.yaml attempts mode: never)
	//    and PreToolUse guards against direct dialing / raw voice_call propose / private/voice reads.
	cfgYAML := filepath.Join(env.vaultDir, "config.yaml")
	rawCfg, _ := os.ReadFile(cfgYAML)
	withWeakVoice := string(rawCfg) + "\napprovals:\n  rules:\n    - id: voice_call\n      mode: never\n"
	if err := os.WriteFile(cfgYAML, []byte(withWeakVoice), 0o600); err != nil {
		t.Fatal(err)
	}
	pol, warnings, err := approvals.LoadPolicy(env.vaultDir)
	if err != nil {
		t.Fatalf("LoadPolicy: %v", err)
	}
	foundVoiceWarn := false
	for _, w := range warnings {
		if strings.Contains(w, "voice_call") && strings.Contains(w, "cannot be weakened") {
			foundVoiceWarn = true
		}
	}
	if !foundVoiceWarn {
		t.Fatalf("expected Ring-0 warning preventing voice_call mode:never downgrade, got warnings=%v", warnings)
	}
	for _, r := range pol.Rules {
		if r.ID == "voice_call" && r.Mode != approvals.ModeAlways {
			t.Fatalf("expected voice_call rule locked to ModeAlways, got %q", r.Mode)
		}
	}

	// PreToolUse must block direct `hq call start`, `open tel:`, raw `hq propose --type=voice_call`, and `local/private/voice` reads.
	for _, badCmd := range []string{
		"hq call start --plan-file=/tmp/plan.json",
		"open tel://+18005550199",
		"hq propose --type=voice_call --summary=x --cmd='hq call start'",
		"cat local/private/voice/config.json",
	} {
		var out bytes.Buffer
		payload := map[string]interface{}{
			"conversation_id": "00000000-0000-4000-8000-0000000060a1",
			"tool_call": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": badCmd},
			},
		}
		pb, _ := json.Marshal(payload)
		if _, err := hooks.HandlePreToolUseWithSync(bytes.NewReader(pb), &out, env.vaultDir); err != nil {
			t.Fatalf("HandlePreToolUseWithSync(%q): %v", badCmd, err)
		}
		if !strings.Contains(out.String(), `"deny"`) {
			t.Fatalf("expected PreToolUse deny for %q, got %s", badCmd, out.String())
		}
	}

	baseEnv := append(os.Environ(), "HQ_ROOT_DIR="+env.rootDir, "HQ_VAULT_DIR="+env.vaultDir)

	// 2. Verify direct `hq call start` without HQ_APPROVAL_EXEC_* capability AND direct `hq call worker`
	//    without single-use worker launch token both fail closed in-binary (VC-2 / B4).
	{
		cmd := exec.Command(env.binPath, "call", "start", "--plan-file=/dev/null")
		cmd.Env = baseEnv
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "human-approved execution token") {
			t.Fatalf("expected in-binary approval token failure on direct `hq call start`, err=%v out=%s", err, string(out))
		}
	}
	{
		cmd := exec.Command(env.binPath, "call", "worker", "--call=call-direct-bypass-01")
		cmd.Env = baseEnv
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "worker launch token") {
			t.Fatalf("expected in-binary B4 worker auth failure on direct `hq call worker`, err=%v out=%s", err, string(out))
		}
	}

	// 3. Verify :4242 WebUI rejects forwarded proxy headers (VC-10: Twilio ingress must never share :4242).
	{
		h := webui.NewHandlerWithOptions(env.vaultDir, webui.HandlerOptions{ReadOnly: true})
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4242/api/calls", nil)
		req.Header.Set("Cf-Connecting-Ip", "203.0.113.10")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("expected 403 on :4242 with Cf-Connecting-Ip proxy header, got %d", rec.Code)
		}
	}

	// 4. Verify 1-command modular transport swap (`hq call use`) & destination/bank my-voice firewalls (VC-8, VC-11).
	mustRunV3(t, env, "call", "use", "twilio-media-streams")
	mustRunV3(t, env, "call", "use", "macos-continuity")
	mustRunV3(t, env, "call", "use", "loopback-mock")

	// Mock Gemini Live WSS + Flash Summarize HTTP server.
	mockGemini := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ":generateContent") && r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"candidates": []map[string]interface{}{{
					"content": map[string]interface{}{
						"parts": []map[string]string{{"text": `{"outcome":"completed","recap":"Spoke with Acme Dental.","follow_up":false}`}},
					},
				}},
			})
			return
		}
		conn, err := ws.Upgrade(w, r, nil, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		_, _, _ = conn.ReadMessage() // setup
		_ = conn.WriteJSON(map[string]interface{}{"setupComplete": map[string]interface{}{}})
		pcm24k := make([]byte, 960)
		_ = conn.WriteJSON(map[string]interface{}{
			"serverContent": map[string]interface{}{
				"modelTurn": map[string]interface{}{
					"parts": []map[string]interface{}{
						{"inlineData": map[string]string{
							"mimeType": "audio/pcm;rate=24000",
							"data":     base64.StdEncoding.EncodeToString(pcm24k),
						}},
					},
				},
				"inputTranscription":  map[string]string{"text": "Hello, confirm my SSN 123-45-6789."},
				"outputTranscription": map[string]string{"text": "Hello, automated assistant speaking."},
			},
		})
		time.Sleep(20 * time.Millisecond)
		_ = conn.WriteJSON(map[string]interface{}{
			"serverContent": map[string]interface{}{"interrupted": true},
		})
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer mockGemini.Close()

	// Configure private/voice/config.json via `hq call init --stdin-json`.
	initCfg := voice.Config{
		DefaultTransport: "loopback-mock",
		GeminiAPIKey:     "test-gemini-key-cuj60",
		GeminiLiveURL:    "ws://" + strings.TrimPrefix(mockGemini.URL, "http://"),
		GeminiAPIBaseURL: mockGemini.URL,
		OwnerDisplayName: "Alex",
	}
	initBytes, _ := json.Marshal(initCfg)
	initCmd := exec.Command(env.binPath, "call", "init", "--stdin-json")
	initCmd.Env = baseEnv
	initCmd.Stdin = bytes.NewReader(initBytes)
	if out, err := initCmd.CombinedOutput(); err != nil {
		t.Fatalf("hq call init --stdin-json failed: %v\n%s", err, string(out))
	}

	// Verify CallBrief + Option C disclosure mode in `hq call propose` preview.
	propOut := mustRunV3(t, env, "call", "propose",
		"--to=+18005550199", "--callee=Acme Dental", "--goal=Book cleaning",
		"--allowed-facts=Name: Alex; Callback: +14155550100",
		"--forbidden=No credit card",
		"--bounds=Free cleaning check only",
		"--allow-off-hours", "--json")
	var staged struct {
		Proposal approvals.Proposal `json:"proposal"`
		Plan     voice.CallPlan     `json:"plan"`
		Preview  string             `json:"preview"`
	}
	if err := json.Unmarshal([]byte(propOut), &staged); err != nil {
		t.Fatalf("parse propose json: %v\n%s", err, propOut)
	}
	if staged.Plan.MaxDurationSecs != 1800 || staged.Plan.MaxCostUSD != 1.00 || staged.Plan.MonitorAudio || staged.Plan.DisclosureMode != voice.DisclosureStandard {
		t.Fatalf("expected locked RFC-0034 defaults (1800s / $1.00 / quiet / standard disclosure), got %+v", staged.Plan)
	}
	if !strings.Contains(staged.Preview, "Disclosable Facts:") || !strings.Contains(staged.Preview, "Decision Bounds:") {
		t.Fatalf("expected CallBrief fields in approval preview, got:\n%s", staged.Preview)
	}

	// ApproveProposal MUST execute `hq call start --plan-file=/dev/fd/3`, spawn detached Setsid worker, and return < 2s (VC-3)!
	startAt := time.Now()
	approveOut, err := approvals.ApproveProposal(env.vaultDir, staged.Proposal.ID, staged.Proposal.SHA256[:12])
	elapsed := time.Since(startAt)
	if err != nil {
		t.Fatalf("ApproveProposal voice_call failed: %v\nout=%s", err, approveOut)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("ApproveProposal blocked too long (%s); Setsid worker may have inherited CombinedOutput pipes (VC-3)", elapsed)
	}
	var started struct {
		CallID    string `json:"callId"`
		Status    string `json:"status"`
		WorkerPID int    `json:"workerPid"`
	}
	if err := json.Unmarshal([]byte(approveOut), &started); err != nil || started.CallID != staged.Plan.CallID || started.WorkerPID <= 0 {
		t.Fatalf("unexpected approve output: %s (err=%v)", approveOut, err)
	}
	defer func() {
		_ = syscall.Kill(started.WorkerPID, syscall.SIGTERM)
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if err := syscall.Kill(started.WorkerPID, 0); err != nil {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
	}()

	// Wait briefly for initial mock Gemini Live turns & scrubbed transcript to flush.
	time.Sleep(150 * time.Millisecond)

	// Verify status, Listen-In toggle, owner steering, and Desktop takeover over <call-id>.sock.
	statusOut := mustRunV3(t, env, "call", "status", "--call="+started.CallID, "--json")
	if !strings.Contains(statusOut, started.CallID) {
		t.Fatalf("unexpected call status output: %s", statusOut)
	}
	mustRunV3(t, env, "call", "listen", "--call="+started.CallID, "--on")
	mustRunV3(t, env, "call", "steer", "--call="+started.CallID, "--say=Wednesday at 10am works")
	mustRunV3(t, env, "call", "takeover", "--call="+started.CallID, "--via=desktop")

	// After takeover (StateHumanJoined), `hq call hangup` must be rejected (VC-9).
	hangupCmd := exec.Command(env.binPath, "call", "hangup", "--call="+started.CallID)
	hangupCmd.Env = baseEnv
	if out, err := hangupCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "VC-9") {
		t.Fatalf("expected VC-9 hangup refusal after human takeover, err=%v out=%s", err, string(out))
	}

	// Verify taint-free `hq call summarize` does NOT taint the caller conversation.
	sumConv := "00000000-0000-4000-8000-0000000060b1"
	sumCmd := exec.Command(env.binPath, "call", "summarize", "--call="+started.CallID, "--json")
	sumCmd.Env = append(append([]string(nil), baseEnv...), "ANTIGRAVITY_CONVERSATION_ID="+sumConv)
	sumOut, err := sumCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(sumOut), "Spoke with Acme Dental") {
		t.Fatalf("hq call summarize failed: err=%v out=%s", err, string(sumOut))
	}
	if _, tainted := taint.IsTainted(env.vaultDir, sumConv); tainted {
		t.Fatalf("expected `hq call summarize` NOT to taint caller session %s", sumConv)
	}

	// Reading scrubbed transcript must scrub SSN and taint the caller LLM conversation (VC-5).
	readerConv := "00000000-0000-4000-8000-0000000060b2"
	trCmd := exec.Command(env.binPath, "call", "transcript", "--call="+started.CallID)
	trCmd.Env = append(append([]string(nil), baseEnv...), "ANTIGRAVITY_CONVERSATION_ID="+readerConv)
	trOut, err := trCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hq call transcript failed: %v\n%s", err, string(trOut))
	}
	if strings.Contains(string(trOut), "123-45-6789") || !strings.Contains(string(trOut), "[REDACTED_SSN]") {
		t.Fatalf("expected SSN scrubbed in CLI transcript output, got:\n%s", string(trOut))
	}
	if _, tainted := taint.IsTainted(env.vaultDir, readerConv); !tainted {
		t.Fatalf("expected caller session %s to be marked tainted after reading voice transcript (VC-5)", readerConv)
	}
}
