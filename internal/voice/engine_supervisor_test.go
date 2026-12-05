package voice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/ws"
)

func TestNativeLiveSupervisorBargeInSteeringAndTakeover(t *testing.T) {
	vaultDir := t.TempDir()

	var (
		mu              sync.Mutex
		sawAPIKeyHeader string
		sawSetup        map[string]interface{}
		toolResponses   []map[string]interface{}
		sawClientUser   bool
	)

	mockGemini := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sawAPIKeyHeader = r.Header.Get("x-goog-api-key")
		mu.Unlock()
		conn, err := ws.Upgrade(w, r, nil, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		// 1. Read setup frame and acknowledge with setupComplete.
		_, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		var setupEnv map[string]interface{}
		_ = json.Unmarshal(raw, &setupEnv)
		mu.Lock()
		sawSetup = setupEnv
		mu.Unlock()
		_ = conn.WriteJSON(map[string]interface{}{"setupComplete": map[string]interface{}{}})

		// 2. Emit initial audio + outputTranscript, then interrupted (barge-in!), then ask_owner tool call.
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
				"outputTranscription": map[string]string{"text": "Hello, calling on behalf of owner."},
			},
			"usageMetadata": map[string]interface{}{
				"promptTokenCount":   1000,
				"responseTokenCount": 500,
			},
		})
		time.Sleep(30 * time.Millisecond)
		_ = conn.WriteJSON(map[string]interface{}{
			"serverContent": map[string]interface{}{
				"interrupted":        true,
				"inputTranscription": map[string]string{"text": "Wait, Tuesday is full, my SSN is 123-45-6789."},
			},
		})
		time.Sleep(20 * time.Millisecond)
		_ = conn.WriteJSON(map[string]interface{}{
			"toolCall": map[string]interface{}{
				"functionCalls": []map[string]interface{}{
					{
						"id":   "tc-ask-1",
						"name": "ask_owner",
						"args": map[string]interface{}{
							"question": "Wed 10am or Thu 3pm?",
							"options":  []string{"Wed 10am", "Thu 3pm"},
						},
					},
				},
			},
		})

		// 3. Read subsequent client frames until closed.
		for {
			_, frame, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var m map[string]interface{}
			if json.Unmarshal(frame, &m) == nil {
				mu.Lock()
				if _, hasCC := m["clientContent"]; hasCC {
					sawClientUser = true
				}
				if tr, ok := m["toolResponse"].(map[string]interface{}); ok {
					toolResponses = append(toolResponses, tr)
				}
				mu.Unlock()
			}
		}
	}))
	defer mockGemini.Close()

	cfg := DefaultConfig()
	cfg.GeminiAPIKey = "test-gemini-key-for-unit-tests"
	cfg.GeminiLiveURL = "ws://" + strings.TrimPrefix(mockGemini.URL, "http://")

	plan := CallPlan{
		SchemaVersion:   1,
		CallID:          "call-live-01",
		DestinationE164: "+18005550199",
		CalleeName:      "Acme Dental",
		Goal:            "Book a cleaning",
		Transport:       "loopback-mock",
		VoiceMode:       VoiceModeAssistant,
		MaxDurationSecs: 60,
		MaxCostUSD:      1.00,
		AllowOffHours:   true,
	}

	tr := NewLoopbackTransport()
	readyCh := make(chan struct{})
	sup, err := NewCallSupervisor(SupervisorOptions{
		VaultDir:  vaultDir,
		Config:    cfg,
		Plan:      plan,
		Transport: tr,
		OnReady:   func() { close(readyCh) },
	})
	if err != nil {
		t.Fatalf("NewCallSupervisor: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan error, 1)
	go func() {
		_, runErr := sup.Run(ctx)
		doneCh <- runErr
	}()

	select {
	case <-readyCh:
	case err := <-doneCh:
		t.Fatalf("supervisor exited before ready: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for supervisor ready")
	}

	// Wait until ask_owner prompt arrives and barge-in ClearOutput has fired.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := SendControlCommand(vaultDir, plan.CallID, ControlRequest{Op: "status"})
		if err == nil && resp.Record != nil && resp.Record.PendingPrompt != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Verify Listen-In toggle works over control socket.
	listenResp, err := SendControlCommand(vaultDir, plan.CallID, ControlRequest{Op: "listen", Enabled: true})
	if err != nil || listenResp.Record == nil || !listenResp.Record.MonitorAudio {
		t.Fatalf("expected listen toggle ON, got resp=%+v err=%v", listenResp, err)
	}

	// Verify Tier-1 steering delivers owner answer strictly via toolResponse (VC-5).
	if _, err := SendControlCommand(vaultDir, plan.CallID, ControlRequest{Op: "steer", Text: "Wed 10am"}); err != nil {
		t.Fatalf("steer failed: %v", err)
	}
	time.Sleep(60 * time.Millisecond)

	// Verify Tier-2 handover enters StateHumanJoined and disarms Hangup (VC-9).
	if _, err := SendControlCommand(vaultDir, plan.CallID, ControlRequest{Op: "takeover", HandoverMode: HandoverDesktop}); err != nil {
		t.Fatalf("takeover failed: %v", err)
	}
	if _, err := SendControlCommand(vaultDir, plan.CallID, ControlRequest{Op: "hangup"}); err == nil {
		t.Fatal("expected hangup over control socket to be forbidden after human takeover (VC-9)")
	}

	cancel()
	<-doneCh

	mu.Lock()
	defer mu.Unlock()
	if sawAPIKeyHeader != cfg.GeminiAPIKey {
		t.Fatalf("expected x-goog-api-key header, got %q", sawAPIKeyHeader)
	}
	if sawSetup == nil {
		t.Fatal("expected setup frame")
	}
	if sawClientUser {
		t.Fatal("owner steering must NEVER use clientContent role:user (VC-5)")
	}
	if len(toolResponses) == 0 {
		t.Fatal("expected authenticated toolResponse for ask_owner steering")
	}
	sess := tr.LastSession()
	if sess == nil {
		t.Fatal("expected loopback session")
	}
	_, txTotal, clears, _, mon, hand, _ := sess.Snapshot()
	if txTotal == 0 || clears < 1 || !mon || hand != HandoverDesktop {
		t.Fatalf("unexpected loopback snapshot: txTotal=%d clears=%d mon=%v hand=%s", txTotal, clears, mon, hand)
	}

	// Verify SSN in callee transcript was scrubbed before persistence (VC-5).
	entries, err := ReadTranscriptEntries(vaultDir, plan.CallID)
	if err != nil || len(entries) == 0 {
		t.Fatalf("expected transcript entries, err=%v", err)
	}
	joined := ""
	for _, e := range entries {
		joined += e.Text + "\n"
	}
	if strings.Contains(joined, "123-45-6789") || !strings.Contains(joined, "[REDACTED_SSN]") {
		t.Fatalf("expected SSN scrubbed in transcript, got:\n%s", joined)
	}
}

func TestPersonalVoiceEnrollmentAutoRenewalAndStreamingTTS(t *testing.T) {
	vaultDir := t.TempDir()
	enrollCalls := 0
	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1beta/voices":
			enrollCalls++
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["store"] != false {
				http.Error(w, "expected store:false default (VC-11)", http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"voice_key": "voicekey_test_stateless_" + string(rune('0'+enrollCalls)),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1beta/interactions":
			w.Header().Set("Content-Type", "text/event-stream")
			chunk := base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4, 5, 6, 7, 8})
			_, _ = w.Write([]byte("data: {\"delta\":{\"mime_type\":\"audio/l16;rate=24000\",\"data\":\"" + chunk + "\"}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAPI.Close()

	cfg := DefaultConfig()
	cfg.GeminiAPIKey = "test-gemini-key-voice-replication"
	cfg.GeminiAPIBaseURL = mockAPI.URL

	srcWAV := filepath.Join(t.TempDir(), "src.wav")
	conWAV := filepath.Join(t.TempDir(), "consent.wav")
	_ = os.WriteFile(srcWAV, []byte("RIFFfakewavsource"), 0o600)
	_ = os.WriteFile(conWAV, []byte("RIFFfakewavconsent"), 0o600)

	vp, err := EnrollVoicePersona(context.Background(), vaultDir, cfg, "en-US", srcWAV, conWAV, false)
	if err != nil {
		t.Fatalf("EnrollVoicePersona: %v", err)
	}
	if vp.StoreRemote || !strings.HasPrefix(vp.VoiceKey, "voicekey_") {
		t.Fatalf("expected stateless voicekey_..., got %+v", vp)
	}

	// Simulate < 12h remaining TTL -> EnsureValidVoiceRef must auto-renew silently from local WAVs.
	vp.ExpiresAt = time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339)
	if err := SavePersona(vaultDir, vp); err != nil {
		t.Fatal(err)
	}
	renewed, err := EnsureValidVoiceRef(context.Background(), vaultDir, cfg)
	if err != nil || enrollCalls != 2 || renewed == vp.VoiceKey {
		t.Fatalf("expected silent voicekey auto-renewal (calls=%d), got %q err=%v", enrollCalls, renewed, err)
	}

	// Stream 24kHz audio/l16 PCM from gemini-3.8-flash-lite-tts.
	var gotPCM []byte
	if err := SynthesizeReplicatedSpeech(context.Background(), cfg, renewed, "Hello there!", func(b []byte) {
		gotPCM = append(gotPCM, b...)
	}); err != nil {
		t.Fatalf("SynthesizeReplicatedSpeech: %v", err)
	}
	if len(gotPCM) != 8 {
		t.Fatalf("expected 8 PCM bytes streamed, got %d", len(gotPCM))
	}
}
