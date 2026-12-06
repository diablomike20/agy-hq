package voice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

	tr := NewLoopbackTransport()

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

		// 2. Emit initial audio + outputTranscript, wait deterministically until TX pacer delivers
		//    the audio chunk to the loopback session, then emit interrupted (barge-in!) + ask_owner.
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
		waitTX := time.Now().Add(1 * time.Second)
		for time.Now().Before(waitTX) {
			if sess := tr.LastSession(); sess != nil {
				if _, txTot, _, _, _, _, _ := sess.Snapshot(); txTot > 0 {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
		}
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

	// Verify mutating control command without valid token fails closed (B5).
	if _, err := SendControlCommand(vaultDir, plan.CallID, ControlRequest{Op: "listen", Token: "wrong-token", Enabled: true}); err == nil {
		t.Fatal("expected control socket mutation with wrong token to fail closed (B5)")
	}

	// Verify Listen-In toggle works over control socket (auto-attaching 0600 control token).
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

func TestFailClosedHangupTypedOutcomeAndSummarize(t *testing.T) {
	vaultDir := t.TempDir()

	mockAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, ":generateContent") {
			w.Header().Set("Content-Type", "application/json")
			respJSON := `{"outcome":"scheduled","recap":"Booked dental cleaning for Alex on Tuesday at 10am.","appointment_at":"2026-12-08T10:00:00-08:00","price_usd":125,"confirmation_code":"CONF-9021","follow_up":false,"key_points":["Tuesday 10:00 AM confirmed","Estimated fee $125"],"action_items":[]}`
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"candidates": []map[string]interface{}{{
					"content": map[string]interface{}{
						"parts": []map[string]string{{"text": respJSON}},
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
		_ = conn.WriteJSON(map[string]interface{}{
			"serverContent": map[string]interface{}{
				"inputTranscription": map[string]string{"text": "We booked you for Tuesday at 10am, confirmation CONF-9021, $125."},
			},
			"toolCall": map[string]interface{}{
				"functionCalls": []map[string]interface{}{{
					"id":   "tc-end-1",
					"name": "end_call",
					"args": map[string]interface{}{
						"reason":            "completed",
						"outcome":           "scheduled",
						"appointment_at":    "2026-12-08T10:00:00-08:00",
						"price_usd":         125.0,
						"confirmation_code": "CONF-9021",
						"follow_up":         false,
						"summary":           "Booked cleaning for Tuesday 10am.",
					},
				}},
			},
		})
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	defer mockAPI.Close()

	cfg := DefaultConfig()
	cfg.GeminiAPIKey = "test-key"
	cfg.GeminiLiveURL = "ws://" + strings.TrimPrefix(mockAPI.URL, "http://")
	cfg.GeminiAPIBaseURL = mockAPI.URL

	plan := CallPlan{
		SchemaVersion:   1,
		CallID:          "call-outcome-01",
		DestinationE164: "+18005550199",
		CalleeName:      "Acme Dental",
		Goal:            "Book cleaning",
		Brief: &CallBrief{
			AllowedFacts:   []string{"Name: Alex"},
			Forbidden:      []string{"Payment card"},
			DecisionBounds: "Under $150",
		},
		Transport:       "loopback-mock",
		VoiceMode:       VoiceModeAssistant,
		DisclosureMode:  DisclosureStandard,
		MaxDurationSecs: 60,
		MaxCostUSD:      1.00,
		AllowOffHours:   true,
	}

	tr := NewLoopbackTransport()
	sup, err := NewCallSupervisor(SupervisorOptions{
		VaultDir:  vaultDir,
		Config:    cfg,
		Plan:      plan,
		Transport: tr,
	})
	if err != nil {
		t.Fatalf("NewCallSupervisor: %v", err)
	}
	rec, err := sup.Run(context.Background())
	if err != nil {
		t.Fatalf("sup.Run: %v", err)
	}
	if rec.Outcome == nil || rec.Outcome.Outcome != "scheduled" || rec.Outcome.ConfirmationCode != "CONF-9021" || rec.Outcome.PriceUSD != 125.0 {
		t.Fatalf("unexpected typed outcome: %+v", rec.Outcome)
	}
	// B1: Verify finish() called Hangup() cleanly before closing.
	if sess := tr.LastSession(); sess == nil {
		t.Fatal("missing session")
	} else if _, _, _, _, _, _, hungUp := sess.Snapshot(); !hungUp {
		t.Fatal("expected fail-closed Hangup() on call completion (B1)")
	}
	// Verify quarantined free-text summary lives in private metadata.
	meta, err := ReadCallMetadata(vaultDir, plan.CallID)
	if err != nil || !strings.Contains(meta.Summary, "Tuesday 10am") {
		t.Fatalf("expected quarantined summary in private metadata, got %+v err=%v", meta, err)
	}
	// Verify taint-free in-binary SummarizeCall returns structured JSON recap.
	sum, err := SummarizeCall(context.Background(), vaultDir, cfg, plan.CallID)
	if err != nil {
		t.Fatalf("SummarizeCall: %v", err)
	}
	if sum.Outcome != "scheduled" || sum.ConfirmationCode != "CONF-9021" || !strings.Contains(sum.Recap, "Tuesday") {
		t.Fatalf("unexpected SummarizeCall result: %+v", sum)
	}
}
