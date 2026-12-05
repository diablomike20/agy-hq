package voice

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/ws"
)

func TestDestinationAndCallPlanFirewall(t *testing.T) {
	blocked := []string{"911", "911;ext=1", "+19115550100", "988", "411", "+19005550199", "+14159761234", "+18095550199", "1-800-FLOWERS"}
	for _, b := range blocked {
		if _, err := NormalizeDestinationE164(b); err == nil {
			t.Fatalf("expected destination %q to fail closed (VC-8)", b)
		}
	}
	norm, err := NormalizeDestinationE164("(800) 555-0199;ext=42")
	if err != nil || norm != "+18005550199" {
		t.Fatalf("expected normalized +18005550199, got %q err=%v", norm, err)
	}

	daytime := time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)
	nighttime := time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)

	basePlan := CallPlan{
		SchemaVersion:   1,
		CallID:          "call-1700000000-abcd1234",
		DestinationE164: "+18005550199",
		CalleeName:      "Acme Dental",
		Goal:            "Book a cleaning appointment",
		Transport:       "loopback-mock",
		VoiceMode:       VoiceModeMyVoice,
		MaxDurationSecs: DefaultMaxDurationSecs,
		MaxCostUSD:      DefaultMaxCostUSD,
		CalleeTimezone:  "UTC",
		NotAfter:        daytime.Add(30 * time.Minute).Format(time.RFC3339),
	}
	if err := ValidateCallPlan(basePlan, daytime); err != nil {
		t.Fatalf("valid daytime plan rejected: %v", err)
	}
	if err := ValidateCallPlan(basePlan, nighttime); err == nil {
		t.Fatal("expected off-hours plan without AllowOffHours to fail closed")
	}
	if err := ValidateCallPlan(basePlan, daytime.Add(31*time.Minute)); err == nil {
		t.Fatal("expected expired NotAfter plan to fail closed")
	}

	// VC-11: bank/gov targets must reject my-voice to avoid SynthID/Pindrop fraud locks.
	bankPlan := basePlan
	bankPlan.CalleeName = "Chase Bank Support"
	if err := ValidateCallPlan(bankPlan, daytime); err == nil {
		t.Fatal("expected bank target with --voice=my-voice to be blocked (VC-11)")
	}
	bankPlan.VoiceMode = VoiceModeAssistant
	if err := ValidateCallPlan(bankPlan, daytime); err != nil {
		t.Fatalf("expected bank target with --voice=assistant to pass, got: %v", err)
	}
}

func TestVerifyTrustedAppBundleDetectsTamper(t *testing.T) {
	vaultDir := t.TempDir()
	bundleDir := filepath.Join(vaultDir, "private", "voice", "bin", "HQContinuityHelper.app")
	exeDir := filepath.Join(bundleDir, "Contents", "MacOS")
	if err := os.MkdirAll(exeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	plist := filepath.Join(bundleDir, "Contents", "Info.plist")
	exe := filepath.Join(exeDir, "HQContinuityHelper")
	if err := os.WriteFile(plist, []byte("<plist/>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho hi\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	_, bundle, _, err := StageBundleTrustProposal(vaultDir, bundleDir, "", "test")
	if err != nil {
		t.Fatalf("StageBundleTrustProposal: %v", err)
	}
	if err := extension.UpsertTrustTarget(vaultDir, bundle.Target); err != nil {
		t.Fatalf("UpsertTrustTarget: %v", err)
	}

	// Tamper executable bytes -> must fail SHA-256 verification before codesign.
	if err := os.WriteFile(exe, []byte("#!/bin/sh\necho pwned\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTrustedAppBundle(vaultDir, bundleDir); err == nil || !strings.Contains(err.Error(), "SHA-256 mismatch") {
		t.Fatalf("expected SHA-256 mismatch on tampered bundle, got %v", err)
	}
}

func TestTwilioIngressSignatureCapAndScreenedHandover(t *testing.T) {
	vaultDir := t.TempDir()
	authToken := "test-twilio-auth-token-12345"

	var srv *httptest.Server
	srv = httptest.NewServer(NewTwilioIngressHandler(vaultDir))
	defer srv.Close()

	cfg := DefaultConfig()
	cfg.DefaultTransport = "twilio-media-streams"
	cfg.Twilio = TwilioConfig{
		AccountSID:     "AC1234567890",
		AuthToken:      authToken,
		FromNumberE164: "+14155550100",
		OwnerPhoneE164: "+14155550199",
		PublicBaseURL:  srv.URL,
	}
	if err := SaveConfig(vaultDir, cfg); err != nil {
		t.Fatal(err)
	}

	tr := NewTwilioTransport(vaultDir, cfg)
	sess := newTwilioSession(tr, DialRequest{
		CallID:          "call-tw-01",
		DestinationE164: "+18005550199",
		CalleeName:      "Acme Dental",
	}, "secret-cap-token-999")
	registerActiveTwilioSession("call-tw-01", sess)
	defer sess.Close()

	// 1. Reject invalid X-Twilio-Signature.
	badResp, err := http.Get(srv.URL + "/voice/twilio/twiml/callee/call-tw-01")
	if err != nil {
		t.Fatal(err)
	}
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on bad Twilio signature, got %d", badResp.StatusCode)
	}

	// 2. Accept valid X-Twilio-Signature on callee Conference TwiML.
	twimlURL := srv.URL + "/voice/twilio/twiml/callee/call-tw-01"
	req, _ := http.NewRequest(http.MethodGet, twimlURL, nil)
	req.Header.Set("X-Twilio-Signature", ComputeTwilioSignature(authToken, twimlURL, nil))
	goodResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on signed callee TwiML, got %d", goodResp.StatusCode)
	}

	// 3. Connect Twilio Media Stream WSS with valid signature + cap token and verify audio transcoding.
	wsURL := strings.Replace(srv.URL, "http://", "ws://", 1) + "/voice/twilio/stream/call-tw-01"
	wsHdr := http.Header{"X-Twilio-Signature": []string{ComputeTwilioSignature(authToken, wsURL, nil)}}
	c, _, err := ws.Dial(context.Background(), wsURL, wsHdr, nil)
	if err != nil {
		t.Fatalf("Twilio WSS dial: %v", err)
	}
	defer c.Close()

	_ = c.WriteJSON(map[string]interface{}{
		"event": "start",
		"start": map[string]interface{}{
			"streamSid":        "MZ123",
			"customParameters": map[string]string{"cap": "secret-cap-token-999"},
		},
	})
	select {
	case ev := <-sess.Events():
		if ev.State != StateConnected {
			t.Fatalf("expected StateConnected after start, got %+v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for StateConnected")
	}

	// Send 160 bytes of u-law (20ms @ 8kHz) -> expect 16kHz s16le PCM out of ReadAudio.
	ulaw := make([]byte, 160)
	for i := range ulaw {
		ulaw[i] = PCM16ToMuLawSample(int16(i * 100))
	}
	_ = c.WriteJSON(map[string]interface{}{
		"event": "media",
		"media": map[string]string{"payload": base64.StdEncoding.EncodeToString(ulaw)},
	})
	buf := make([]byte, 1024)
	n, rErr := sess.ReadAudio(buf)
	if rErr != nil || n == 0 {
		t.Fatalf("expected transcoded 16kHz PCM from Twilio stream, n=%d err=%v", n, rErr)
	}

	// 4. Screened Press-1 whisper: non-'1' does NOT trigger human join; '1' DOES trigger StateHumanJoined & forbids Hangup (VC-9).
	confirmURL := srv.URL + "/voice/twilio/whisper-confirm/call-tw-01"
	formNo := url.Values{"Digits": []string{"9"}}
	reqNo, _ := http.NewRequest(http.MethodPost, confirmURL, strings.NewReader(formNo.Encode()))
	reqNo.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqNo.Header.Set("X-Twilio-Signature", ComputeTwilioSignature(authToken, confirmURL, formNo))
	rNo, _ := http.DefaultClient.Do(reqNo)
	_ = rNo.Body.Close()
	if sess.humanJoined.Load() {
		t.Fatal("non-1 whisper digit must NOT mark humanJoined")
	}

	formYes := url.Values{"Digits": []string{"1"}}
	reqYes, _ := http.NewRequest(http.MethodPost, confirmURL, strings.NewReader(formYes.Encode()))
	reqYes.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqYes.Header.Set("X-Twilio-Signature", ComputeTwilioSignature(authToken, confirmURL, formYes))
	rYes, _ := http.DefaultClient.Do(reqYes)
	_ = rYes.Body.Close()
	if !sess.humanJoined.Load() {
		t.Fatal("Press-1 whisper must mark humanJoined")
	}
	if err := sess.Hangup(context.Background(), ReasonOwnerHangup); err == nil {
		t.Fatal("Hangup must be forbidden after humanJoined (VC-9)")
	}
}
