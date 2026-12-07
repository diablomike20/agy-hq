package voice

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net"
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
	"github.com/zjshen14/agy-hq/templates"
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
		VoiceMode:       VoiceModeAssistant,
		DisclosureMode:  DisclosureStandard,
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

	// Unsupported voice mode or disclosure mode must fail closed.
	badVoice := basePlan
	badVoice.VoiceMode = VoiceMode("my-voice")
	if err := ValidateCallPlan(badVoice, daytime); err == nil {
		t.Fatal("expected removed my-voice mode to fail validation")
	}
	badDisc := basePlan
	badDisc.DisclosureMode = DisclosureMode("none")
	if err := ValidateCallPlan(badDisc, daytime); err == nil {
		t.Fatal("expected invalid disclosure mode to fail validation")
	}

	// Verify Option C disclosure modes.
	basePlan.OwnerDisplayName = "Alex"
	if got := MandatoryOpeningDisclosure(basePlan); !strings.Contains(got, "AI assistant") || !strings.Contains(got, "recorded") {
		t.Fatalf("expected standard disclosure to mention AI assistant + recorded, got %q", got)
	}
	recOnly := basePlan
	recOnly.DisclosureMode = DisclosureRecordingOnly
	if got := MandatoryOpeningDisclosure(recOnly); strings.Contains(got, "AI assistant") || !strings.Contains(got, "recorded") {
		t.Fatalf("expected recording_only disclosure to mention recorded only, got %q", got)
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
	// Deliberately DO NOT register in the in-process map so this test proves the cross-process
	// AF_UNIX bridge (`:4243` daemon -> `<call-id>-tw.sock` worker) works end-to-end for HTTP + WSS!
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

func TestGenerateLocalCodeSigningCertPEM(t *testing.T) {
	certPEM, keyPEM, err := generateLocalCodeSigningCertPEM(ContinuityCertName)
	if err != nil {
		t.Fatalf("generateLocalCodeSigningCertPEM: %v", err)
	}
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil || cBlock.Type != "CERTIFICATE" {
		t.Fatalf("expected CERTIFICATE PEM block, got %v", cBlock)
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil || kBlock.Type != "RSA PRIVATE KEY" {
		t.Fatalf("expected RSA PRIVATE KEY PEM block, got %v", kBlock)
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if cert.Subject.CommonName != ContinuityCertName {
		t.Fatalf("expected CN=%q, got %q", ContinuityCertName, cert.Subject.CommonName)
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		t.Fatal("expected KeyUsageDigitalSignature")
	}
	hasCodeSign := false
	for _, eku := range cert.ExtKeyUsage {
		if eku == x509.ExtKeyUsageCodeSigning {
			hasCodeSign = true
		}
	}
	if !hasCodeSign {
		t.Fatal("expected ExtKeyUsageCodeSigning")
	}
	if cert.IsCA || !cert.BasicConstraintsValid {
		t.Fatalf("expected non-CA leaf code-signing cert, got IsCA=%v BasicConstraintsValid=%v", cert.IsCA, cert.BasicConstraintsValid)
	}
}

func TestContinuityTemplatesHardening(t *testing.T) {
	plistRaw, err := templates.FS.ReadFile("voice/macos-continuity/Info.plist")
	if err != nil {
		t.Fatalf("read Info.plist: %v", err)
	}
	plist := string(plistRaw)
	if !strings.Contains(plist, "<key>LSBackgroundOnly</key>") {
		t.Fatal("Info.plist must set LSBackgroundOnly=true to prevent helper activation popups")
	}
	if strings.Contains(plist, "<key>LSUIElement</key>") {
		t.Fatal("Info.plist must not use LSUIElement instead of LSBackgroundOnly")
	}

	swiftRaw, err := templates.FS.ReadFile("voice/macos-continuity/main.swift")
	if err != nil {
		t.Fatalf("read main.swift: %v", err)
	}
	swift := string(swiftRaw)
	for _, want := range []string{
		"NSApplication.shared",
		"setActivationPolicy(.prohibited)",
		"app.run()",
		"--prompt-ax",
		"--onboard",
		"isMainRecentsWindow",
		"isActiveCallWindow",
		"startCallStatePoller",
		"isAudioProcessRunning",
		"detectCallFailureAlert",
		"AXDTMFResult",
		"needFailClosedEnd",
		`"star"`,
		`"pound"`,
		"SO_NOSIGPIPE",
		"SIGPIPE",
		"ptr[f * bCh + 1] = -v",
	} {
		if !strings.Contains(swift, want) {
			t.Fatalf("main.swift missing expected hardening marker %q", want)
		}
	}
	for _, removed := range []string{
		"sendCGEventDTMFDigits",
		"startTelephonyLogObserver",
	} {
		if strings.Contains(swift, removed) {
			t.Fatalf("main.swift must not retain removed legacy code %q", removed)
		}
	}
}

func TestContinuitySessionSendDTMFAckAndInbandHold(t *testing.T) {
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	// Drain initial "dial" frame and reply to each "send_dtmf" frame with the requested method.
	methodCh := make(chan string, 4)
	go func() {
		for {
			f, err := ReadWireFrame(serverConn)
			if err != nil {
				return
			}
			if f.Kind != FrameKindControl {
				continue
			}
			var req map[string]interface{}
			if json.Unmarshal(f.Payload, &req) != nil {
				continue
			}
			if req["op"] == "send_dtmf" {
				method := <-methodCh
				ack, _ := json.Marshal(map[string]interface{}{
					"event":  "dtmf_sent",
					"digits": req["digits"],
					"method": method,
					"detail": "test-" + method,
				})
				_ = WriteWireFrame(serverConn, WireFrame{Kind: FrameKindControl, Payload: ack})
			}
		}
	}()

	sess, err := newContinuitySession(clientConn, "", DialRequest{
		CallID:          "call-dtmf-test",
		DestinationE164: "+18005550199",
		CalleeName:      "Test IVR",
	})
	if err != nil {
		t.Fatalf("newContinuitySession: %v", err)
	}
	defer sess.Close()

	// 1. AX native RFC 2833 ack returns promptly without sleeping the full in-band playout window.
	methodCh <- "ax"
	t0 := time.Now()
	if err := sess.SendDTMF(context.Background(), "1"); err != nil {
		t.Fatalf("SendDTMF ax: %v", err)
	}
	if elapsed := time.Since(t0); elapsed > 250*time.Millisecond {
		t.Fatalf("expected fast return on AX DTMF ack, took %v", elapsed)
	}

	// 2. Partial AX ack returns promptly without in-band double-dial replay.
	methodCh <- "ax_partial"
	t1 := time.Now()
	if err := sess.SendDTMF(context.Background(), "2*#"); err != nil {
		t.Fatalf("SendDTMF ax_partial: %v", err)
	}
	if elapsed := time.Since(t1); elapsed > 250*time.Millisecond {
		t.Fatalf("expected fast return on ax_partial DTMF ack, took %v", elapsed)
	}

	// 3. In-band fallback holds through dtmfPlayoutDuration so barge-in cannot clear the tone mid-beep.
	methodCh <- "inband"
	t2 := time.Now()
	if err := sess.SendDTMF(context.Background(), "1"); err != nil {
		t.Fatalf("SendDTMF inband: %v", err)
	}
	if elapsed := time.Since(t2); elapsed < 400*time.Millisecond {
		t.Fatalf("expected in-band DTMF to hold through playout window (>=400ms), took %v", elapsed)
	}
}
