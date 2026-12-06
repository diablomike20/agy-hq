package voice

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/ws"
)

// TwilioTransport implements CallTransport using 100% pure-Go Twilio REST +
// Media Streams WSS over isolated daemon port 127.0.0.1:4243 (VC-10).
type TwilioTransport struct {
	vaultDir string
	cfg      Config
	client   *http.Client
}

// NewTwilioTransport constructs a Twilio Media Streams CallTransport driver.
func NewTwilioTransport(vaultDir string, cfg Config) *TwilioTransport {
	return &TwilioTransport{
		vaultDir: vaultDir,
		cfg:      cfg,
		client:   &http.Client{Timeout: 15 * time.Second},
	}
}

func (t *TwilioTransport) Name() string { return "twilio-media-streams" }

func (t *TwilioTransport) Capabilities() TransportCapabilities {
	from := strings.TrimSpace(t.cfg.Twilio.FromNumberE164)
	if from == "" {
		from = "(unconfigured)"
	}
	return TransportCapabilities{
		ExclusiveHostAudio:      false,
		CallerIDLabel:           fmt.Sprintf("%s (Twilio Media Streams)", from),
		SupportsDesktopTakeover: true,
		SupportsPhoneTakeover:   strings.TrimSpace(t.cfg.Twilio.OwnerPhoneE164) != "",
		EstRatePerMinUSD:        t.cfg.Twilio.EstRatePerMinUSD,
	}
}

func (t *TwilioTransport) Preflight(ctx context.Context) error {
	tw := t.cfg.Twilio
	if strings.TrimSpace(tw.AccountSID) == "" || strings.TrimSpace(tw.AuthToken) == "" {
		return errors.New("twilio-media-streams requires twilio.accountSid and twilio.authToken in private/voice/config.json")
	}
	if strings.TrimSpace(tw.FromNumberE164) == "" {
		return errors.New("twilio-media-streams requires twilio.fromNumberE164")
	}
	if strings.TrimSpace(tw.PublicBaseURL) == "" {
		return errors.New("twilio-media-streams requires twilio.publicBaseUrl (e.g. https://voice.example.com)")
	}
	return nil
}

func (t *TwilioTransport) apiBase() string {
	if b := strings.TrimRight(strings.TrimSpace(t.cfg.Twilio.APIBaseURL), "/"); b != "" {
		return b
	}
	return "https://api.twilio.com"
}

func (t *TwilioTransport) Dial(ctx context.Context, req DialRequest) (TransportSession, error) {
	if err := t.Preflight(ctx); err != nil {
		return nil, err
	}
	capToken := store.RandomHex(32)
	s := newTwilioSession(t, req, capToken)
	registerActiveTwilioSession(req.CallID, s)

	// 1. Place callee into a <Conference> leg WITHOUT TimeLimit so human handovers are never cut off (VC-9).
	pubBase := strings.TrimRight(strings.TrimSpace(t.cfg.Twilio.PublicBaseURL), "/")
	calleeTwimlURL := fmt.Sprintf("%s/voice/twilio/twiml/callee/%s", pubBase, url.PathEscape(req.CallID))
	statusURL := fmt.Sprintf("%s/voice/twilio/status/%s", pubBase, url.PathEscape(req.CallID))
	calleeSID, err := t.createTwilioCall(ctx, req.DestinationE164, calleeTwimlURL, statusURL, 0)
	if err != nil {
		unregisterActiveTwilioSession(req.CallID)
		_ = s.Close()
		return nil, fmt.Errorf("twilio dial callee leg: %w", err)
	}
	s.setCalleeSID(calleeSID)

	// 2. Join the AI stream participant leg with TimeLimit = MaxDurationSecs.
	aiTwimlURL := fmt.Sprintf("%s/voice/twilio/twiml/ai/%s", pubBase, url.PathEscape(req.CallID))
	aiSID, err := t.createTwilioCall(ctx, t.cfg.Twilio.FromNumberE164, aiTwimlURL, statusURL, req.MaxDurationSecs)
	if err != nil {
		_ = t.endTwilioCall(context.Background(), calleeSID)
		unregisterActiveTwilioSession(req.CallID)
		_ = s.Close()
		return nil, fmt.Errorf("twilio dial ai stream leg: %w", err)
	}
	s.setAISID(aiSID)
	s.emit(TransportEvent{State: StateRinging})
	return s, nil
}

func (t *TwilioTransport) createTwilioCall(ctx context.Context, to, twimlURL, statusURL string, timeLimitSecs int) (string, error) {
	endpoint := fmt.Sprintf("%s/2010-04-01/Accounts/%s/Calls.json", t.apiBase(), url.PathEscape(t.cfg.Twilio.AccountSID))
	form := url.Values{}
	form.Set("To", to)
	form.Set("From", t.cfg.Twilio.FromNumberE164)
	form.Set("Url", twimlURL)
	if statusURL != "" {
		form.Set("StatusCallback", statusURL)
		form.Set("StatusCallbackEvent", "initiated ringing answered completed")
	}
	if timeLimitSecs > 0 {
		form.Set("TimeLimit", strconv.Itoa(timeLimitSecs))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(t.cfg.Twilio.AccountSID, t.cfg.Twilio.AuthToken)
	resp, err := t.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("twilio HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var parsed struct {
		SID string `json:"sid"`
	}
	_ = json.Unmarshal(body, &parsed)
	return parsed.SID, nil
}

func (t *TwilioTransport) endTwilioCall(ctx context.Context, callSID string) error {
	if strings.TrimSpace(callSID) == "" {
		return nil
	}
	endpoint := fmt.Sprintf("%s/2010-04-01/Accounts/%s/Calls/%s.json",
		t.apiBase(), url.PathEscape(t.cfg.Twilio.AccountSID), url.PathEscape(callSID))
	form := url.Values{}
	form.Set("Status", "completed")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(t.cfg.Twilio.AccountSID, t.cfg.Twilio.AuthToken)
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// TwilioSession bridges Twilio Media Streams (8kHz u-law) to canonical 16kHz RX / 24kHz TX PCM.
type TwilioSession struct {
	transport *TwilioTransport
	req       DialRequest
	capToken  string

	rxR     *io.PipeReader
	rxW     *io.PipeWriter
	events  chan TransportEvent
	rxRes   *Resampler // 8k -> 16k
	txRes   *Resampler // 24k -> 8k
	txMu    sync.Mutex
	stateMu sync.Mutex

	wsConn      *ws.Conn
	ipcLn       net.Listener
	ipcSrv      *http.Server
	ipcSockPath string
	streamSID   string
	calleeSID   string
	aiSID       string
	monitorOn   atomic.Bool
	humanJoined atomic.Bool
	aiDetached  atomic.Bool
	closed      atomic.Bool
	txEpoch     atomic.Uint32
}

type sameUIDListener struct {
	net.Listener
}

func (l *sameUIDListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := VerifySameUIDPeer(conn); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

func newTwilioSession(tr *TwilioTransport, req DialRequest, capToken string) *TwilioSession {
	rxR, rxW := io.Pipe()
	s := &TwilioSession{
		transport: tr,
		req:       req,
		capToken:  capToken,
		rxR:       rxR,
		rxW:       rxW,
		events:    make(chan TransportEvent, 32),
		rxRes:     NewResampler(8000, 16000),
		txRes:     NewResampler(24000, 8000),
	}
	s.monitorOn.Store(req.MonitorAudio)
	s.startIPCServer()
	return s
}

// startIPCServer binds a per-call 0600 AF_UNIX HTTP+WSS server so `hq daemon` (:4243)
// can forward verified Twilio webhooks and Media Streams across OS processes to `hq call worker`.
func (s *TwilioSession) startIPCServer() {
	if s.transport == nil || strings.TrimSpace(s.transport.vaultDir) == "" || strings.TrimSpace(s.req.CallID) == "" {
		return
	}
	sockPath := TwilioSocketPath(s.transport.vaultDir, s.req.CallID)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return
	}
	srv := &http.Server{
		Handler:           http.HandlerFunc(s.ServeSessionRoute),
		ReadHeaderTimeout: 5 * time.Second,
	}
	s.ipcSockPath = sockPath
	s.ipcLn = &sameUIDListener{Listener: ln}
	s.ipcSrv = srv
	go func() {
		_ = srv.Serve(s.ipcLn)
	}()
}

// ServeSessionRoute serves the authenticated Twilio TwiML, status, whisper, and Media Stream routes
// for this session (both in-process and over the cross-process AF_UNIX bridge from :4243).
func (s *TwilioSession) ServeSessionRoute(w http.ResponseWriter, r *http.Request) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/voice/twilio/twiml/callee/"):
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(s.RenderCalleeTwiML()))
	case strings.HasPrefix(r.URL.Path, "/voice/twilio/twiml/ai/"):
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(s.RenderAIStreamTwiML()))
	case strings.HasPrefix(r.URL.Path, "/voice/twilio/whisper/"):
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(s.RenderOwnerWhisperTwiML()))
	case strings.HasPrefix(r.URL.Path, "/voice/twilio/whisper-confirm/"):
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(s.ConfirmOwnerWhisper(r.FormValue("Digits"))))
	case strings.HasPrefix(r.URL.Path, "/voice/twilio/status/"):
		_ = r.ParseForm()
		status := strings.ToLower(strings.TrimSpace(r.FormValue("CallStatus")))
		switch status {
		case "ringing":
			s.emit(TransportEvent{State: StateRinging})
		case "busy":
			s.emit(TransportEvent{State: StateEnded, Reason: ReasonBusy})
		case "no-answer":
			s.emit(TransportEvent{State: StateEnded, Reason: ReasonNoAnswer})
		case "failed", "canceled":
			s.emit(TransportEvent{State: StateEnded, Reason: ReasonError})
		case "completed":
			if !s.humanJoined.Load() {
				s.emit(TransportEvent{State: StateEnded, Reason: ReasonRemoteHangup})
			} else {
				s.emit(TransportEvent{State: StateEnded, Reason: ReasonHandoverDone})
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case strings.HasPrefix(r.URL.Path, "/voice/twilio/stream/"):
		conn, err := ws.Upgrade(w, r, nil, nil)
		if err != nil {
			return
		}
		_ = s.ServeMediaStream(conn)
	default:
		http.NotFound(w, r)
	}
}

func (s *TwilioSession) setCalleeSID(sid string) {
	s.stateMu.Lock()
	s.calleeSID = sid
	s.stateMu.Unlock()
}

func (s *TwilioSession) setAISID(sid string) {
	s.stateMu.Lock()
	s.aiSID = sid
	s.stateMu.Unlock()
}

func (s *TwilioSession) emit(ev TransportEvent) {
	select {
	case s.events <- ev:
	default:
	}
}

// ConferenceName returns the isolated Twilio Conference room name for this call.
func (s *TwilioSession) ConferenceName() string {
	return "hq-" + s.req.CallID
}

// RenderCalleeTwiML returns TwiML placing the callee into the conference (no TimeLimit).
func (s *TwilioSession) RenderCalleeTwiML() string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><Response><Dial><Conference beep="false" startConferenceOnEnter="true" endConferenceOnExit="true">%s</Conference></Dial></Response>`,
		xmlEscape(s.ConferenceName()))
}

// RenderAIStreamTwiML returns TwiML joining the AI Media Stream with per-call capability <Parameter name="cap">.
func (s *TwilioSession) RenderAIStreamTwiML() string {
	pubBase := strings.TrimRight(strings.TrimSpace(s.transport.cfg.Twilio.PublicBaseURL), "/")
	wsBase := strings.Replace(pubBase, "https://", "wss://", 1)
	wsBase = strings.Replace(wsBase, "http://", "ws://", 1)
	streamURL := fmt.Sprintf("%s/voice/twilio/stream/%s", wsBase, url.PathEscape(s.req.CallID))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><Response><Connect><Stream url="%s"><Parameter name="cap" value="%s"/><Parameter name="conference" value="%s"/></Stream></Connect></Response>`,
		xmlEscape(streamURL), xmlEscape(s.capToken), xmlEscape(s.ConferenceName()))
}

// RenderOwnerWhisperTwiML returns screened Press-1 TwiML so owner voicemail never steals the call (VC-9).
func (s *TwilioSession) RenderOwnerWhisperTwiML() string {
	pubBase := strings.TrimRight(strings.TrimSpace(s.transport.cfg.Twilio.PublicBaseURL), "/")
	confirmURL := fmt.Sprintf("%s/voice/twilio/whisper-confirm/%s", pubBase, url.PathEscape(s.req.CallID))
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><Response><Gather numDigits="1" timeout="10" action="%s" method="POST"><Say>Press 1 to join your live call with %s.</Say></Gather><Hangup/></Response>`,
		xmlEscape(confirmURL), xmlEscape(s.req.CalleeName))
}

// ConfirmOwnerWhisper handles the Press-1 confirmation callback: only digit "1" triggers StateHumanJoined.
func (s *TwilioSession) ConfirmOwnerWhisper(digits string) string {
	if strings.TrimSpace(digits) != "1" {
		return `<?xml version="1.0" encoding="UTF-8"?><Response><Hangup/></Response>`
	}
	s.humanJoined.Store(true)
	s.aiDetached.Store(true)
	s.emit(TransportEvent{State: StateHumanJoined, HandoverVia: HandoverPhone})
	s.stateMu.Lock()
	aiSID := s.aiSID
	wsConn := s.wsConn
	s.stateMu.Unlock()
	if wsConn != nil {
		_ = wsConn.WriteClose(ws.CloseNormalClosure, "owner joined conference")
		_ = wsConn.Close()
	}
	if aiSID != "" {
		go func() {
			_ = s.transport.endTwilioCall(context.Background(), aiSID)
		}()
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><Response><Dial><Conference beep="false" startConferenceOnEnter="true" endConferenceOnExit="false">%s</Conference></Dial></Response>`,
		xmlEscape(s.ConferenceName()))
}

// ServeMediaStream authenticates the initial Twilio `start` frame (<Parameter name="cap">) within 2s
// and pumps bidirectional u-law audio until close.
func (s *TwilioSession) ServeMediaStream(conn *ws.Conn) error {
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))

	type twilioMsg struct {
		Event     string `json:"event"`
		StreamSID string `json:"streamSid"`
		Start     *struct {
			StreamSID        string            `json:"streamSid"`
			CustomParameters map[string]string `json:"customParameters"`
		} `json:"start"`
		Media *struct {
			Payload string `json:"payload"`
		} `json:"media"`
		DTMF *struct {
			Digit string `json:"digit"`
		} `json:"dtmf"`
	}

	authed := false
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			if !s.aiDetached.Load() && !s.closed.Load() {
				s.emit(TransportEvent{State: StateEnded, Reason: ReasonRemoteHangup})
			}
			return err
		}
		var msg twilioMsg
		if json.Unmarshal(data, &msg) != nil {
			continue
		}
		switch msg.Event {
		case "connected":
			continue
		case "start":
			if msg.Start == nil {
				return errors.New("twilio stream start missing payload")
			}
			gotCap := strings.TrimSpace(msg.Start.CustomParameters["cap"])
			if subtle.ConstantTimeCompare([]byte(gotCap), []byte(s.capToken)) != 1 {
				_ = conn.WriteClose(ws.ClosePolicyViolation, "unauthorized stream capability")
				return errors.New("twilio stream capability token mismatch")
			}
			authed = true
			_ = conn.SetReadDeadline(time.Time{})
			s.stateMu.Lock()
			s.wsConn = conn
			s.streamSID = msg.Start.StreamSID
			if s.streamSID == "" {
				s.streamSID = msg.StreamSID
			}
			s.stateMu.Unlock()
			s.emit(TransportEvent{State: StateConnected})
		case "media":
			if !authed {
				return errors.New("twilio media frame received before authenticated start")
			}
			if s.humanJoined.Load() || msg.Media == nil || msg.Media.Payload == "" {
				continue
			}
			ulaw, dErr := base64.StdEncoding.DecodeString(msg.Media.Payload)
			if dErr != nil || len(ulaw) == 0 {
				continue
			}
			pcm8k := MuLawToPCM16LE(ulaw)
			pcm16k := s.rxRes.ProcessBytes(pcm8k)
			if len(pcm16k) > 0 {
				_, _ = s.rxW.Write(pcm16k)
			}
		case "dtmf":
			if authed && msg.DTMF != nil && msg.DTMF.Digit != "" {
				s.emit(TransportEvent{InboundDigit: msg.DTMF.Digit})
			}
		case "stop":
			if s.aiDetached.Load() {
				return nil
			}
			s.emit(TransportEvent{State: StateEnded, Reason: ReasonRemoteHangup})
			return nil
		}
	}
}

func (s *TwilioSession) ReadAudio(p []byte) (int, error) {
	return s.rxR.Read(p)
}

func (s *TwilioSession) WriteAudio(pcm24k []byte) error {
	if s.closed.Load() || s.humanJoined.Load() || len(pcm24k) == 0 {
		return nil
	}
	epoch := s.txEpoch.Load()
	s.txMu.Lock()
	defer s.txMu.Unlock()
	if s.txEpoch.Load() != epoch || s.closed.Load() || s.humanJoined.Load() {
		return nil
	}
	s.stateMu.Lock()
	conn := s.wsConn
	sid := s.streamSID
	s.stateMu.Unlock()
	if conn == nil || sid == "" {
		return nil
	}
	pcm8k := s.txRes.ProcessBytes(pcm24k)
	ulaw := PCM16LEToMuLaw(pcm8k)
	if len(ulaw) == 0 {
		return nil
	}
	return conn.WriteJSON(map[string]interface{}{
		"event":     "media",
		"streamSid": sid,
		"media": map[string]string{
			"payload": base64.StdEncoding.EncodeToString(ulaw),
		},
	})
}

func (s *TwilioSession) ClearOutput() error {
	s.txEpoch.Add(1)
	s.stateMu.Lock()
	conn := s.wsConn
	sid := s.streamSID
	s.stateMu.Unlock()
	if conn == nil || sid == "" {
		return nil
	}
	return conn.WriteJSON(map[string]string{
		"event":     "clear",
		"streamSid": sid,
	})
}

func (s *TwilioSession) SetMonitorAudio(enabled bool) error {
	s.monitorOn.Store(enabled)
	return nil
}

func (s *TwilioSession) Handover(ctx context.Context, mode HandoverMode) error {
	switch mode {
	case HandoverDesktop:
		s.humanJoined.Store(true)
		s.emit(TransportEvent{State: StateHumanJoined, HandoverVia: HandoverDesktop})
		return nil
	case HandoverPhone:
		ownerPhone := strings.TrimSpace(s.transport.cfg.Twilio.OwnerPhoneE164)
		if ownerPhone == "" {
			return errors.New("twilio.ownerPhoneE164 is required for phone handover")
		}
		pubBase := strings.TrimRight(strings.TrimSpace(s.transport.cfg.Twilio.PublicBaseURL), "/")
		whisperURL := fmt.Sprintf("%s/voice/twilio/whisper/%s", pubBase, url.PathEscape(s.req.CallID))
		_, err := s.transport.createTwilioCall(ctx, ownerPhone, whisperURL, "", 0)
		return err
	default:
		return fmt.Errorf("unsupported handover mode %q", mode)
	}
}

func (s *TwilioSession) SendDTMF(ctx context.Context, digits string) error {
	pcm24k, err := SynthesizeDTMF(digits, 24000)
	if err != nil {
		return err
	}
	return s.WriteAudio(pcm24k)
}

func (s *TwilioSession) Events() <-chan TransportEvent { return s.events }

func (s *TwilioSession) Hangup(ctx context.Context, reason DisconnectReason) error {
	if s.humanJoined.Load() {
		return errors.New("hangup forbidden after human handover (VC-9)")
	}
	s.stateMu.Lock()
	calleeSID := s.calleeSID
	aiSID := s.aiSID
	s.stateMu.Unlock()
	_ = s.transport.endTwilioCall(ctx, aiSID)
	_ = s.transport.endTwilioCall(ctx, calleeSID)
	s.emit(TransportEvent{State: StateEnded, Reason: reason})
	return nil
}

func (s *TwilioSession) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	unregisterActiveTwilioSession(s.req.CallID)
	s.stateMu.Lock()
	conn := s.wsConn
	ipcSrv := s.ipcSrv
	ipcLn := s.ipcLn
	ipcSock := s.ipcSockPath
	s.ipcSrv = nil
	s.ipcLn = nil
	s.ipcSockPath = ""
	s.stateMu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if ipcSrv != nil {
		_ = ipcSrv.Close()
	}
	if ipcLn != nil {
		_ = ipcLn.Close()
	}
	if ipcSock != "" {
		_ = os.Remove(ipcSock)
	}
	_ = s.rxW.Close()
	_ = s.rxR.Close()
	return nil
}

// ComputeTwilioSignature computes Twilio's canonical HMAC-SHA1 X-Twilio-Signature header.
func ComputeTwilioSignature(authToken, fullURL string, formParams url.Values) string {
	var b strings.Builder
	b.WriteString(fullURL)
	if len(formParams) > 0 {
		keys := make([]string, 0, len(formParams))
		for k := range formParams {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString(k)
			b.WriteString(formParams.Get(k))
		}
	}
	mac := hmac.New(sha1.New, []byte(authToken))
	_, _ = mac.Write([]byte(b.String()))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyTwilioSignature validates X-Twilio-Signature in constant time against exact public URL.
func VerifyTwilioSignature(authToken, fullURL string, formParams url.Values, headerSig string) bool {
	if strings.TrimSpace(authToken) == "" || strings.TrimSpace(headerSig) == "" {
		return false
	}
	expected := ComputeTwilioSignature(authToken, fullURL, formParams)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(headerSig))) == 1
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}
