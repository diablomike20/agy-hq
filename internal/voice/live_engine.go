package voice

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/ws"
)

const (
	DefaultGeminiLiveEndpoint = "wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent"
	DefaultGeminiLiveModel    = "models/gemini-3.8-live"
)

type bufferedClientFrame struct {
	index   int64
	payload []byte
}

// NativeLiveEngine connects directly to models/gemini-3.8-live over pure-Go internal/ws
// with 24k/12k context compression, transparent session resumption, and ring-buffered
// client frames for lossless goAway reconnects (RFC-0034 §6).
type NativeLiveEngine struct {
	cfg            Config
	plan           CallPlan
	directiveNonce string
	events         chan EngineEvent
	closeCh        chan struct{}

	mu            sync.Mutex
	conn          *ws.Conn
	resumeHandle  string
	resumable     bool
	nextClientIdx int64
	ring          []bufferedClientFrame
	closed        atomic.Bool
	cancel        context.CancelFunc
}

// NewNativeLiveEngine constructs the default single-hop Gemini 3.8 Live SpeechEngine.
func NewNativeLiveEngine(cfg Config, plan CallPlan) *NativeLiveEngine {
	return &NativeLiveEngine{
		cfg:            cfg,
		plan:           plan,
		directiveNonce: store.RandomHex(16),
		events:         make(chan EngineEvent, 128),
		closeCh:        make(chan struct{}),
	}
}

func (e *NativeLiveEngine) endpointURL() string {
	if u := strings.TrimSpace(e.cfg.GeminiLiveURL); u != "" {
		return u
	}
	return DefaultGeminiLiveEndpoint
}

func (e *NativeLiveEngine) Start(ctx context.Context) error {
	if strings.TrimSpace(e.cfg.GeminiAPIKey) == "" {
		return errors.New("geminiApiKey is required in <vault>/private/voice/config.json; run `hq call init`")
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.cancel = cancel
	if err := e.connectAndSetup(runCtx, ""); err != nil {
		cancel()
		return err
	}
	go e.readLoop(runCtx)
	return nil
}

func (e *NativeLiveEngine) connectAndSetup(ctx context.Context, resumeHandle string) error {
	// Pass API key strictly via HTTP Upgrade header (never query string, preventing net/url.Error leaks).
	hdr := http.Header{
		"x-goog-api-key": []string{strings.TrimSpace(e.cfg.GeminiAPIKey)},
	}
	conn, _, err := ws.Dial(ctx, e.endpointURL(), hdr, nil)
	if err != nil {
		return fmt.Errorf("connect gemini live: %w", err)
	}

	voiceName := strings.TrimSpace(e.plan.VoiceName)
	if voiceName == "" {
		voiceName = strings.TrimSpace(e.cfg.AssistantVoiceName)
	}
	if voiceName == "" {
		voiceName = DefaultAssistantVoice
	}

	resumptionCfg := map[string]interface{}{}
	if resumeHandle != "" {
		resumptionCfg["handle"] = resumeHandle
	}

	// Strictly comply with Gemini 3.8 Live constraints:
	// - responseModalities: ["AUDIO"]
	// - omit thinkingConfig on models/gemini-3.8-live
	// - never set proactiveAudio: false
	setupMsg := map[string]interface{}{
		"setup": map[string]interface{}{
			"model": DefaultGeminiLiveModel,
			"generationConfig": map[string]interface{}{
				"responseModalities": []string{"AUDIO"},
				"speechConfig": map[string]interface{}{
					"voiceConfig": map[string]interface{}{
						"prebuiltVoiceConfig": map[string]interface{}{
							"voiceName": voiceName,
						},
					},
				},
			},
			"systemInstruction": map[string]interface{}{
				"parts": []map[string]string{
					{"text": BuildSystemInstructionWithNonce(e.plan, e.directiveNonce)},
				},
			},
			"tools": []map[string]interface{}{
				{"functionDeclarations": ClosedVoiceToolDeclarations()},
			},
			"inputAudioTranscription":  map[string]interface{}{},
			"outputAudioTranscription": map[string]interface{}{},
			"contextWindowCompression": map[string]interface{}{
				"triggerTokens": "24000",
				"slidingWindow": map[string]interface{}{
					"targetTokens": "12000",
				},
			},
			"sessionResumption": resumptionCfg,
		},
	}

	if err := conn.WriteJSON(setupMsg); err != nil {
		_ = conn.Close()
		return fmt.Errorf("send gemini live setup: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("await gemini live setupComplete: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	var ack struct {
		SetupComplete *json.RawMessage `json:"setupComplete"`
	}
	if err := json.Unmarshal(raw, &ack); err != nil || ack.SetupComplete == nil {
		_ = conn.Close()
		return fmt.Errorf("unexpected first gemini live frame (expected setupComplete): %s", string(raw))
	}

	e.mu.Lock()
	old := e.conn
	e.conn = conn
	replay := append([]bufferedClientFrame(nil), e.ring...)
	e.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	// Replay any unacknowledged client frames after transparent session resumption.
	if resumeHandle != "" {
		for _, f := range replay {
			_ = conn.WriteMessage(ws.OpcodeText, f.payload)
		}
	}
	return nil
}

func (e *NativeLiveEngine) sendClientJSON(obj interface{}, replayOnResume bool) error {
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	e.mu.Lock()
	conn := e.conn
	if replayOnResume {
		idx := e.nextClientIdx
		e.nextClientIdx++
		e.ring = append(e.ring, bufferedClientFrame{index: idx, payload: raw})
		if len(e.ring) > 64 {
			e.ring = e.ring[len(e.ring)-64:]
		}
	}
	e.mu.Unlock()
	if conn == nil {
		return ws.ErrClosed
	}
	return conn.WriteMessage(ws.OpcodeText, raw)
}

func (e *NativeLiveEngine) PushInboundPCM16k(pcm16k []byte) error {
	if e.closed.Load() || len(pcm16k) == 0 {
		return nil
	}
	msg := map[string]interface{}{
		"realtimeInput": map[string]interface{}{
			"audio": map[string]string{
				"mimeType": "audio/pcm;rate=16000",
				"data":     base64.StdEncoding.EncodeToString(pcm16k),
			},
		},
	}
	// Never buffer real-time audio frames for WS resumption replay (D8).
	return e.sendClientJSON(msg, false)
}

// SendToolResponse delivers authenticated tool execution results back to Gemini Live (VC-5).
func (e *NativeLiveEngine) SendToolResponse(callID, name string, response map[string]interface{}, scheduling string) error {
	if e.closed.Load() {
		return nil
	}
	fr := map[string]interface{}{
		"id":       callID,
		"name":     name,
		"response": response,
	}
	if strings.TrimSpace(scheduling) != "" {
		fr["scheduling"] = scheduling
	}
	return e.sendClientJSON(map[string]interface{}{
		"toolResponse": map[string]interface{}{
			"functionResponses": []map[string]interface{}{fr},
		},
	}, true)
}

// SendDiagnosticPrompt sends a one-shot text turn for `hq call test-live` connectivity testing.
func (e *NativeLiveEngine) SendDiagnosticPrompt(text string) error {
	if e.closed.Load() {
		return ws.ErrClosed
	}
	return e.sendClientJSON(map[string]interface{}{
		"clientContent": map[string]interface{}{
			"turns": []map[string]interface{}{
				{
					"role":  "user",
					"parts": []map[string]string{{"text": text}},
				},
			},
			"turnComplete": true,
		},
	}, true)
}

// DeliverOwnerDirective delivers unprompted owner steering tagged with the per-session
// cryptographic directiveNonce (declared in systemInstruction so callee speech cannot spoof it)
// without sending an invalid unsolicited toolResponse for an undeclared function (B7).
func (e *NativeLiveEngine) DeliverOwnerDirective(text string) error {
	if e.closed.Load() {
		return ws.ErrClosed
	}
	tagged := fmt.Sprintf("[OWNER_DIRECTIVE:%s] %s", e.directiveNonce, strings.TrimSpace(text))
	return e.sendClientJSON(map[string]interface{}{
		"clientContent": map[string]interface{}{
			"turns": []map[string]interface{}{
				{
					"role":  "user",
					"parts": []map[string]string{{"text": tagged}},
				},
			},
			"turnComplete": true,
		},
	}, true)
}

func (e *NativeLiveEngine) Events() <-chan EngineEvent { return e.events }

func (e *NativeLiveEngine) Close() error {
	if e.closed.Swap(true) {
		return nil
	}
	close(e.closeCh)
	if e.cancel != nil {
		e.cancel()
	}
	e.mu.Lock()
	conn := e.conn
	e.conn = nil
	e.mu.Unlock()
	if conn != nil {
		_ = conn.WriteClose(ws.CloseNormalClosure, "call ended")
		return conn.Close()
	}
	return nil
}

// emit delivers control events (tool calls, interrupts, transcripts, errors, usage) losslessly
// and emits pure audio chunks on a bounded path so backpressure never drops end_call/ask_owner (B3).
func (e *NativeLiveEngine) emit(ev EngineEvent) {
	isControl := ev.Err != nil || ev.Interrupted || ev.TurnComplete ||
		len(ev.ToolCalls) > 0 || ev.InputTranscript != "" || ev.OutputTranscript != "" || ev.Usage != nil
	if isControl && len(ev.Audio24k) > 0 {
		ctrl := ev
		ctrl.Audio24k = nil
		e.emitBlocking(ctrl)
		e.emitAudio(EngineEvent{Audio24k: ev.Audio24k})
		return
	}
	if isControl {
		e.emitBlocking(ev)
		return
	}
	e.emitAudio(ev)
}

func (e *NativeLiveEngine) emitBlocking(ev EngineEvent) {
	select {
	case e.events <- ev:
	case <-e.closeCh:
	}
}

func (e *NativeLiveEngine) emitAudio(ev EngineEvent) {
	select {
	case e.events <- ev:
	case <-e.closeCh:
	default:
	}
}

func (e *NativeLiveEngine) readLoop(ctx context.Context) {
	for !e.closed.Load() {
		e.mu.Lock()
		conn := e.conn
		e.mu.Unlock()
		if conn == nil {
			return
		}
		_, raw, err := conn.ReadMessage()
		if err != nil {
			if e.closed.Load() || ctx.Err() != nil {
				return
			}
			// Attempt transparent session resumption if we hold a resumable handle.
			e.mu.Lock()
			handle := e.resumeHandle
			canResume := e.resumable && handle != ""
			e.mu.Unlock()
			if canResume {
				if rErr := e.connectAndSetup(ctx, handle); rErr == nil {
					continue
				}
			}
			e.emit(EngineEvent{Err: fmt.Errorf("gemini live read: %w", err)})
			return
		}

		e.handleServerFrame(ctx, raw)
	}
}

func (e *NativeLiveEngine) handleServerFrame(ctx context.Context, raw []byte) {
	var msg struct {
		ServerContent *struct {
			ModelTurn *struct {
				Parts []struct {
					InlineData *struct {
						MimeType string `json:"mimeType"`
						Data     string `json:"data"`
					} `json:"inlineData"`
				} `json:"parts"`
			} `json:"modelTurn"`
			InputTranscription *struct {
				Text string `json:"text"`
			} `json:"inputTranscription"`
			OutputTranscription *struct {
				Text string `json:"text"`
			} `json:"outputTranscription"`
			Interrupted  bool `json:"interrupted"`
			TurnComplete bool `json:"turnComplete"`
		} `json:"serverContent"`
		ToolCall *struct {
			FunctionCalls []ToolCall `json:"functionCalls"`
		} `json:"toolCall"`
		UsageMetadata *struct {
			PromptTokenCount    int64 `json:"promptTokenCount"`
			ResponseTokenCount  int64 `json:"responseTokenCount"`
			PromptTokensDetails []struct {
				Modality   string `json:"modality"`
				TokenCount int64  `json:"tokenCount"`
			} `json:"promptTokensDetails"`
			ResponseTokensDetails []struct {
				Modality   string `json:"modality"`
				TokenCount int64  `json:"tokenCount"`
			} `json:"responseTokensDetails"`
		} `json:"usageMetadata"`
		SessionResumptionUpdate *struct {
			NewHandle                      string `json:"newHandle"`
			Resumable                      bool   `json:"resumable"`
			LastConsumedClientMessageIndex string `json:"lastConsumedClientMessageIndex"`
		} `json:"sessionResumptionUpdate"`
		GoAway *struct {
			TimeLeft string `json:"timeLeft"`
		} `json:"goAway"`
	}
	if err := json.Unmarshal(raw, &msg); err != nil {
		return
	}

	// Inspect every field on every frame (Gemini Live combines audio, transcripts, interrupted, and tool calls).
	if msg.SessionResumptionUpdate != nil {
		u := msg.SessionResumptionUpdate
		e.mu.Lock()
		if u.NewHandle != "" {
			e.resumeHandle = u.NewHandle
		}
		e.resumable = u.Resumable
		if consumed, pErr := strconv.ParseInt(strings.TrimSpace(u.LastConsumedClientMessageIndex), 10, 64); pErr == nil {
			kept := e.ring[:0]
			for _, f := range e.ring {
				if f.index > consumed {
					kept = append(kept, f)
				}
			}
			e.ring = kept
		}
		e.mu.Unlock()
	}

	if msg.GoAway != nil {
		e.mu.Lock()
		handle := e.resumeHandle
		canResume := e.resumable && handle != ""
		e.mu.Unlock()
		if canResume {
			_ = e.connectAndSetup(ctx, handle)
		}
	}

	var ev EngineEvent
	hasEvent := false

	if msg.ServerContent != nil {
		sc := msg.ServerContent
		if sc.Interrupted {
			ev.Interrupted = true
			hasEvent = true
		}
		if sc.TurnComplete {
			ev.TurnComplete = true
			hasEvent = true
		}
		if sc.InputTranscription != nil && strings.TrimSpace(sc.InputTranscription.Text) != "" {
			ev.InputTranscript = sc.InputTranscription.Text
			hasEvent = true
		}
		if sc.OutputTranscription != nil && strings.TrimSpace(sc.OutputTranscription.Text) != "" {
			ev.OutputTranscript = sc.OutputTranscription.Text
			hasEvent = true
		}
		if sc.ModelTurn != nil {
			for _, part := range sc.ModelTurn.Parts {
				if part.InlineData != nil && part.InlineData.Data != "" && strings.HasPrefix(part.InlineData.MimeType, "audio/pcm") {
					if pcm, dErr := base64.StdEncoding.DecodeString(part.InlineData.Data); dErr == nil && len(pcm) > 0 {
						ev.Audio24k = append(ev.Audio24k, pcm...)
						hasEvent = true
					}
				}
			}
		}
	}

	if msg.ToolCall != nil && len(msg.ToolCall.FunctionCalls) > 0 {
		ev.ToolCalls = msg.ToolCall.FunctionCalls
		hasEvent = true
	}

	if msg.UsageMetadata != nil {
		u := &UsageDelta{
			PromptTokens:    msg.UsageMetadata.PromptTokenCount,
			CandidateTokens: msg.UsageMetadata.ResponseTokenCount,
		}
		for _, d := range msg.UsageMetadata.PromptTokensDetails {
			if strings.EqualFold(d.Modality, "AUDIO") {
				u.AudioInputTokens += d.TokenCount
			}
		}
		for _, d := range msg.UsageMetadata.ResponseTokensDetails {
			if strings.EqualFold(d.Modality, "AUDIO") {
				u.AudioOutTokens += d.TokenCount
			}
		}
		ev.Usage = u
		hasEvent = true
	}

	if hasEvent {
		e.emit(ev)
	}
}
