package voice

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/ws"
)

const (
	DefaultGeminiAPIBaseURL   = "https://generativelanguage.googleapis.com"
	DefaultTranscribeModel    = "models/gemini-3.5-transcribe-live"
	DefaultReasoningModel     = "gemini-4-hydrogen"
	DefaultReplicatedTTSModel = "gemini-3.8-flash-lite-tts"
)

var consentStatements = map[string]string{
	"en-US": "I am the owner of this voice and I consent to Google using this voice to create a synthetic voice model.",
	"zh-CN": "我是此声音的拥有者并授权谷歌使用此声音创建语音合成模型",
	"es-ES": "Soy el propietario de esta voz y doy mi consentimiento para que Google la utilice para crear un modelo de voz sintética.",
	"ja-JP": "私はこの声の所有者であり、Googleがこの声を使用して合成音声モデルを作成することに同意します。",
}

// ConsentStatementForLocale returns the required verbatim Gemini Voice Replication consent sentence.
func ConsentStatementForLocale(lang string) string {
	key := strings.TrimSpace(lang)
	if s, ok := consentStatements[key]; ok {
		return s
	}
	return consentStatements["en-US"]
}

func geminiAPIBase(cfg Config) string {
	if b := strings.TrimRight(strings.TrimSpace(cfg.GeminiAPIBaseURL), "/"); b != "" {
		return b
	}
	return DefaultGeminiAPIBaseURL
}

// EnrollVoicePersona copies the 24kHz source & consent WAVs into <vault>/private/voice/persona/ (0600)
// and calls POST /v1beta/voices (type: "replicated", store: false by default) returning a stateless
// client-managed voicekey_... with zero Google server-side biometric retention (VC-11).
func EnrollVoicePersona(ctx context.Context, vaultDir string, cfg Config, lang, sourceWAV, consentWAV string, storeRemote bool) (VoicePersona, error) {
	if strings.TrimSpace(cfg.GeminiAPIKey) == "" {
		return VoicePersona{}, errors.New("geminiApiKey is required; run `hq call init`")
	}
	if strings.TrimSpace(lang) == "" {
		lang = "en-US"
	}
	srcBytes, err := os.ReadFile(sourceWAV)
	if err != nil {
		return VoicePersona{}, fmt.Errorf("read source wav: %w", err)
	}
	conBytes, err := os.ReadFile(consentWAV)
	if err != nil {
		return VoicePersona{}, fmt.Errorf("read consent wav: %w", err)
	}
	if err := os.MkdirAll(PersonaDir(vaultDir), 0o700); err != nil {
		return VoicePersona{}, err
	}
	localSrc := filepath.Join(PersonaDir(vaultDir), "source.wav")
	localCon := filepath.Join(PersonaDir(vaultDir), "consent.wav")
	if err := store.WriteAtomic(localSrc, srcBytes, 0o600); err != nil {
		return VoicePersona{}, err
	}
	if err := store.WriteAtomic(localCon, conBytes, 0o600); err != nil {
		return VoicePersona{}, err
	}

	voiceKey, remoteID, expiresAt, err := requestReplicatedVoice(ctx, cfg, lang, srcBytes, conBytes, storeRemote)
	if err != nil {
		return VoicePersona{}, err
	}
	vp := VoicePersona{
		SchemaVersion: 1,
		Language:      lang,
		StoreRemote:   storeRemote,
		VoiceKey:      voiceKey,
		RemoteVoiceID: remoteID,
		SourceWAV:     localSrc,
		ConsentWAV:    localCon,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		ExpiresAt:     expiresAt,
	}
	if err := SavePersona(vaultDir, vp); err != nil {
		return VoicePersona{}, err
	}
	return vp, nil
}

func requestReplicatedVoice(ctx context.Context, cfg Config, lang string, srcWAV, conWAV []byte, storeRemote bool) (voiceKey, remoteID, expiresAt string, err error) {
	bodyObj := map[string]interface{}{
		"store": storeRemote,
		"voice": map[string]interface{}{
			"type":         "replicated",
			"display_name": "Personal Voice (" + lang + ")",
			"replicated": map[string]interface{}{
				"source_audio": map[string]string{
					"mime_type": "audio/wav",
					"data":      base64.StdEncoding.EncodeToString(srcWAV),
				},
				"consent_audio": map[string]string{
					"mime_type": "audio/wav",
					"data":      base64.StdEncoding.EncodeToString(conWAV),
				},
			},
		},
	}
	rawBody, _ := json.Marshal(bodyObj)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, geminiAPIBase(cfg)+"/v1beta/voices", bytes.NewReader(rawBody))
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", strings.TrimSpace(cfg.GeminiAPIKey))
	resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil {
		return "", "", "", fmt.Errorf("POST /v1beta/voices: %w", err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", "", fmt.Errorf("POST /v1beta/voices HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	var parsed struct {
		Key        string `json:"key"`
		VoiceKey   string `json:"voice_key"`
		VoiceKeyCC string `json:"voiceKey"`
		Name       string `json:"name"`
		ID         string `json:"id"`
		ExpireTime string `json:"expire_time"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", "", "", fmt.Errorf("decode /v1beta/voices response: %w", err)
	}
	vk := parsed.Key
	if vk == "" {
		vk = parsed.VoiceKey
	}
	if vk == "" {
		vk = parsed.VoiceKeyCC
	}
	rid := parsed.ID
	if rid == "" {
		rid = parsed.Name
	}
	if vk == "" && rid == "" {
		return "", "", "", fmt.Errorf("POST /v1beta/voices returned neither key nor id: %s", strings.TrimSpace(string(respBytes)))
	}
	exp := strings.TrimSpace(parsed.ExpireTime)
	if exp == "" && !storeRemote {
		exp = time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	}
	return vk, rid, exp, nil
}

// ImportVoicePersona records an existing AI Studio voice_... ID in persona.json.
func ImportVoicePersona(vaultDir, remoteVoiceID, lang string) (VoicePersona, error) {
	id := strings.TrimSpace(remoteVoiceID)
	if id == "" {
		return VoicePersona{}, errors.New("voice id is required")
	}
	if strings.TrimSpace(lang) == "" {
		lang = "en-US"
	}
	vp := VoicePersona{
		SchemaVersion: 1,
		Language:      lang,
		StoreRemote:   true,
		RemoteVoiceID: id,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := SavePersona(vaultDir, vp); err != nil {
		return VoicePersona{}, err
	}
	return vp, nil
}

// EnsureValidVoiceRef returns an active voicekey_... or voice_... reference,
// automatically renewing a stateless voicekey_... from local WAVs when < 24h remains (VC-11).
func EnsureValidVoiceRef(ctx context.Context, vaultDir string, cfg Config) (string, error) {
	vp, ok, err := LoadPersona(vaultDir)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("personal voice is not enrolled; run `hq call voice enroll` first")
	}
	if vp.StoreRemote && strings.TrimSpace(vp.RemoteVoiceID) != "" {
		return vp.RemoteVoiceID, nil
	}
	needsRenew := strings.TrimSpace(vp.VoiceKey) == ""
	if !needsRenew && strings.TrimSpace(vp.ExpiresAt) != "" {
		if exp, pErr := time.Parse(time.RFC3339, vp.ExpiresAt); pErr == nil && time.Until(exp) < 24*time.Hour {
			needsRenew = true
		}
	}
	if !needsRenew {
		return vp.VoiceKey, nil
	}
	if vp.SourceWAV == "" || vp.ConsentWAV == "" {
		return "", errors.New("stateless voicekey expired and local source/consent WAVs are missing; re-run `hq call voice enroll`")
	}
	srcBytes, err := os.ReadFile(vp.SourceWAV)
	if err != nil {
		return "", fmt.Errorf("read local source wav for auto-renewal: %w", err)
	}
	conBytes, err := os.ReadFile(vp.ConsentWAV)
	if err != nil {
		return "", fmt.Errorf("read local consent wav for auto-renewal: %w", err)
	}
	vk, _, exp, err := requestReplicatedVoice(ctx, cfg, vp.Language, srcBytes, conBytes, false)
	if err != nil {
		return "", fmt.Errorf("auto-renew stateless voicekey: %w", err)
	}
	vp.VoiceKey = vk
	vp.ExpiresAt = exp
	_ = SavePersona(vaultDir, vp)
	return vk, nil
}

// RevokeVoicePersona deletes local persona WAVs and metadata (and remote voice resource if store=true).
func RevokeVoicePersona(ctx context.Context, vaultDir string, cfg Config) error {
	vp, ok, _ := LoadPersona(vaultDir)
	if ok && vp.StoreRemote && strings.TrimSpace(vp.RemoteVoiceID) != "" && strings.TrimSpace(cfg.GeminiAPIKey) != "" {
		id := strings.TrimPrefix(vp.RemoteVoiceID, "voices/")
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, geminiAPIBase(cfg)+"/v1beta/voices/"+id, nil)
		if err == nil {
			req.Header.Set("x-goog-api-key", strings.TrimSpace(cfg.GeminiAPIKey))
			if resp, dErr := (&http.Client{Timeout: 10 * time.Second}).Do(req); dErr == nil {
				_ = resp.Body.Close()
			}
		}
	}
	return os.RemoveAll(PersonaDir(vaultDir))
}

// SynthesizeReplicatedSpeech streams 24kHz s16le mono PCM from gemini-3.8-flash-lite-tts.
func SynthesizeReplicatedSpeech(ctx context.Context, cfg Config, voiceRef, text string, onPCM func([]byte)) error {
	bodyObj := map[string]interface{}{
		"model":  DefaultReplicatedTTSModel,
		"stream": true,
		"input": []map[string]interface{}{
			{
				"type": "user_input",
				"content": []map[string]interface{}{
					{
						"type": "text",
						"text": text,
						"annotations": []map[string]string{
							{"type": "speech_metadata", "style": "warm and conversational"},
						},
					},
				},
			},
		},
		"response_format": map[string]string{"type": "audio"},
		"generation_config": map[string]interface{}{
			"speech_config": []map[string]string{
				{"voice": voiceRef},
			},
		},
	}
	rawBody, _ := json.Marshal(bodyObj)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, geminiAPIBase(cfg)+"/v1beta/interactions", bytes.NewReader(rawBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", strings.TrimSpace(cfg.GeminiAPIKey))
	resp, err := (&http.Client{Timeout: 45 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("gemini tts request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		return fmt.Errorf("gemini tts HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}

	// Supports both SSE ("data: {...}") streaming and single JSON responses containing base64 audio chunks.
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, ":") || strings.HasPrefix(line, "event:") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if line == "" || line == "[DONE]" {
				continue
			}
		}
		emitAudioFromInteractionJSON(line, onPCM)
	}
	return scanner.Err()
}

func stripWAVHeaderIfPresent(b []byte) []byte {
	if len(b) > 44 && string(b[0:4]) == "RIFF" && string(b[8:12]) == "WAVE" {
		return b[44:]
	}
	return b
}

func emitAudioFromInteractionJSON(raw string, onPCM func([]byte)) {
	var parsed struct {
		Delta *struct {
			Type     string `json:"type"`
			Data     string `json:"data"`
			MimeType string `json:"mime_type"`
		} `json:"delta"`
		Steps []struct {
			Type    string `json:"type"`
			Content []struct {
				Type     string `json:"type"`
				Data     string `json:"data"`
				MimeType string `json:"mime_type"`
			} `json:"content"`
		} `json:"steps"`
		Outputs []struct {
			Type     string `json:"type"`
			Data     string `json:"data"`
			MimeType string `json:"mime_type"`
		} `json:"outputs"`
	}
	if json.Unmarshal([]byte(raw), &parsed) != nil {
		return
	}
	if parsed.Delta != nil && parsed.Delta.Data != "" && (parsed.Delta.Type == "" || parsed.Delta.Type == "audio" || strings.HasPrefix(parsed.Delta.MimeType, "audio/")) {
		if pcm, err := base64.StdEncoding.DecodeString(parsed.Delta.Data); err == nil && len(pcm) > 0 {
			onPCM(stripWAVHeaderIfPresent(pcm))
		}
	}
	for _, st := range parsed.Steps {
		for _, c := range st.Content {
			if c.Data != "" && (c.Type == "audio" || strings.HasPrefix(c.MimeType, "audio/")) {
				if pcm, err := base64.StdEncoding.DecodeString(c.Data); err == nil && len(pcm) > 0 {
					onPCM(stripWAVHeaderIfPresent(pcm))
				}
			}
		}
	}
	for _, out := range parsed.Outputs {
		if out.Data != "" && (out.Type == "audio" || strings.HasPrefix(out.MimeType, "audio/")) {
			if pcm, err := base64.StdEncoding.DecodeString(out.Data); err == nil && len(pcm) > 0 {
				onPCM(stripWAVHeaderIfPresent(pcm))
			}
		}
	}
}

// ReplicatedVoiceEngine implements SpeechEngine for --voice=my-voice by chaining
// gemini-3.5-transcribe-live WSS -> gemini-4-hydrogen reasoning -> clause-streamed
// gemini-3.8-flash-lite-tts (24kHz audio/l16 PCM) across any CallTransport.
type ReplicatedVoiceEngine struct {
	vaultDir string
	cfg      Config
	plan     CallPlan
	events   chan EngineEvent

	mu         sync.Mutex
	voiceRef   string
	sttConn    *ws.Conn
	history    []map[string]interface{}
	turnCancel context.CancelFunc
	closed     atomic.Bool
	runCancel  context.CancelFunc
}

// NewReplicatedVoiceEngine constructs the optional Personal Voice Replication SpeechEngine.
func NewReplicatedVoiceEngine(vaultDir string, cfg Config, plan CallPlan) *ReplicatedVoiceEngine {
	return &ReplicatedVoiceEngine{
		vaultDir: vaultDir,
		cfg:      cfg,
		plan:     plan,
		events:   make(chan EngineEvent, 64),
	}
}

func (e *ReplicatedVoiceEngine) Start(ctx context.Context) error {
	ref, err := EnsureValidVoiceRef(ctx, e.vaultDir, e.cfg)
	if err != nil {
		return err
	}
	runCtx, cancel := context.WithCancel(ctx)
	e.mu.Lock()
	e.voiceRef = ref
	e.runCancel = cancel
	e.mu.Unlock()

	// Connect to Live STT if GeminiLiveURL or default endpoint is reachable.
	endpoint := strings.TrimSpace(e.cfg.GeminiLiveURL)
	if endpoint == "" {
		endpoint = DefaultGeminiLiveEndpoint
	}
	hdr := http.Header{"x-goog-api-key": []string{strings.TrimSpace(e.cfg.GeminiAPIKey)}}
	conn, _, err := ws.Dial(runCtx, endpoint, hdr, nil)
	if err != nil {
		cancel()
		return fmt.Errorf("connect transcribe live: %w", err)
	}
	setup := map[string]interface{}{
		"setup": map[string]interface{}{
			"model": DefaultTranscribeModel,
		},
	}
	if err := conn.WriteJSON(setup); err != nil {
		_ = conn.Close()
		cancel()
		return err
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		_ = conn.Close()
		cancel()
		return fmt.Errorf("await transcribe setupComplete: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	e.mu.Lock()
	e.sttConn = conn
	e.mu.Unlock()

	go e.sttReadLoop(runCtx, conn)
	return nil
}

func (e *ReplicatedVoiceEngine) PushInboundPCM16k(pcm16k []byte) error {
	if e.closed.Load() || len(pcm16k) == 0 {
		return nil
	}
	e.mu.Lock()
	conn := e.sttConn
	e.mu.Unlock()
	if conn == nil {
		return ws.ErrClosed
	}
	return conn.WriteJSON(map[string]interface{}{
		"realtimeInput": map[string]interface{}{
			"audio": map[string]string{
				"mimeType": "audio/pcm;rate=16000",
				"data":     base64.StdEncoding.EncodeToString(pcm16k),
			},
		},
	})
}

func (e *ReplicatedVoiceEngine) SendToolResponse(callID, name string, response map[string]interface{}, scheduling string) error {
	rawResp, _ := json.Marshal(response)
	return e.triggerTurn(context.Background(), "tool_response", fmt.Sprintf("Tool %s (%s) returned: %s", name, callID, string(rawResp)))
}

func (e *ReplicatedVoiceEngine) DeliverOwnerDirective(text string) error {
	return e.triggerTurn(context.Background(), "owner_directive", text)
}

func (e *ReplicatedVoiceEngine) Events() <-chan EngineEvent { return e.events }

func (e *ReplicatedVoiceEngine) Close() error {
	if e.closed.Swap(true) {
		return nil
	}
	e.mu.Lock()
	if e.turnCancel != nil {
		e.turnCancel()
	}
	if e.runCancel != nil {
		e.runCancel()
	}
	conn := e.sttConn
	e.sttConn = nil
	e.mu.Unlock()
	if conn != nil {
		_ = conn.WriteClose(ws.CloseNormalClosure, "call ended")
		return conn.Close()
	}
	return nil
}

func (e *ReplicatedVoiceEngine) sttReadLoop(ctx context.Context, conn *ws.Conn) {
	for !e.closed.Load() {
		_, raw, err := conn.ReadMessage()
		if err != nil {
			if !e.closed.Load() && ctx.Err() == nil {
				e.emit(EngineEvent{Err: fmt.Errorf("transcribe live read: %w", err)})
			}
			return
		}
		var msg struct {
			ServerContent *struct {
				InputTranscription *struct {
					Text string `json:"text"`
				} `json:"inputTranscription"`
				Interrupted  bool `json:"interrupted"`
				TurnComplete bool `json:"turnComplete"`
			} `json:"serverContent"`
		}
		if json.Unmarshal(raw, &msg) != nil || msg.ServerContent == nil {
			continue
		}
		if msg.ServerContent.Interrupted {
			e.cancelActiveTurn()
			e.emit(EngineEvent{Interrupted: true})
		}
		if msg.ServerContent.InputTranscription != nil && strings.TrimSpace(msg.ServerContent.InputTranscription.Text) != "" {
			txt := msg.ServerContent.InputTranscription.Text
			e.emit(EngineEvent{InputTranscript: txt})
			if msg.ServerContent.TurnComplete {
				go func() {
					_ = e.triggerTurn(ctx, "callee", txt)
				}()
			}
		}
	}
}

func (e *ReplicatedVoiceEngine) cancelActiveTurn() {
	e.mu.Lock()
	if e.turnCancel != nil {
		e.turnCancel()
		e.turnCancel = nil
	}
	e.mu.Unlock()
}

func (e *ReplicatedVoiceEngine) triggerTurn(parentCtx context.Context, source, text string) error {
	e.cancelActiveTurn()
	turnCtx, cancel := context.WithCancel(parentCtx)
	e.mu.Lock()
	e.turnCancel = cancel
	e.history = append(e.history, map[string]interface{}{"role": "user", "content": fmt.Sprintf("[%s]: %s", source, text)})
	if len(e.history) > 24 {
		e.history = e.history[len(e.history)-24:]
	}
	histCopy := append([]map[string]interface{}(nil), e.history...)
	voiceRef := e.voiceRef
	e.mu.Unlock()

	replyText, toolCalls, err := e.runReasoningTurn(turnCtx, histCopy)
	if err != nil {
		if turnCtx.Err() == nil {
			e.emit(EngineEvent{Err: err})
		}
		return err
	}
	if len(toolCalls) > 0 {
		e.emit(EngineEvent{ToolCalls: toolCalls})
	}
	if strings.TrimSpace(replyText) == "" {
		return nil
	}
	e.emit(EngineEvent{OutputTranscript: replyText})
	if err := SynthesizeReplicatedSpeech(turnCtx, e.cfg, voiceRef, replyText, func(pcm24k []byte) {
		e.emit(EngineEvent{Audio24k: pcm24k})
	}); err != nil && turnCtx.Err() == nil {
		return err
	}
	e.emit(EngineEvent{TurnComplete: true})
	return nil
}

func (e *ReplicatedVoiceEngine) runReasoningTurn(ctx context.Context, history []map[string]interface{}) (string, []ToolCall, error) {
	bodyObj := map[string]interface{}{
		"model":              DefaultReasoningModel,
		"system_instruction": BuildSystemInstruction(e.plan),
		"input":              history,
		"tools":              ClosedVoiceToolDeclarations(),
	}
	rawBody, _ := json.Marshal(bodyObj)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, geminiAPIBase(e.cfg)+"/v1beta/interactions", bytes.NewReader(rawBody))
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-goog-api-key", strings.TrimSpace(e.cfg.GeminiAPIKey))
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", nil, fmt.Errorf("reasoning turn HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var parsed struct {
		Outputs []struct {
			Type string                 `json:"type"`
			Text string                 `json:"text"`
			ID   string                 `json:"id"`
			Name string                 `json:"name"`
			Args map[string]interface{} `json:"arguments"`
		} `json:"outputs"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", nil, err
	}
	var textOut strings.Builder
	var calls []ToolCall
	for _, o := range parsed.Outputs {
		if o.Type == "text" && o.Text != "" {
			textOut.WriteString(o.Text)
		} else if o.Type == "function_call" && o.Name != "" {
			calls = append(calls, ToolCall{ID: o.ID, Name: o.Name, Args: o.Args})
		}
	}
	return strings.TrimSpace(textOut.String()), calls, nil
}

func (e *ReplicatedVoiceEngine) emit(ev EngineEvent) {
	select {
	case e.events <- ev:
	default:
	}
}
