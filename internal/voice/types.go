package voice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// CallState models the canonical lifecycle of an outbound voice call across transports.
type CallState string

const (
	StateDialing     CallState = "dialing"
	StateRinging     CallState = "ringing"
	StateConnected   CallState = "connected"
	StateHumanJoined CallState = "human_joined"
	StateEnded       CallState = "ended"
)

// HandoverMode selects how live human voice takes over an active AI call.
type HandoverMode string

const (
	HandoverDesktop HandoverMode = "desktop" // Mac mic/speakers (Continuity) or :4242 WebAudio (Twilio)
	HandoverPhone   HandoverMode = "phone"   // iPhone green-pill (Continuity) or screened Conference <Dial> (Twilio)
)

// DisconnectReason categorizes how a voice call terminated.
type DisconnectReason string

const (
	ReasonCompleted    DisconnectReason = "completed"
	ReasonRemoteHangup DisconnectReason = "remote_hangup"
	ReasonOwnerHangup  DisconnectReason = "owner_hangup"
	ReasonBusy         DisconnectReason = "busy"
	ReasonNoAnswer     DisconnectReason = "no_answer"
	ReasonBudgetLimit  DisconnectReason = "budget_limit"
	ReasonDurationCap  DisconnectReason = "duration_limit"
	ReasonConsentDeny  DisconnectReason = "consent_denied"
	ReasonError        DisconnectReason = "error"
	ReasonHandoverDone DisconnectReason = "handover_detached"
)

// VoiceMode selects the Gemini Live voice mode (studio assistant).
type VoiceMode string

const (
	VoiceModeAssistant VoiceMode = "assistant"
)

// DisclosureMode controls the opening disclosure policy (RFC-0034 v1.1 / VC-8).
type DisclosureMode string

const (
	DisclosureStandard      DisclosureMode = "standard"       // Natural 1-sentence Duplex-style AI + recording opener (default)
	DisclosureRecordingOnly DisclosureMode = "recording_only" // Recording notice only; disclose AI honestly if asked
	DisclosureStrictClip    DisclosureMode = "strict_clip"    // Formal AI + recording notice on every call
)

// NormalizeDisclosureMode validates a disclosure mode string, defaulting empty to standard.
func NormalizeDisclosureMode(raw string) (DisclosureMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(DisclosureStandard):
		return DisclosureStandard, nil
	case string(DisclosureRecordingOnly):
		return DisclosureRecordingOnly, nil
	case string(DisclosureStrictClip):
		return DisclosureStrictClip, nil
	default:
		return "", fmt.Errorf("unsupported disclosure mode %q (expected standard, recording_only, or strict_clip)", raw)
	}
}

// Default per-call safety ceilings locked by RFC-0034 §9.
const (
	DefaultMaxDurationSecs = 1800 // 30 minutes
	DefaultMaxCostUSD      = 1.00 // $1.00
	DefaultProposalWindow  = 30 * time.Minute
	DefaultTransportName   = "macos-continuity"
	DefaultAssistantVoice  = "Aoede"
	DefaultTwilioBindAddr  = "127.0.0.1:4243"
)

// TransportCapabilities advertises transport features to approval cards and supervisor UI.
type TransportCapabilities struct {
	ExclusiveHostAudio      bool    `json:"exclusiveHostAudio"`
	CallerIDLabel           string  `json:"callerIdLabel"`
	SupportsDesktopTakeover bool    `json:"supportsDesktopTakeover"`
	SupportsPhoneTakeover   bool    `json:"supportsPhoneTakeover"`
	EstRatePerMinUSD        float64 `json:"estRatePerMinUsd,omitempty"`
}

// DialRequest carries validated call parameters down to a CallTransport driver.
type DialRequest struct {
	CallID          string
	DestinationE164 string
	CalleeName      string
	MonitorAudio    bool
	MaxDurationSecs int
}

// TransportEvent communicates state changes, DTMF, and takeover signals upward from any CallTransport.
type TransportEvent struct {
	State        CallState        `json:"state,omitempty"`
	Reason       DisconnectReason `json:"reason,omitempty"`
	InboundDigit string           `json:"inboundDigit,omitempty"`
	HandoverVia  HandoverMode     `json:"handoverVia,omitempty"`
	Detail       string           `json:"detail,omitempty"`
	Err          error            `json:"-"`
}

// CallTransport is the modular driver interface isolating Mac Continuity, Twilio, and mock backends.
type CallTransport interface {
	Name() string
	Capabilities() TransportCapabilities
	Preflight(ctx context.Context) error
	Dial(ctx context.Context, req DialRequest) (TransportSession, error)
}

// TransportSession represents a single live full-duplex audio + control session on a CallTransport.
// Canonical audio contract: ReadAudio returns 16kHz s16le mono PCM; WriteAudio consumes 24kHz s16le mono PCM.
type TransportSession interface {
	ReadAudio(p []byte) (n int, err error)
	WriteAudio(pcm24k []byte) error
	ClearOutput() error
	SetMonitorAudio(enabled bool) error
	Handover(ctx context.Context, mode HandoverMode) error
	SendDTMF(ctx context.Context, digits string) error
	Events() <-chan TransportEvent
	Hangup(ctx context.Context, reason DisconnectReason) error
	Close() error
}

// CallBrief captures structured pre-call preparation fields so the AI only discloses
// approved facts and respects explicit decision bounds.
type CallBrief struct {
	Objective        string   `json:"objective,omitempty"`
	SuccessCriteria  string   `json:"successCriteria,omitempty"`
	AllowedFacts     []string `json:"allowedFacts,omitempty"`
	Forbidden        []string `json:"forbidden,omitempty"`
	DecisionBounds   string   `json:"decisionBounds,omitempty"`
	VoicemailScript  string   `json:"voicemailScript,omitempty"`
	AskOwnerTriggers []string `json:"askOwnerTriggers,omitempty"`
}

// CallOutcome holds kernel-validated, taint-free typed results reported by end_call.
type CallOutcome struct {
	Outcome          string  `json:"outcome,omitempty"` // completed, scheduled, quote_received, voicemail, no_answer, refused, needs_owner
	AppointmentAt    string  `json:"appointmentAt,omitempty"`
	PriceUSD         float64 `json:"priceUsd,omitempty"`
	ConfirmationCode string  `json:"confirmationCode,omitempty"`
	FollowUp         bool    `json:"followUp,omitempty"`
}

// CallMetadata stores quarantined free-text notes & summary inside private/voice/transcripts/<id>.meta.json (0600).
type CallMetadata struct {
	CallID    string   `json:"callId"`
	Summary   string   `json:"summary,omitempty"`
	Notes     []string `json:"notes,omitempty"`
	UpdatedAt string   `json:"updatedAt"`
}

// CallPlan is the immutable, SHA-256-pinned execution plan piped over /dev/fd/3 on `hq approve`.
type CallPlan struct {
	SchemaVersion    int            `json:"schemaVersion"`
	CallID           string         `json:"callId"`
	DestinationE164  string         `json:"destinationE164"`
	CalleeName       string         `json:"calleeName"`
	CalleeCategory   string         `json:"calleeCategory,omitempty"` // "", "business", "bank", "gov", "personal"
	Goal             string         `json:"goal"`
	Brief            *CallBrief     `json:"brief,omitempty"`
	Transport        string         `json:"transport"`
	VoiceMode        VoiceMode      `json:"voiceMode"`
	VoiceName        string         `json:"voiceName,omitempty"`
	DisclosureMode   DisclosureMode `json:"disclosureMode,omitempty"`
	MaxDurationSecs  int            `json:"maxDurationSecs"`
	MaxCostUSD       float64        `json:"maxCostUsd"`
	MonitorAudio     bool           `json:"monitorAudio"`
	AllowOffHours    bool           `json:"allowOffHours,omitempty"`
	CalleeTimezone   string         `json:"calleeTimezone,omitempty"`
	OwnerDisplayName string         `json:"ownerDisplayName,omitempty"`
	ConversationID   string         `json:"conversationId,omitempty"`
	CreatedAt        string         `json:"createdAt"`
	NotAfter         string         `json:"notAfter"`
}

// TwilioConfig holds Twilio Media Streams credentials inside <vault>/private/voice/config.json (0600).
type TwilioConfig struct {
	AccountSID       string  `json:"accountSid,omitempty"`
	AuthToken        string  `json:"authToken,omitempty"`
	FromNumberE164   string  `json:"fromNumberE164,omitempty"`
	OwnerPhoneE164   string  `json:"ownerPhoneE164,omitempty"`
	PublicBaseURL    string  `json:"publicBaseUrl,omitempty"` // e.g. https://voice.example.com
	IngressBindAddr  string  `json:"ingressBindAddr,omitempty"`
	EstRatePerMinUSD float64 `json:"estRatePerMinUsd,omitempty"`
	APIBaseURL       string  `json:"apiBaseUrl,omitempty"` // override for tests
}

// Config is persisted in <vault>/private/voice/config.json (0600, LLM-invisible).
type Config struct {
	SchemaVersion       int            `json:"schemaVersion"`
	DefaultTransport    string         `json:"defaultTransport"`
	GeminiAPIKey        string         `json:"geminiApiKey,omitempty"`
	GeminiLiveURL       string         `json:"geminiLiveUrl,omitempty"`
	GeminiAPIBaseURL    string         `json:"geminiApiBaseUrl,omitempty"`
	DefaultVoiceMode    VoiceMode      `json:"defaultVoiceMode,omitempty"`
	AssistantVoiceName  string         `json:"assistantVoiceName,omitempty"`
	DisclosureMode      DisclosureMode `json:"disclosureMode,omitempty"`
	OwnerDisplayName    string         `json:"ownerDisplayName,omitempty"`
	MonitorAudioDefault bool           `json:"monitorAudioDefault"`
	MaxDurationSecs     int            `json:"maxDurationSecs"`
	MaxCostUSD          float64        `json:"maxCostUsd"`
	Twilio              TwilioConfig   `json:"twilio,omitempty"`
}

// PendingOwnerPrompt tracks a live Tier-1 ask_owner escalation waiting on owner input.
type PendingOwnerPrompt struct {
	ToolCallID string   `json:"toolCallId"`
	Question   string   `json:"question"`
	Options    []string `json:"options,omitempty"`
	CreatedAt  string   `json:"createdAt"`
}

// CallRecord is persisted in <vault>/memory/calls.json under store.RankCalls = 38.
type CallRecord struct {
	CallID           string              `json:"callId"`
	DestinationE164  string              `json:"destinationE164"`
	CalleeName       string              `json:"calleeName"`
	Goal             string              `json:"goal"`
	Transport        string              `json:"transport"`
	VoiceMode        VoiceMode           `json:"voiceMode"`
	State            CallState           `json:"state"`
	Reason           DisconnectReason    `json:"reason,omitempty"`
	HandoverVia      HandoverMode        `json:"handoverVia,omitempty"`
	MonitorAudio     bool                `json:"monitorAudio"`
	WorkerPID        int                 `json:"workerPid"`
	ControlSock      string              `json:"controlSock,omitempty"`
	StartedAt        string              `json:"startedAt"`
	UpdatedAt        string              `json:"updatedAt"`
	EndedAt          string              `json:"endedAt,omitempty"`
	HeartbeatAt      string              `json:"heartbeatAt,omitempty"`
	DurationSecs     int                 `json:"durationSecs"`
	EstimatedCostUSD float64             `json:"estimatedCostUsd"`
	Outcome          *CallOutcome        `json:"outcome,omitempty"`
	PendingPrompt    *PendingOwnerPrompt `json:"pendingPrompt,omitempty"`
	ConversationID   string              `json:"conversationId,omitempty"`
}

// CallLedger is the root JSON schema of <vault>/memory/calls.json.
type CallLedger struct {
	SchemaVersion int          `json:"schemaVersion"`
	Calls         []CallRecord `json:"calls"`
	UpdatedAt     string       `json:"updatedAt"`
}

// TranscriptEntry is a single scrubbed turn written to <vault>/private/voice/transcripts/<id>.jsonl.
type TranscriptEntry struct {
	Timestamp string `json:"timestamp"`
	Speaker   string `json:"speaker"` // "callee", "assistant", "system", "owner_steer"
	Text      string `json:"text"`
}

// MicRestoreRecord snapshots the pre-call macOS default input device for crash recovery (VC-6).
type MicRestoreRecord struct {
	PrevInputUID string `json:"prevInputUid"`
	WorkerPID    int    `json:"workerPid"`
	CallID       string `json:"callId"`
	SavedAt      string `json:"savedAt"`
}

// Vault path helpers (private voice dir is 0700, files 0600).
func VoicePrivateDir(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "voice")
}

func ConfigPath(vaultDir string) string {
	return filepath.Join(VoicePrivateDir(vaultDir), "config.json")
}

func RunDir(vaultDir string) string {
	return filepath.Join(VoicePrivateDir(vaultDir), "run")
}

func ControlSocketPath(vaultDir, callID string) string {
	return boundedUnixSocketPath(vaultDir, callID+".sock")
}

func ControlTokenPath(vaultDir, callID string) string {
	return filepath.Join(RunDir(vaultDir), callID+".token")
}

func WorkerAuthPath(vaultDir, callID string) string {
	return filepath.Join(RunDir(vaultDir), callID+".wauth")
}

func HelperSocketPath(vaultDir, callID string) string {
	return boundedUnixSocketPath(vaultDir, callID+"-h.sock")
}

func TwilioSocketPath(vaultDir, callID string) string {
	return boundedUnixSocketPath(vaultDir, callID+"-tw.sock")
}

// boundedUnixSocketPath stays strictly under macOS's 104-byte sockaddr_un.sun_path ceiling
// by falling back to a per-UID 0700 hashed directory in os.TempDir() when vaultDir is long.
func boundedUnixSocketPath(vaultDir, fileName string) string {
	cand := filepath.Join(RunDir(vaultDir), fileName)
	if len(cand) <= 96 {
		return cand
	}
	sum := sha256.Sum256([]byte(filepath.Clean(vaultDir)))
	shortDir := filepath.Join("/tmp", fmt.Sprintf("hqv-%d-%s", os.Getuid(), hex.EncodeToString(sum[:6])))
	return filepath.Join(shortDir, fileName)
}

func MicRestorePath(vaultDir string) string {
	return filepath.Join(RunDir(vaultDir), "mic_restore.json")
}

func TranscriptPath(vaultDir, callID string) string {
	return filepath.Join(VoicePrivateDir(vaultDir), "transcripts", callID+".jsonl")
}

func CallMetaPath(vaultDir, callID string) string {
	return filepath.Join(VoicePrivateDir(vaultDir), "transcripts", callID+".meta.json")
}

func CallsLedgerPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "calls.json")
}

func callsLockPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", ".calls.lock")
}

// DefaultConfig returns sensible RFC-0034 defaults.
func DefaultConfig() Config {
	return Config{
		SchemaVersion:       1,
		DefaultTransport:    DefaultTransportName,
		DefaultVoiceMode:    VoiceModeAssistant,
		AssistantVoiceName:  DefaultAssistantVoice,
		DisclosureMode:      DisclosureStandard,
		MonitorAudioDefault: false,
		MaxDurationSecs:     DefaultMaxDurationSecs,
		MaxCostUSD:          DefaultMaxCostUSD,
		Twilio: TwilioConfig{
			IngressBindAddr:  DefaultTwilioBindAddr,
			EstRatePerMinUSD: 0.014,
		},
	}
}

// LoadConfig reads <vault>/private/voice/config.json, returning DefaultConfig when absent.
func LoadConfig(vaultDir string) (Config, error) {
	cfg := DefaultConfig()
	p := ConfigPath(vaultDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return cfg, nil
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return cfg, fmt.Errorf("parse voice config %s: %w", p, err)
	}
	if strings.TrimSpace(cfg.DefaultTransport) == "" {
		cfg.DefaultTransport = DefaultTransportName
	}
	if cfg.DefaultVoiceMode == "" {
		cfg.DefaultVoiceMode = VoiceModeAssistant
	}
	if strings.TrimSpace(cfg.AssistantVoiceName) == "" {
		cfg.AssistantVoiceName = DefaultAssistantVoice
	}
	if dm, dErr := NormalizeDisclosureMode(string(cfg.DisclosureMode)); dErr == nil {
		cfg.DisclosureMode = dm
	} else {
		cfg.DisclosureMode = DisclosureStandard
	}
	// Allow <vault>/config.yaml `voice.disclosure` to override when set.
	if vaultDir != "" {
		if rawYAML, yErr := os.ReadFile(filepath.Join(vaultDir, "config.yaml")); yErr == nil {
			yamlmini.ScanSection(string(rawYAML), "voice", func(_ int, clean string) {
				if k, v, ok := yamlmini.SplitKV(clean); ok && k == "disclosure" {
					if dm, dErr := NormalizeDisclosureMode(yamlmini.UnquoteScalar(v)); dErr == nil {
						cfg.DisclosureMode = dm
					}
				}
			})
		}
	}
	if cfg.MaxDurationSecs <= 0 {
		cfg.MaxDurationSecs = DefaultMaxDurationSecs
	}
	if cfg.MaxCostUSD <= 0 {
		cfg.MaxCostUSD = DefaultMaxCostUSD
	}
	if strings.TrimSpace(cfg.Twilio.IngressBindAddr) == "" {
		cfg.Twilio.IngressBindAddr = DefaultTwilioBindAddr
	}
	if cfg.Twilio.EstRatePerMinUSD <= 0 {
		cfg.Twilio.EstRatePerMinUSD = 0.014
	}
	return cfg, nil
}

// SaveConfig atomically writes <vault>/private/voice/config.json with 0600 permissions.
func SaveConfig(vaultDir string, cfg Config) error {
	if cfg.SchemaVersion <= 0 {
		cfg.SchemaVersion = 1
	}
	if err := os.MkdirAll(VoicePrivateDir(vaultDir), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(ConfigPath(vaultDir), append(data, '\n'), 0o600)
}

// SetDefaultTransport swaps the default CallTransport in config.json (1-command modular swap).
func SetDefaultTransport(vaultDir, transportName string) (Config, error) {
	name := strings.ToLower(strings.TrimSpace(transportName))
	switch name {
	case "macos-continuity", "twilio-media-streams", "loopback-mock":
	default:
		return Config{}, fmt.Errorf("unsupported transport %q (expected macos-continuity, twilio-media-streams, or loopback-mock)", transportName)
	}
	cfg, err := LoadConfig(vaultDir)
	if err != nil {
		return Config{}, err
	}
	cfg.DefaultTransport = name
	if err := SaveConfig(vaultDir, cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// ReadCallMetadata loads quarantined free-text notes & summary for callID.
func ReadCallMetadata(vaultDir, callID string) (CallMetadata, error) {
	meta := CallMetadata{CallID: callID}
	raw, err := os.ReadFile(CallMetaPath(vaultDir, callID))
	if err != nil {
		if os.IsNotExist(err) {
			return meta, nil
		}
		return meta, err
	}
	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, err
	}
	if meta.CallID == "" {
		meta.CallID = callID
	}
	return meta, nil
}

// AppendCallNote appends a scrubbed note to private/voice/transcripts/<id>.meta.json (0600).
func AppendCallNote(vaultDir, callID, targetPhoneE164, note string) error {
	scrubbed := ScrubTranscript(vaultDir, note, targetPhoneE164)
	if strings.TrimSpace(scrubbed) == "" {
		return nil
	}
	meta, err := ReadCallMetadata(vaultDir, callID)
	if err != nil {
		return err
	}
	if len(meta.Notes) < 50 {
		meta.Notes = append(meta.Notes, scrubbed)
	}
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return saveCallMetadata(vaultDir, meta)
}

// SaveCallSummary persists a scrubbed quarantined summary into private/voice/transcripts/<id>.meta.json (0600).
func SaveCallSummary(vaultDir, callID, targetPhoneE164, summary string) error {
	scrubbed := ScrubTranscript(vaultDir, summary, targetPhoneE164)
	if strings.TrimSpace(scrubbed) == "" {
		return nil
	}
	meta, err := ReadCallMetadata(vaultDir, callID)
	if err != nil {
		return err
	}
	meta.Summary = scrubbed
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return saveCallMetadata(vaultDir, meta)
}

func saveCallMetadata(vaultDir string, meta CallMetadata) error {
	p := CallMetaPath(vaultDir, meta.CallID)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(p, append(data, '\n'), 0o600)
}

// UpsertCallRecord inserts or updates a CallRecord in <vault>/memory/calls.json under store.RankCalls = 38.
func UpsertCallRecord(ctx context.Context, vaultDir string, rec CallRecord) error {
	return store.With(ctx, store.RankCalls, callsLockPath(vaultDir), func(context.Context) error {
		ledger, err := readCallsLedgerUnlocked(vaultDir)
		if err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		if rec.UpdatedAt == "" {
			rec.UpdatedAt = now
		}
		if rec.StartedAt == "" {
			rec.StartedAt = now
		}
		found := false
		for i := range ledger.Calls {
			if ledger.Calls[i].CallID == rec.CallID {
				ledger.Calls[i] = rec
				found = true
				break
			}
		}
		if !found {
			ledger.Calls = append(ledger.Calls, rec)
		}
		// Retain latest 100 calls to keep ledger bounded.
		if len(ledger.Calls) > 100 {
			ledger.Calls = ledger.Calls[len(ledger.Calls)-100:]
		}
		ledger.UpdatedAt = now
		return writeCallsLedgerUnlocked(vaultDir, ledger)
	})
}

// UpdateCallRecord mutates an existing CallRecord atomically under store.RankCalls = 38.
func UpdateCallRecord(ctx context.Context, vaultDir, callID string, fn func(*CallRecord)) (CallRecord, error) {
	var updated CallRecord
	err := store.With(ctx, store.RankCalls, callsLockPath(vaultDir), func(context.Context) error {
		ledger, err := readCallsLedgerUnlocked(vaultDir)
		if err != nil {
			return err
		}
		idx := -1
		for i := range ledger.Calls {
			if ledger.Calls[i].CallID == callID {
				idx = i
				break
			}
		}
		if idx < 0 {
			return fmt.Errorf("call %q not found", callID)
		}
		fn(&ledger.Calls[idx])
		ledger.Calls[idx].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		updated = ledger.Calls[idx]
		ledger.UpdatedAt = updated.UpdatedAt
		return writeCallsLedgerUnlocked(vaultDir, ledger)
	})
	return updated, err
}

// ListCallRecords returns all calls in <vault>/memory/calls.json newest-first.
func ListCallRecords(vaultDir string) ([]CallRecord, error) {
	ledger, err := readCallsLedgerUnlocked(vaultDir)
	if err != nil {
		return nil, err
	}
	out := append([]CallRecord(nil), ledger.Calls...)
	sort.Slice(out, func(i, j int) bool {
		return out[i].StartedAt > out[j].StartedAt
	})
	return out, nil
}

// GetCallRecord returns a single call record by ID (or latest active call when callID is empty).
func GetCallRecord(vaultDir, callID string) (CallRecord, error) {
	list, err := ListCallRecords(vaultDir)
	if err != nil {
		return CallRecord{}, err
	}
	callID = strings.TrimSpace(callID)
	if callID == "" {
		for _, c := range list {
			if c.State != StateEnded {
				return c, nil
			}
		}
		if len(list) > 0 {
			return list[0], nil
		}
		return CallRecord{}, errors.New("no calls recorded")
	}
	for _, c := range list {
		if c.CallID == callID {
			return c, nil
		}
	}
	return CallRecord{}, fmt.Errorf("call %q not found", callID)
}

// ReapOrphanCalls marks calls whose worker PID died without reaching StateEnded as ended
// and cleans up stale Unix sockets (called by hq daemon and hq call doctor --repair).
func ReapOrphanCalls(ctx context.Context, vaultDir string) (int, error) {
	reaped := 0
	err := store.With(ctx, store.RankCalls, callsLockPath(vaultDir), func(context.Context) error {
		ledger, err := readCallsLedgerUnlocked(vaultDir)
		if err != nil {
			return err
		}
		now := time.Now().UTC().Format(time.RFC3339)
		changed := false
		for i := range ledger.Calls {
			c := &ledger.Calls[i]
			if c.State == StateEnded {
				continue
			}
			if c.WorkerPID > 0 && !pidAlive(c.WorkerPID) {
				c.State = StateEnded
				c.Reason = ReasonError
				c.EndedAt = now
				c.UpdatedAt = now
				if c.ControlSock != "" {
					_ = os.Remove(c.ControlSock)
				}
				_ = os.Remove(ControlTokenPath(vaultDir, c.CallID))
				_ = os.Remove(WorkerAuthPath(vaultDir, c.CallID))
				_ = os.Remove(HelperSocketPath(vaultDir, c.CallID))
				_ = os.Remove(TwilioSocketPath(vaultDir, c.CallID))
				changed = true
				reaped++
			}
		}
		if changed {
			ledger.UpdatedAt = now
			return writeCallsLedgerUnlocked(vaultDir, ledger)
		}
		return nil
	})
	return reaped, err
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}

func readCallsLedgerUnlocked(vaultDir string) (CallLedger, error) {
	ledger := CallLedger{SchemaVersion: 1}
	p := CallsLedgerPath(vaultDir)
	raw, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return ledger, nil
		}
		return ledger, err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return ledger, nil
	}
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return ledger, fmt.Errorf("parse calls ledger %s: %w", p, err)
	}
	return ledger, nil
}

func writeCallsLedgerUnlocked(vaultDir string, ledger CallLedger) error {
	if ledger.SchemaVersion <= 0 {
		ledger.SchemaVersion = 1
	}
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(CallsLedgerPath(vaultDir), append(data, '\n'), 0o600)
}

// AppendTranscriptEntry scrubs and appends a single transcript line to 0600 JSONL storage.
func AppendTranscriptEntry(vaultDir, callID, targetPhoneE164, speaker, text string) error {
	scrubbed := ScrubTranscript(vaultDir, text, targetPhoneE164)
	if strings.TrimSpace(scrubbed) == "" {
		return nil
	}
	tPath := TranscriptPath(vaultDir, callID)
	if err := os.MkdirAll(filepath.Dir(tPath), 0o700); err != nil {
		return err
	}
	ent := TranscriptEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339),
		Speaker:   speaker,
		Text:      scrubbed,
	}
	line, err := json.Marshal(ent)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(tPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(line, '\n'))
	return err
}

// ReadTranscriptEntries loads scrubbed transcript lines for callID.
func ReadTranscriptEntries(vaultDir, callID string) ([]TranscriptEntry, error) {
	raw, err := os.ReadFile(TranscriptPath(vaultDir, callID))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []TranscriptEntry
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ent TranscriptEntry
		if json.Unmarshal([]byte(line), &ent) == nil {
			out = append(out, ent)
		}
	}
	return out, nil
}

// =========================================================================
// Canonical Destination, Timezone & Anti-Spoofing Firewall (VC-8 & VC-11)
// =========================================================================

var (
	reE164Strict  = regexp.MustCompile(`^\+[1-9]\d{6,14}$`)
	reValidCallID = regexp.MustCompile(`^call-[a-z0-9][a-z0-9\-]{2,48}$`)
)

// High-risk NANP premium/international Caribbean/Pacific area codes frequently abused in toll fraud.
var blockedNANPAreaCodes = map[string]bool{
	"900": true, "976": true,
	"242": true, "246": true, "264": true, "268": true, "284": true,
	"345": true, "441": true, "473": true, "649": true, "664": true,
	"721": true, "758": true, "767": true, "784": true, "809": true,
	"829": true, "849": true, "868": true, "869": true, "876": true,
}

var blockedShortCodes = map[string]bool{
	"911": true, "933": true, "112": true, "999": true, "988": true, "000": true, "110": true, "119": true,
	"211": true, "311": true, "411": true, "511": true, "611": true, "711": true, "811": true,
}

// NormalizeDestinationE164 strips postdial/pause suffixes and formatting, enforcing strict E.164 (VC-8).
func NormalizeDestinationE164(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("destination phone number is required")
	}
	// Strip post-dial strings (;ext=, ,1234, p, w, #) before validation so bypasses like 911;ext=1 fail closed.
	if idx := strings.IndexAny(s, ";,pwPW#*"); idx >= 0 {
		s = s[:idx]
	}
	hasPlus := strings.HasPrefix(s, "+")
	var digits strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits.WriteRune(r)
		} else if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			return "", fmt.Errorf("vanity letters are not permitted in destination %q; pass numeric E.164", raw)
		}
	}
	d := digits.String()
	if blockedShortCodes[d] {
		return "", fmt.Errorf("destination %q is blocked by emergency/N11 safety firewall (VC-8)", raw)
	}
	if !hasPlus {
		if len(d) == 10 {
			d = "1" + d
		} else if len(d) == 11 && strings.HasPrefix(d, "1") {
			// ok
		} else {
			return "", fmt.Errorf("destination %q must be strict E.164 (e.g. +18005550199)", raw)
		}
	}
	e164 := "+" + d
	if !reE164Strict.MatchString(e164) {
		return "", fmt.Errorf("destination %q is not a valid E.164 phone number", raw)
	}
	if err := checkBlockedE164(e164); err != nil {
		return "", err
	}
	return e164, nil
}

func checkBlockedE164(e164 string) error {
	digits := strings.TrimPrefix(e164, "+")
	if blockedShortCodes[digits] {
		return fmt.Errorf("destination %s is blocked by emergency/N11 safety firewall (VC-8)", e164)
	}
	if strings.HasPrefix(digits, "1") && len(digits) == 11 {
		area := digits[1:4]
		if blockedShortCodes[area] {
			return fmt.Errorf("destination %s uses blocked emergency/N11 area code %s (VC-8)", e164, area)
		}
		if blockedNANPAreaCodes[area] {
			return fmt.Errorf("destination %s uses blocked premium/high-risk area code %s (VC-8)", e164, area)
		}
		exchange := digits[4:7]
		if exchange == "976" {
			return fmt.Errorf("destination %s uses blocked premium 976 exchange (VC-8)", e164)
		}
	}
	return nil
}

// ValidateCallID validates a canonical call identifier.
func ValidateCallID(id string) error {
	if !reValidCallID.MatchString(strings.TrimSpace(id)) {
		return fmt.Errorf("invalid call id %q", id)
	}
	return nil
}

// NewCallID creates a unique canonical call identifier.
func NewCallID() string {
	return fmt.Sprintf("call-%d-%s", time.Now().Unix(), store.RandomHex(4))
}

// ValidateCallPlan enforces VC-8 (destination, hours, freshness) and VC-11 (anti-spoofing guard).
func ValidateCallPlan(plan CallPlan, now time.Time) error {
	if err := ValidateCallID(plan.CallID); err != nil {
		return err
	}
	norm, err := NormalizeDestinationE164(plan.DestinationE164)
	if err != nil {
		return err
	}
	if norm != plan.DestinationE164 {
		return fmt.Errorf("destination %q is not canonical E.164 (%s)", plan.DestinationE164, norm)
	}
	if strings.TrimSpace(plan.CalleeName) == "" {
		return errors.New("callee name is required")
	}
	if strings.TrimSpace(plan.Goal) == "" {
		return errors.New("call goal is required")
	}
	if plan.MaxDurationSecs <= 0 || plan.MaxDurationSecs > 7200 {
		return fmt.Errorf("maxDurationSecs %d out of range (1..7200)", plan.MaxDurationSecs)
	}
	if plan.MaxCostUSD <= 0 || plan.MaxCostUSD > 25.0 {
		return fmt.Errorf("maxCostUsd %.2f out of range (0.01..25.00)", plan.MaxCostUSD)
	}
	switch plan.VoiceMode {
	case "", VoiceModeAssistant:
	default:
		return fmt.Errorf("unsupported voice mode %q (only studio 'assistant' mode is supported)", plan.VoiceMode)
	}
	if _, err := NormalizeDisclosureMode(string(plan.DisclosureMode)); err != nil {
		return err
	}
	if now.IsZero() {
		now = time.Now()
	}
	if strings.TrimSpace(plan.NotAfter) != "" {
		exp, err := time.Parse(time.RFC3339, plan.NotAfter)
		if err != nil {
			return fmt.Errorf("invalid call plan notAfter %q: %w", plan.NotAfter, err)
		}
		if now.After(exp) {
			return fmt.Errorf("call plan expired at %s (VC-8 stale approval protection); re-stage with `hq call propose`", plan.NotAfter)
		}
	}
	if !plan.AllowOffHours {
		loc := time.Local
		if tz := strings.TrimSpace(plan.CalleeTimezone); tz != "" {
			if loaded, lErr := time.LoadLocation(tz); lErr == nil {
				loc = loaded
			}
		}
		hr := now.In(loc).Hour()
		if hr < 8 || hr >= 20 {
			return fmt.Errorf("outbound calls outside 08:00-20:00 callee local time (%s %02d:00) require explicit --allow-off-hours (VC-8)", loc.String(), hr)
		}
	}
	return nil
}

// MandatoryOpeningDisclosure builds the opening disclosure according to plan.DisclosureMode (VC-8).
// Default ("standard") uses a short, natural Duplex-style AI + recording opener on the first human turn.
func MandatoryOpeningDisclosure(plan CallPlan) string {
	owner := strings.TrimSpace(plan.OwnerDisplayName)
	if owner == "" {
		owner = "the caller"
	}
	mode, err := NormalizeDisclosureMode(string(plan.DisclosureMode))
	if err != nil {
		mode = DisclosureStandard
	}
	switch mode {
	case DisclosureRecordingOnly:
		return fmt.Sprintf("Hi, I'm calling for %s — quick heads-up this call is recorded.", owner)
	case DisclosureStrictClip:
		return fmt.Sprintf("Hello, this is an automated AI assistant calling on behalf of %s. This call is being recorded and transcribed.", owner)
	default:
		return fmt.Sprintf("Hi, I'm an AI assistant calling for %s — quick heads-up this call is recorded.", owner)
	}
}
