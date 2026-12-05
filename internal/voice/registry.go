package voice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// Registry manages pluggable CallTransport drivers by name.
type Registry struct {
	mu      sync.RWMutex
	drivers map[string]CallTransport
}

// NewRegistry returns a Registry populated with built-in transports for vaultDir and cfg.
func NewRegistry(vaultDir string, cfg Config) *Registry {
	r := &Registry{drivers: make(map[string]CallTransport)}
	r.Register(NewContinuityTransport(vaultDir))
	r.Register(NewTwilioTransport(vaultDir, cfg))
	r.Register(NewLoopbackTransport())
	return r
}

// Register adds or replaces a transport driver by its Name().
func (r *Registry) Register(t CallTransport) {
	if t == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.drivers[strings.ToLower(strings.TrimSpace(t.Name()))] = t
}

// Get retrieves a CallTransport driver by name.
func (r *Registry) Get(name string) (CallTransport, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	key := strings.ToLower(strings.TrimSpace(name))
	t, ok := r.drivers[key]
	if !ok {
		return nil, fmt.Errorf("unknown call transport %q (available: %s)", name, strings.Join(r.listLocked(), ", "))
	}
	return t, nil
}

// List returns sorted registered transport names.
func (r *Registry) List() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listLocked()
}

func (r *Registry) listLocked() []string {
	names := make([]string, 0, len(r.drivers))
	for k := range r.drivers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

// =========================================================================
// LoopbackMockTransport: Deterministic Transport for Phase 2A/2D CI & Tests
// =========================================================================

// LoopbackTransport implements CallTransport entirely in memory for CI & E2E testing.
type LoopbackTransport struct {
	mu          sync.Mutex
	lastSession *LoopbackSession
	preflightFn func(context.Context) error
}

// NewLoopbackTransport constructs an in-memory CallTransport.
func NewLoopbackTransport() *LoopbackTransport {
	return &LoopbackTransport{}
}

func (t *LoopbackTransport) Name() string { return "loopback-mock" }

func (t *LoopbackTransport) Capabilities() TransportCapabilities {
	return TransportCapabilities{
		ExclusiveHostAudio:      false,
		CallerIDLabel:           "Loopback Mock (+10000000000)",
		SupportsDesktopTakeover: true,
		SupportsPhoneTakeover:   true,
	}
}

func (t *LoopbackTransport) Preflight(ctx context.Context) error {
	if t.preflightFn != nil {
		return t.preflightFn(ctx)
	}
	return nil
}

func (t *LoopbackTransport) Dial(ctx context.Context, req DialRequest) (TransportSession, error) {
	rxR, rxW := io.Pipe()
	s := &LoopbackSession{
		Req:          req,
		rxR:          rxR,
		rxW:          rxW,
		events:       make(chan TransportEvent, 32),
		monitorAudio: req.MonitorAudio,
	}
	t.mu.Lock()
	t.lastSession = s
	t.mu.Unlock()
	s.events <- TransportEvent{State: StateRinging}
	s.events <- TransportEvent{State: StateConnected}
	return s, nil
}

// LastSession returns the most recently dialed LoopbackSession (for deterministic test inspection).
func (t *LoopbackTransport) LastSession() *LoopbackSession {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastSession
}

// LoopbackSession is an in-memory TransportSession tracking TX epochs, clears, DTMF, and handovers.
type LoopbackSession struct {
	Req DialRequest

	rxR *io.PipeReader
	rxW *io.PipeWriter

	mu           sync.Mutex
	txBuffer     []byte
	txWrittenAll []byte
	dtmfSent     []string
	monitorAudio bool
	handoverMode HandoverMode
	hangupCalled bool
	hangupReason DisconnectReason
	closed       bool
	txEpoch      atomic.Uint32
	clearCount   atomic.Int32
	events       chan TransportEvent
}

// InjectRX pushes simulated callee 16kHz s16le PCM into ReadAudio.
func (s *LoopbackSession) InjectRX(pcm16k []byte) error {
	_, err := s.rxW.Write(pcm16k)
	return err
}

// EmitEvent pushes a synthetic TransportEvent.
func (s *LoopbackSession) EmitEvent(ev TransportEvent) {
	select {
	case s.events <- ev:
	default:
	}
}

func (s *LoopbackSession) ReadAudio(p []byte) (int, error) {
	return s.rxR.Read(p)
}

func (s *LoopbackSession) WriteAudio(pcm24k []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return io.ErrClosedPipe
	}
	s.txBuffer = append(s.txBuffer, pcm24k...)
	s.txWrittenAll = append(s.txWrittenAll, pcm24k...)
	return nil
}

func (s *LoopbackSession) ClearOutput() error {
	s.txEpoch.Add(1)
	s.clearCount.Add(1)
	s.mu.Lock()
	s.txBuffer = nil
	s.mu.Unlock()
	return nil
}

func (s *LoopbackSession) SetMonitorAudio(enabled bool) error {
	s.mu.Lock()
	s.monitorAudio = enabled
	s.mu.Unlock()
	return nil
}

func (s *LoopbackSession) Handover(ctx context.Context, mode HandoverMode) error {
	if mode != HandoverDesktop && mode != HandoverPhone {
		return fmt.Errorf("invalid handover mode %q", mode)
	}
	s.mu.Lock()
	s.handoverMode = mode
	s.mu.Unlock()
	s.EmitEvent(TransportEvent{State: StateHumanJoined, HandoverVia: mode})
	return nil
}

func (s *LoopbackSession) SendDTMF(ctx context.Context, digits string) error {
	valid, err := ValidateDTMFDigits(digits)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.dtmfSent = append(s.dtmfSent, valid)
	s.mu.Unlock()
	return nil
}

func (s *LoopbackSession) Events() <-chan TransportEvent {
	return s.events
}

func (s *LoopbackSession) Hangup(ctx context.Context, reason DisconnectReason) error {
	s.mu.Lock()
	if s.handoverMode != "" {
		s.mu.Unlock()
		return errors.New("hangup forbidden after human handover (VC-9)")
	}
	s.hangupCalled = true
	s.hangupReason = reason
	s.mu.Unlock()
	s.EmitEvent(TransportEvent{State: StateEnded, Reason: reason})
	return nil
}

func (s *LoopbackSession) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.rxW.Close()
	_ = s.rxR.Close()
	return nil
}

// Snapshot returns observable state for deterministic assertions.
func (s *LoopbackSession) Snapshot() (txBuffered int, txTotal int, clears int32, dtmf []string, monitor bool, handover HandoverMode, hangup bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.txBuffer), len(s.txWrittenAll), s.clearCount.Load(), append([]string(nil), s.dtmfSent...), s.monitorAudio, s.handoverMode, s.hangupCalled
}
