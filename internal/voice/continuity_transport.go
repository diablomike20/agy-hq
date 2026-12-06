package voice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"
)

// ContinuityTransport drives Mac -> iPhone Continuity + BlackHole 2ch via the
// in-place verified HQContinuityHelper.app launched through LaunchServices (VC-4, VC-6).
type ContinuityTransport struct {
	vaultDir string
}

// NewContinuityTransport returns the macOS Continuity CallTransport driver.
func NewContinuityTransport(vaultDir string) *ContinuityTransport {
	return &ContinuityTransport{vaultDir: vaultDir}
}

func (t *ContinuityTransport) Name() string { return "macos-continuity" }

func (t *ContinuityTransport) Capabilities() TransportCapabilities {
	return TransportCapabilities{
		ExclusiveHostAudio:      true,
		CallerIDLabel:           "Personal iPhone SIM (macOS Continuity)",
		SupportsDesktopTakeover: true,
		SupportsPhoneTakeover:   true,
	}
}

func (t *ContinuityTransport) Preflight(ctx context.Context) error {
	if runtime.GOOS != "darwin" {
		return errors.New("macos-continuity transport requires macOS (darwin)")
	}
	return VerifyTrustedAppBundle(t.vaultDir, ContinuityBundlePath(t.vaultDir))
}

func (t *ContinuityTransport) Dial(ctx context.Context, req DialRequest) (TransportSession, error) {
	if err := t.Preflight(ctx); err != nil {
		return nil, err
	}
	sockPath := HelperSocketPath(t.vaultDir, req.CallID)
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen helper socket: %w", err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}

	// Launch HQContinuityHelper.app hidden & backgrounded via LaunchServices so macOS TCC binds
	// strictly to its bundle ID (VC-4) without stealing focus or popping up an unresponsive UI.
	bundlePath := ContinuityBundlePath(t.vaultDir)
	launchCmd := exec.CommandContext(ctx, "/usr/bin/open", "-g", "-j", "-n", "-a", bundlePath,
		"--args", "--sock="+sockPath, "--mic-restore="+MicRestorePath(t.vaultDir))
	if out, lErr := launchCmd.CombinedOutput(); lErr != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("launch HQContinuityHelper.app: %v (%s)", lErr, string(out))
	}

	if ul, ok := ln.(*net.UnixListener); ok {
		_ = ul.SetDeadline(time.Now().Add(10 * time.Second))
	}
	conn, err := ln.Accept()
	_ = ln.Close()
	if err != nil {
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("accept HQContinuityHelper.app connection: %w", err)
	}
	if err := VerifySameUIDPeer(conn); err != nil {
		_ = conn.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("helper peer credential verification failed: %w", err)
	}

	return newContinuitySession(conn, sockPath, req)
}

type dtmfAck struct {
	digits string
	method string
	detail string
}

type continuitySession struct {
	conn     net.Conn
	sockPath string
	rxR      *io.PipeReader
	rxW      *io.PipeWriter
	events   chan TransportEvent
	credits  chan struct{}
	dtmfAcks chan dtmfAck

	writeMu sync.Mutex
	txEpoch atomic.Uint32
	txSeq   atomic.Uint32
	closed  atomic.Bool
	human   atomic.Bool
}

func newContinuitySession(conn net.Conn, sockPath string, req DialRequest) (*continuitySession, error) {
	rxR, rxW := io.Pipe()
	s := &continuitySession{
		conn:     conn,
		sockPath: sockPath,
		rxR:      rxR,
		rxW:      rxW,
		events:   make(chan TransportEvent, 32),
		credits:  make(chan struct{}, 16),
		dtmfAcks: make(chan dtmfAck, 8),
	}
	// Seed 8 initial 20ms credits (160ms burst window) to fill the 100ms jitter pre-buffer immediately.
	for i := 0; i < 8; i++ {
		s.credits <- struct{}{}
	}
	go s.readLoop()

	if err := s.sendControl(map[string]interface{}{
		"op":           "dial",
		"callId":       req.CallID,
		"destination":  req.DestinationE164,
		"calleeName":   req.CalleeName,
		"monitorAudio": req.MonitorAudio,
	}); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func (s *continuitySession) readLoop() {
	defer func() {
		_ = s.rxW.Close()
		if !s.closed.Load() {
			s.emit(TransportEvent{State: StateEnded, Reason: ReasonRemoteHangup})
		}
	}()
	for {
		frame, err := ReadWireFrame(s.conn)
		if err != nil {
			return
		}
		switch frame.Kind {
		case FrameKindRXPCM16k:
			if !s.human.Load() {
				_, _ = s.rxW.Write(frame.Payload)
			}
		case FrameKindTXCredit:
			select {
			case s.credits <- struct{}{}:
			default:
			}
		case FrameKindControl:
			var msg struct {
				Event       string `json:"event"`
				State       string `json:"state"`
				Reason      string `json:"reason"`
				HandoverVia string `json:"handoverVia"`
				Detail      string `json:"detail"`
				Digits      string `json:"digits"`
				Method      string `json:"method"`
			}
			if json.Unmarshal(frame.Payload, &msg) == nil {
				switch msg.Event {
				case "state":
					ev := TransportEvent{
						State:       CallState(msg.State),
						Reason:      DisconnectReason(msg.Reason),
						HandoverVia: HandoverMode(msg.HandoverVia),
						Detail:      msg.Detail,
					}
					if ev.State == StateHumanJoined {
						s.human.Store(true)
					}
					s.emit(ev)
				case "dtmf_sent":
					fmt.Fprintf(os.Stderr, "[continuity] dtmf_sent digits=%q method=%s detail=%s\n", msg.Digits, msg.Method, msg.Detail)
					select {
					case s.dtmfAcks <- dtmfAck{digits: msg.Digits, method: msg.Method, detail: msg.Detail}:
					default:
					}
				case "warning":
					fmt.Fprintf(os.Stderr, "[continuity] warning: %s\n", msg.Detail)
				case "error":
					s.emit(TransportEvent{State: StateEnded, Reason: ReasonError, Detail: msg.Detail, Err: errors.New(msg.Detail)})
				}
			}
		}
	}
}

func (s *continuitySession) emit(ev TransportEvent) {
	select {
	case s.events <- ev:
	default:
	}
}

func (s *continuitySession) sendControl(obj map[string]interface{}) error {
	raw, err := json.Marshal(obj)
	if err != nil {
		return err
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.closed.Load() {
		return io.ErrClosedPipe
	}
	return WriteWireFrame(s.conn, WireFrame{
		Kind:    FrameKindControl,
		Epoch:   s.txEpoch.Load(),
		Seq:     s.txSeq.Add(1),
		Payload: raw,
	})
}

func (s *continuitySession) ReadAudio(p []byte) (int, error) {
	return s.rxR.Read(p)
}

func (s *continuitySession) WriteAudio(pcm24k []byte) error {
	if s.closed.Load() || s.human.Load() {
		return nil
	}
	// Chunk into 20ms (960 bytes @ 24kHz s16le) paced by helper pull-credits.
	const chunkBytes = 960
	epoch := s.txEpoch.Load()
	for off := 0; off < len(pcm24k); off += chunkBytes {
		if s.txEpoch.Load() != epoch || s.closed.Load() || s.human.Load() {
			return nil
		}
		end := off + chunkBytes
		if end > len(pcm24k) {
			end = len(pcm24k)
		}
		select {
		case <-s.credits:
		case <-time.After(100 * time.Millisecond):
		}
		if s.txEpoch.Load() != epoch || s.closed.Load() || s.human.Load() {
			return nil
		}
		s.writeMu.Lock()
		err := WriteWireFrame(s.conn, WireFrame{
			Kind:    FrameKindTXPCM24k,
			Epoch:   epoch,
			Seq:     s.txSeq.Add(1),
			Payload: pcm24k[off:end],
		})
		s.writeMu.Unlock()
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *continuitySession) ClearOutput() error {
	nextEpoch := s.txEpoch.Add(1)
	return s.sendControl(map[string]interface{}{
		"op":    "clear_output",
		"epoch": nextEpoch,
	})
}

func (s *continuitySession) SetMonitorAudio(enabled bool) error {
	return s.sendControl(map[string]interface{}{
		"op":      "set_monitor_audio",
		"enabled": enabled,
	})
}

func (s *continuitySession) Handover(ctx context.Context, mode HandoverMode) error {
	s.human.Store(true)
	return s.sendControl(map[string]interface{}{
		"op":   "handover",
		"mode": string(mode),
	})
}

func (s *continuitySession) SendDTMF(ctx context.Context, digits string) error {
	valid, err := ValidateDTMFDigits(digits)
	if err != nil {
		return err
	}
	// Drain any stale ack before sending the next DTMF sequence.
	for {
		select {
		case <-s.dtmfAcks:
		default:
			goto drained
		}
	}
drained:
	if err := s.sendControl(map[string]interface{}{
		"op":     "send_dtmf",
		"digits": valid,
	}); err != nil {
		return err
	}
	// Wait for helper acknowledgement (AX / CGEvent native RFC 2833 vs in-band fallback).
	// For in-band fallback, also hold through the synthesized playout window so CallSupervisor
	// keeps dtmfActive=true and IVR barge-in cannot clear the tone mid-beep (VC-7).
	wait := dtmfPlayoutDuration(valid)
	ackTimeout := wait + 2*time.Second
	if ackTimeout < 3*time.Second {
		ackTimeout = 3 * time.Second
	}
	ackTimer := time.NewTimer(ackTimeout)
	defer ackTimer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case ack := <-s.dtmfAcks:
		if ack.method == "inband" {
			playTimer := time.NewTimer(wait)
			defer playTimer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-playTimer.C:
				return nil
			}
		}
		return nil
	case <-ackTimer.C:
		return nil
	}
}

func dtmfPlayoutDuration(validDigits string) time.Duration {
	d := 150 * time.Millisecond // 50ms lead-in + 100ms jitter/drain guard
	for i := 0; i < len(validDigits); i++ {
		if validDigits[i] == 'w' {
			d += 500 * time.Millisecond
		} else {
			d += 300 * time.Millisecond // 180ms tone + 120ms inter-digit gap
		}
	}
	return d
}

func (s *continuitySession) Events() <-chan TransportEvent { return s.events }

func (s *continuitySession) Hangup(ctx context.Context, reason DisconnectReason) error {
	if s.human.Load() {
		return errors.New("hangup forbidden after human handover (VC-9)")
	}
	err := s.sendControl(map[string]interface{}{
		"op":     "hangup",
		"reason": string(reason),
	})
	if err == nil {
		// Give helper a short window to press End and restore default microphone before Close().
		select {
		case <-ctx.Done():
		case <-time.After(150 * time.Millisecond):
		}
	}
	return err
}

func (s *continuitySession) Close() error {
	if s.closed.Swap(true) {
		return nil
	}
	_ = s.conn.Close()
	_ = s.rxW.Close()
	_ = s.rxR.Close()
	if s.sockPath != "" {
		_ = os.Remove(s.sockPath)
	}
	return nil
}
