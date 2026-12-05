package voice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

// SupervisorOptions wires dependencies into CallSupervisor (supports real & test injection).
type SupervisorOptions struct {
	VaultDir  string
	Config    Config
	Plan      CallPlan
	Transport CallTransport
	Engine    SpeechEngine
	OnReady   func() // invoked once control socket & lease are active (<500ms startup)
}

// CallSupervisor runs a single approved voice call end-to-end above CallTransport & SpeechEngine,
// enforcing VC-3 (RankCalls lease), VC-5 (transcript scrubbing & toolResponse steering),
// VC-7 (barge-in ClearOutput), VC-9 (watchdog disarmament on HumanJoined), and cost/duration caps.
type CallSupervisor struct {
	vaultDir  string
	cfg       Config
	plan      CallPlan
	transport CallTransport
	engine    SpeechEngine
	onReady   func()

	mu            sync.Mutex
	session       TransportSession
	record        CallRecord
	humanJoined   atomic.Bool
	budgetWarned  bool
	dtmfActive    atomic.Bool
	pendingPrompt *PendingOwnerPrompt
	totalCostUSD  float64
	startedAt     time.Time
	stopCh        chan struct{}
	stopOnce      sync.Once
}

// NewCallSupervisor constructs a CallSupervisor for an approved CallPlan.
func NewCallSupervisor(opts SupervisorOptions) (*CallSupervisor, error) {
	if opts.Transport == nil {
		return nil, errors.New("CallSupervisor requires a non-nil CallTransport")
	}
	eng := opts.Engine
	if eng == nil {
		if opts.Plan.VoiceMode == VoiceModeMyVoice {
			eng = NewReplicatedVoiceEngine(opts.VaultDir, opts.Config, opts.Plan)
		} else {
			eng = NewNativeLiveEngine(opts.Config, opts.Plan)
		}
	}
	now := time.Now().UTC()
	rec := CallRecord{
		CallID:          opts.Plan.CallID,
		DestinationE164: opts.Plan.DestinationE164,
		CalleeName:      opts.Plan.CalleeName,
		Goal:            opts.Plan.Goal,
		Transport:       opts.Transport.Name(),
		VoiceMode:       opts.Plan.VoiceMode,
		State:           StateDialing,
		MonitorAudio:    opts.Plan.MonitorAudio,
		WorkerPID:       os.Getpid(),
		ControlSock:     ControlSocketPath(opts.VaultDir, opts.Plan.CallID),
		StartedAt:       now.Format(time.RFC3339),
		UpdatedAt:       now.Format(time.RFC3339),
		HeartbeatAt:     now.Format(time.RFC3339),
		ConversationID:  opts.Plan.ConversationID,
	}
	return &CallSupervisor{
		vaultDir:  opts.VaultDir,
		cfg:       opts.Config,
		plan:      opts.Plan,
		transport: opts.Transport,
		engine:    eng,
		onReady:   opts.OnReady,
		record:    rec,
		startedAt: now,
		stopCh:    make(chan struct{}),
	}, nil
}

// Run executes the full call lifecycle until disconnect, error, or ctx cancellation.
func (s *CallSupervisor) Run(ctx context.Context) (CallRecord, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 1. Persist active call lease under store.RankCalls = 38 and start control socket.
	if err := UpsertCallRecord(runCtx, s.vaultDir, s.record); err != nil {
		return s.record, fmt.Errorf("persist initial call lease: %w", err)
	}
	ctrlLn, err := StartControlServer(runCtx, s.record.ControlSock, s.handleControl)
	if err != nil {
		return s.finish(context.Background(), ReasonError, err)
	}
	defer ctrlLn.Close()

	if s.onReady != nil {
		s.onReady()
	}

	// 2. Start SpeechEngine before dialing so the assistant is ready the millisecond callee picks up.
	if err := s.engine.Start(runCtx); err != nil {
		return s.finish(context.Background(), ReasonError, fmt.Errorf("start speech engine: %w", err))
	}
	defer s.engine.Close()

	// 3. Dial via the active modular CallTransport.
	sess, err := s.transport.Dial(runCtx, DialRequest{
		CallID:          s.plan.CallID,
		DestinationE164: s.plan.DestinationE164,
		CalleeName:      s.plan.CalleeName,
		MonitorAudio:    s.plan.MonitorAudio,
		MaxDurationSecs: s.plan.MaxDurationSecs,
	})
	if err != nil {
		return s.finish(context.Background(), ReasonError, fmt.Errorf("transport dial (%s): %w", s.transport.Name(), err))
	}
	s.mu.Lock()
	s.session = sess
	s.mu.Unlock()
	defer sess.Close()

	// 4. Pump RX 16kHz audio -> Goertzel call-progress/DTMF + Hold Mode -> SpeechEngine.
	rxDone := make(chan struct{})
	go s.pumpRX(runCtx, sess, rxDone)

	// 5. Watchdog & heartbeat ticker (1s granularity; disarmed immediately on StateHumanJoined per VC-9).
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-runCtx.Done():
			return s.finish(context.Background(), ReasonOwnerHangup, nil)

		case <-s.stopCh:
			s.mu.Lock()
			rec := s.record
			s.mu.Unlock()
			return rec, nil

		case <-tick.C:
			if s.humanJoined.Load() {
				// VC-9: AI watchdogs are permanently disarmed once human joins; only refresh heartbeat.
				s.refreshHeartbeat(runCtx)
				continue
			}
			elapsed := int(time.Since(s.startedAt).Seconds())
			carrierRatePerSec := 0.0
			if s.transport.Name() == "twilio-media-streams" {
				carrierRatePerSec = s.cfg.Twilio.EstRatePerMinUSD / 60.0
			}
			s.mu.Lock()
			s.record.DurationSecs = elapsed
			s.totalCostUSD += carrierRatePerSec
			cost := s.totalCostUSD
			s.record.EstimatedCostUSD = cost
			warned := s.budgetWarned
			s.mu.Unlock()
			s.refreshHeartbeat(runCtx)

			// 85% graceful wrap-up warning.
			if !warned && (float64(elapsed) >= float64(s.plan.MaxDurationSecs)*0.85 || cost >= s.plan.MaxCostUSD*0.85) {
				s.mu.Lock()
				s.budgetWarned = true
				s.mu.Unlock()
				_ = s.engine.DeliverOwnerDirective("System notice: call is at 85% of duration/budget limit. Wrap up politely within 60 seconds.")
			}
			if elapsed >= s.plan.MaxDurationSecs {
				_ = sess.Hangup(context.Background(), ReasonDurationCap)
				return s.finish(context.Background(), ReasonDurationCap, nil)
			}
			if cost >= s.plan.MaxCostUSD {
				_ = sess.Hangup(context.Background(), ReasonBudgetLimit)
				return s.finish(context.Background(), ReasonBudgetLimit, nil)
			}

		case tev, ok := <-sess.Events():
			if !ok {
				return s.finish(context.Background(), ReasonRemoteHangup, nil)
			}
			if done, rec, err := s.handleTransportEvent(runCtx, tev); done {
				return rec, err
			}

		case eev, ok := <-s.engine.Events():
			if !ok {
				if s.humanJoined.Load() {
					continue
				}
				return s.finish(context.Background(), ReasonError, errors.New("speech engine closed unexpectedly"))
			}
			if s.humanJoined.Load() {
				continue
			}
			if done, rec, err := s.handleEngineEvent(runCtx, sess, eev); done {
				return rec, err
			}
		}
	}
}

func (s *CallSupervisor) pumpRX(ctx context.Context, sess TransportSession, done chan<- struct{}) {
	defer close(done)
	buf := make([]byte, 640) // 20ms @ 16kHz s16le mono
	tones := NewToneDetector(16000)
	var hold HoldDetector

	for {
		if ctx.Err() != nil || s.humanJoined.Load() {
			return
		}
		n, err := sess.ReadAudio(buf)
		if n > 0 && !s.humanJoined.Load() {
			chunk := buf[:n]
			for _, te := range tones.FeedPCM16LE(chunk) {
				switch te.Kind {
				case "busy", "sit":
					_ = sess.Hangup(context.Background(), ReasonBusy)
					return
				}
			}
			rms := ComputeRMSdBFS(chunk)
			// Hold Mode gates silent/music frames after 10s without speech to avoid re-billing context.
			if !hold.ObserveFrame(rms, rms > -34.0) {
				_ = s.engine.PushInboundPCM16k(chunk)
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				return
			}
			return
		}
	}
}

func (s *CallSupervisor) handleTransportEvent(ctx context.Context, ev TransportEvent) (bool, CallRecord, error) {
	if ev.Err != nil {
		rec, err := s.finish(context.Background(), ReasonError, ev.Err)
		return true, rec, err
	}
	if ev.State != "" {
		s.mu.Lock()
		s.record.State = ev.State
		if ev.HandoverVia != "" {
			s.record.HandoverVia = ev.HandoverVia
		}
		s.mu.Unlock()
		_ = UpsertCallRecord(ctx, s.vaultDir, s.snapshotRecord())
	}
	if ev.State == StateHumanJoined {
		// VC-9: Immediately stop AI speech engine & capture, disarming all AI watchdogs and Hangup().
		s.humanJoined.Store(true)
		_ = s.engine.Close()
		_ = AppendTranscriptEntry(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, "system",
			fmt.Sprintf("Owner joined live call via %s; AI disconnected and watchdogs disarmed.", ev.HandoverVia))
		return false, CallRecord{}, nil
	}
	if ev.State == StateEnded {
		reason := ev.Reason
		if reason == "" {
			reason = ReasonRemoteHangup
		}
		rec, err := s.finish(context.Background(), reason, nil)
		return true, rec, err
	}
	return false, CallRecord{}, nil
}

func (s *CallSupervisor) handleEngineEvent(ctx context.Context, sess TransportSession, ev EngineEvent) (bool, CallRecord, error) {
	if ev.Err != nil {
		rec, err := s.finish(context.Background(), ReasonError, ev.Err)
		return true, rec, err
	}
	// VC-7: Zero-tail barge-in clears transport TX buffer immediately unless DTMF is transmitting.
	if ev.Interrupted && !s.dtmfActive.Load() {
		_ = sess.ClearOutput()
	}
	if len(ev.Audio24k) > 0 && !s.humanJoined.Load() {
		_ = sess.WriteAudio(ev.Audio24k)
	}
	if strings.TrimSpace(ev.InputTranscript) != "" {
		_ = AppendTranscriptEntry(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, "callee", ev.InputTranscript)
	}
	if strings.TrimSpace(ev.OutputTranscript) != "" {
		_ = AppendTranscriptEntry(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, "assistant", ev.OutputTranscript)
	}
	if ev.Usage != nil {
		delta := EstimateUsageCostUSD(*ev.Usage)
		s.mu.Lock()
		s.totalCostUSD += delta
		s.record.EstimatedCostUSD = s.totalCostUSD
		s.mu.Unlock()
	}
	for _, tc := range ev.ToolCalls {
		if done, rec, err := s.executeVoiceTool(ctx, sess, tc); done {
			return true, rec, err
		}
	}
	return false, CallRecord{}, nil
}

func (s *CallSupervisor) executeVoiceTool(ctx context.Context, sess TransportSession, tc ToolCall) (bool, CallRecord, error) {
	switch tc.Name {
	case "send_dtmf":
		digits, _ := tc.Args["digits"].(string)
		s.dtmfActive.Store(true)
		err := sess.SendDTMF(ctx, digits)
		s.dtmfActive.Store(false)
		if err != nil {
			_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": false, "error": err.Error()}, "WHEN_IDLE")
		} else {
			_ = AppendTranscriptEntry(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, "system", "Sent DTMF digits: "+digits)
			_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": true, "digits": digits}, "WHEN_IDLE")
		}

	case "record_call_note":
		note, _ := tc.Args["note"].(string)
		scrubbed := ScrubTranscript(s.vaultDir, note, s.plan.DestinationE164)
		s.mu.Lock()
		if scrubbed != "" && len(s.record.Notes) < 50 {
			s.record.Notes = append(s.record.Notes, scrubbed)
		}
		s.mu.Unlock()
		_ = UpsertCallRecord(ctx, s.vaultDir, s.snapshotRecord())
		_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": true}, "SILENT")

	case "ask_owner":
		question, _ := tc.Args["question"].(string)
		question = ScrubTranscript(s.vaultDir, question, s.plan.DestinationE164)
		var opts []string
		if rawOpts, ok := tc.Args["options"].([]interface{}); ok {
			for _, o := range rawOpts {
				if str, ok := o.(string); ok && strings.TrimSpace(str) != "" && len(opts) < 4 {
					opts = append(opts, ScrubTranscript(s.vaultDir, str, s.plan.DestinationE164))
				}
			}
		}
		prompt := &PendingOwnerPrompt{
			ToolCallID: tc.ID,
			Question:   question,
			Options:    opts,
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		}
		s.mu.Lock()
		s.pendingPrompt = prompt
		s.record.PendingPrompt = prompt
		s.mu.Unlock()
		_ = UpsertCallRecord(ctx, s.vaultDir, s.snapshotRecord())
		_, _, _ = outbox.Add(s.vaultDir, outbox.OutboxItem{
			SourceSkill: "voice-call",
			Scope:       s.plan.CallID,
			Tier:        outbox.TierInterrupt,
			Title:       fmt.Sprintf("Live Call Question (%s): %s", s.plan.CalleeName, question),
			Summary:     fmt.Sprintf("Reply via `hq call steer --call=%s --say=\"...\"` (options: %s)", s.plan.CallID, strings.Join(opts, " | ")),
		}, time.Now())

	case "request_voice_takeover":
		reason, _ := tc.Args["reason"].(string)
		reason = ScrubTranscript(s.vaultDir, reason, s.plan.DestinationE164)
		_, _, _ = outbox.Add(s.vaultDir, outbox.OutboxItem{
			SourceSkill: "voice-call",
			Scope:       s.plan.CallID,
			Tier:        outbox.TierInterrupt,
			Title:       fmt.Sprintf("Live Voice Takeover Requested (%s)", s.plan.CalleeName),
			Summary:     fmt.Sprintf("%s — Run `hq call takeover --call=%s --via=desktop` or `--via=phone`.", reason, s.plan.CallID),
		}, time.Now())
		_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": true, "status": "owner_notified"}, "WHEN_IDLE")

	case "end_call":
		reasonStr, _ := tc.Args["reason"].(string)
		reason := DisconnectReason(strings.TrimSpace(reasonStr))
		if reason == "" {
			reason = ReasonCompleted
		}
		_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": true}, "SILENT")
		if !s.humanJoined.Load() {
			_ = sess.Hangup(context.Background(), reason)
		}
		rec, err := s.finish(context.Background(), reason, nil)
		return true, rec, err

	default:
		_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": false, "error": "unknown tool"}, "SILENT")
	}
	return false, CallRecord{}, nil
}

func (s *CallSupervisor) handleControl(ctx context.Context, req ControlRequest) ControlResponse {
	s.mu.Lock()
	sess := s.session
	s.mu.Unlock()

	switch req.Op {
	case "status":
		rec := s.snapshotRecord()
		return ControlResponse{OK: true, Record: &rec}

	case "listen":
		if sess == nil {
			return ControlResponse{OK: false, Error: "session not active yet"}
		}
		if err := sess.SetMonitorAudio(req.Enabled); err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		s.mu.Lock()
		s.record.MonitorAudio = req.Enabled
		s.mu.Unlock()
		rec := s.snapshotRecord()
		_ = UpsertCallRecord(ctx, s.vaultDir, rec)
		return ControlResponse{OK: true, Record: &rec}

	case "steer", "answer_prompt":
		if s.humanJoined.Load() {
			return ControlResponse{OK: false, Error: "human has already joined; AI is disconnected"}
		}
		text := strings.TrimSpace(req.Text)
		if text == "" {
			text = strings.TrimSpace(req.Option)
		}
		if text == "" {
			return ControlResponse{OK: false, Error: "steer text or option is required"}
		}
		s.mu.Lock()
		pending := s.pendingPrompt
		s.pendingPrompt = nil
		s.record.PendingPrompt = nil
		s.mu.Unlock()
		_ = AppendTranscriptEntry(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, "owner_steer", text)
		var err error
		if pending != nil {
			err = s.engine.SendToolResponse(pending.ToolCallID, "ask_owner", map[string]interface{}{
				"selected": text,
			}, "WHEN_IDLE")
		} else {
			err = s.engine.DeliverOwnerDirective(text)
		}
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		rec := s.snapshotRecord()
		_ = UpsertCallRecord(ctx, s.vaultDir, rec)
		return ControlResponse{OK: true, Record: &rec, Detail: "delivered via authenticated toolResponse"}

	case "takeover":
		if sess == nil {
			return ControlResponse{OK: false, Error: "session not active yet"}
		}
		mode := req.HandoverMode
		if mode == "" {
			mode = HandoverDesktop
		}
		if err := sess.Handover(ctx, mode); err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		s.humanJoined.Store(true)
		_ = s.engine.Close()
		s.mu.Lock()
		s.record.State = StateHumanJoined
		s.record.HandoverVia = mode
		s.mu.Unlock()
		rec := s.snapshotRecord()
		_ = UpsertCallRecord(ctx, s.vaultDir, rec)
		return ControlResponse{OK: true, Record: &rec, Detail: fmt.Sprintf("handover initiated via %s (AI stopped, watchdogs disarmed)", mode)}

	case "dtmf":
		if sess == nil {
			return ControlResponse{OK: false, Error: "session not active yet"}
		}
		if err := sess.SendDTMF(ctx, req.Digits); err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		return ControlResponse{OK: true, Detail: "dtmf sent"}

	case "hangup":
		if s.humanJoined.Load() {
			return ControlResponse{OK: false, Error: "hangup is disarmed after human handover (VC-9); end the call directly on your device"}
		}
		if sess != nil {
			_ = sess.Hangup(ctx, ReasonOwnerHangup)
		}
		rec, _ := s.finish(context.Background(), ReasonOwnerHangup, nil)
		return ControlResponse{OK: true, Record: &rec}

	default:
		return ControlResponse{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
}

func (s *CallSupervisor) refreshHeartbeat(ctx context.Context) {
	now := time.Now().UTC().Format(time.RFC3339)
	s.mu.Lock()
	s.record.HeartbeatAt = now
	rec := s.record
	s.mu.Unlock()
	_ = UpsertCallRecord(ctx, s.vaultDir, rec)
}

func (s *CallSupervisor) snapshotRecord() CallRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := s.record
	cp.Notes = append([]string(nil), s.record.Notes...)
	return cp
}

func (s *CallSupervisor) finish(ctx context.Context, reason DisconnectReason, runErr error) (CallRecord, error) {
	now := time.Now().UTC()
	s.mu.Lock()
	s.record.State = StateEnded
	if s.record.Reason == "" {
		s.record.Reason = reason
	}
	s.record.EndedAt = now.Format(time.RFC3339)
	s.record.UpdatedAt = s.record.EndedAt
	s.record.DurationSecs = int(now.Sub(s.startedAt).Seconds())
	s.record.EstimatedCostUSD = s.totalCostUSD
	s.record.PendingPrompt = nil
	rec := s.record
	s.mu.Unlock()

	_ = UpsertCallRecord(ctx, s.vaultDir, rec)
	s.stopOnce.Do(func() { close(s.stopCh) })
	return rec, runErr
}
