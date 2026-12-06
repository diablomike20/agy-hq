package voice

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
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

type txFrame struct {
	epoch uint64
	pcm   []byte
}

// CallSupervisor runs a single approved voice call end-to-end above CallTransport & SpeechEngine,
// enforcing VC-3 (RankCalls lease), VC-5 (transcript scrubbing & authenticated steering),
// VC-7 (barge-in ClearOutput), VC-9 (watchdog disarmament on HumanJoined), and cost/duration caps.
type CallSupervisor struct {
	vaultDir  string
	cfg       Config
	plan      CallPlan
	transport CallTransport
	engine    SpeechEngine
	onReady   func()
	ctrlToken string

	mu            sync.Mutex
	session       TransportSession
	record        CallRecord
	connected     atomic.Bool
	humanJoined   atomic.Bool
	hangupSent    atomic.Bool
	budgetWarned  bool
	dtmfActive    atomic.Bool
	pendingPrompt *PendingOwnerPrompt
	totalCostUSD  float64
	startedAt     time.Time
	txEpoch       atomic.Uint64
	txCh          chan txFrame
	stopCh        chan struct{}
	stopOnce      sync.Once
	finishOnce    sync.Once
	finalRecord   CallRecord
}

// NewCallSupervisor constructs a CallSupervisor for an approved CallPlan.
func NewCallSupervisor(opts SupervisorOptions) (*CallSupervisor, error) {
	if opts.Transport == nil {
		return nil, errors.New("CallSupervisor requires a non-nil CallTransport")
	}
	eng := opts.Engine
	if eng == nil {
		eng = NewNativeLiveEngine(opts.Config, opts.Plan)
	}
	now := time.Now().UTC()
	rec := CallRecord{
		CallID:          opts.Plan.CallID,
		DestinationE164: opts.Plan.DestinationE164,
		CalleeName:      opts.Plan.CalleeName,
		Goal:            opts.Plan.Goal,
		Transport:       opts.Transport.Name(),
		VoiceMode:       VoiceModeAssistant,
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
		ctrlToken: store.RandomHex(32),
		record:    rec,
		startedAt: now,
		txCh:      make(chan txFrame, 256),
		stopCh:    make(chan struct{}),
	}, nil
}

// Run executes the full call lifecycle until disconnect, error, or ctx cancellation.
func (s *CallSupervisor) Run(ctx context.Context) (CallRecord, error) {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// 1. Persist active call lease under store.RankCalls = 38, write per-call control token (B5),
	//    and start same-UID control socket.
	if err := UpsertCallRecord(runCtx, s.vaultDir, s.record); err != nil {
		return s.record, fmt.Errorf("persist initial call lease: %w", err)
	}
	tokPath := ControlTokenPath(s.vaultDir, s.plan.CallID)
	if err := os.MkdirAll(filepath.Dir(tokPath), 0o700); err != nil {
		return s.finish(context.Background(), ReasonError, err)
	}
	if err := store.WriteAtomic(tokPath, []byte(s.ctrlToken+"\n"), 0o600); err != nil {
		return s.finish(context.Background(), ReasonError, err)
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

	// 4. Pump RX 16kHz audio -> SpeechEngine and TX 24kHz audio asynchronously (B3).
	rxDone := make(chan struct{})
	go s.pumpRX(runCtx, sess, rxDone)
	go s.pumpTX(runCtx, sess)

	// 5. Watchdog & heartbeat ticker (1s granularity; disarmed immediately on StateHumanJoined per VC-9).
	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()
	carrierRatePerSec := s.transport.Capabilities().EstRatePerMinUSD / 60.0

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
				return s.finish(context.Background(), ReasonDurationCap, nil)
			}
			if cost >= s.plan.MaxCostUSD {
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

func (s *CallSupervisor) pumpTX(ctx context.Context, sess TransportSession) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case f := <-s.txCh:
			if f.epoch != s.txEpoch.Load() || s.humanJoined.Load() || len(f.pcm) == 0 {
				continue
			}
			_ = sess.WriteAudio(f.pcm)
		}
	}
}

func (s *CallSupervisor) flushTX() {
	s.txEpoch.Add(1)
	for {
		select {
		case <-s.txCh:
		default:
			return
		}
	}
}

func (s *CallSupervisor) pumpRX(ctx context.Context, sess TransportSession, done chan<- struct{}) {
	defer close(done)
	buf := make([]byte, 640) // 20ms @ 16kHz s16le mono
	tones := NewToneDetector(16000)

	for {
		if ctx.Err() != nil || s.humanJoined.Load() {
			return
		}
		n, err := sess.ReadAudio(buf)
		if n > 0 && !s.humanJoined.Load() {
			chunk := buf[:n]
			// D4: Only run Goertzel busy/SIT hangup detection pre-connect so hold music can never drop a live call.
			if !s.connected.Load() {
				for _, te := range tones.FeedPCM16LE(chunk) {
					switch te.Kind {
					case "busy", "sit":
						s.hangupSent.Store(true)
						_ = sess.Hangup(context.Background(), ReasonBusy)
						return
					}
				}
			}
			// D3: Always forward inbound audio without HoldDetector gating so quiet callers are never deafened.
			_ = s.engine.PushInboundPCM16k(chunk)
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
	if ev.State == StateConnected {
		s.connected.Store(true)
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
		s.flushTX()
		_ = s.engine.Close()
		_ = AppendTranscriptEntry(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, "system",
			fmt.Sprintf("Owner joined live call via %s; AI disconnected and watchdogs disarmed.", ev.HandoverVia))
		return false, CallRecord{}, nil
	}
	if ev.State == StateEnded {
		reason := ev.Reason
		if reason == "" {
			if s.humanJoined.Load() {
				reason = ReasonHandoverDone
			} else {
				reason = ReasonRemoteHangup
			}
		}
		// Remote/transport already ended the call; mark hangupSent so finish() doesn't re-send Hangup.
		s.hangupSent.Store(true)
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
	// VC-7: Zero-tail barge-in flushes queued TX epochs and clears transport buffer immediately unless DTMF is transmitting.
	if ev.Interrupted && !s.dtmfActive.Load() {
		s.flushTX()
		_ = sess.ClearOutput()
	}
	if len(ev.Audio24k) > 0 && !s.humanJoined.Load() {
		pcmCopy := append([]byte(nil), ev.Audio24k...)
		frame := txFrame{epoch: s.txEpoch.Load(), pcm: pcmCopy}
		select {
		case s.txCh <- frame:
		default:
		}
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
		// Store free-text notes in quarantined private metadata (never memory/calls.json) to prevent taint laundering.
		_ = AppendCallNote(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, note)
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
		outcome := ParseAndValidateCallOutcome(tc.Args, reason)
		if summaryStr, ok := tc.Args["summary"].(string); ok && strings.TrimSpace(summaryStr) != "" {
			_ = SaveCallSummary(s.vaultDir, s.plan.CallID, s.plan.DestinationE164, summaryStr)
		}
		s.mu.Lock()
		s.record.Outcome = outcome
		s.mu.Unlock()
		_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": true}, "SILENT")
		rec, err := s.finish(context.Background(), reason, nil)
		return true, rec, err

	default:
		_ = s.engine.SendToolResponse(tc.ID, tc.Name, map[string]interface{}{"ok": false, "error": "unknown tool"}, "SILENT")
	}
	return false, CallRecord{}, nil
}

func (s *CallSupervisor) handleControl(ctx context.Context, req ControlRequest) ControlResponse {
	// B5: Mutating control commands require the per-call 0600 control token stored inside private/voice/run/.
	if req.Op != "status" {
		if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(req.Token)), []byte(s.ctrlToken)) != 1 {
			return ControlResponse{OK: false, Error: "unauthorized control socket request (invalid or missing call control token)"}
		}
	}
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
		detail := "delivered via authenticated owner directive"
		if pending != nil {
			err = s.engine.SendToolResponse(pending.ToolCallID, "ask_owner", map[string]interface{}{
				"selected": text,
			}, "WHEN_IDLE")
			detail = "delivered via authenticated toolResponse"
		} else {
			err = s.engine.DeliverOwnerDirective(text)
		}
		if err != nil {
			return ControlResponse{OK: false, Error: err.Error()}
		}
		rec := s.snapshotRecord()
		_ = UpsertCallRecord(ctx, s.vaultDir, rec)
		return ControlResponse{OK: true, Record: &rec, Detail: detail}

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
		s.flushTX()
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
	if s.record.Outcome != nil {
		o := *s.record.Outcome
		cp.Outcome = &o
	}
	return cp
}

func (s *CallSupervisor) finish(ctx context.Context, reason DisconnectReason, runErr error) (CallRecord, error) {
	s.finishOnce.Do(func() {
		s.flushTX()
		s.mu.Lock()
		sess := s.session
		s.mu.Unlock()
		// B1: Fail-closed hangup — unconditionally end active call before closing/restoring mic unless human joined.
		if sess != nil && !s.humanJoined.Load() && !s.hangupSent.Swap(true) {
			hCtx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
			_ = sess.Hangup(hCtx, reason)
			cancel()
		}

		now := time.Now().UTC()
		s.mu.Lock()
		s.record.State = StateEnded
		if s.record.Reason == "" {
			s.record.Reason = reason
		}
		if s.record.Outcome == nil {
			s.record.Outcome = ParseAndValidateCallOutcome(nil, s.record.Reason)
		}
		s.record.EndedAt = now.Format(time.RFC3339)
		s.record.UpdatedAt = s.record.EndedAt
		s.record.DurationSecs = int(now.Sub(s.startedAt).Seconds())
		s.record.EstimatedCostUSD = s.totalCostUSD
		s.record.PendingPrompt = nil
		rec := s.record
		if s.record.Outcome != nil {
			o := *s.record.Outcome
			rec.Outcome = &o
		}
		s.finalRecord = rec
		s.mu.Unlock()

		_ = os.Remove(ControlTokenPath(s.vaultDir, s.plan.CallID))
		_ = UpsertCallRecord(ctx, s.vaultDir, rec)
		s.emitCompletionOutbox(rec)
		s.stopOnce.Do(func() { close(s.stopCh) })
	})
	s.mu.Lock()
	rec := s.finalRecord
	s.mu.Unlock()
	return rec, runErr
}

func (s *CallSupervisor) emitCompletionOutbox(rec CallRecord) {
	if strings.TrimSpace(s.vaultDir) == "" {
		return
	}
	outcomeLabel := string(rec.Reason)
	tier := outbox.TierBriefRollup
	var parts []string
	if rec.Outcome != nil {
		if rec.Outcome.Outcome != "" {
			outcomeLabel = rec.Outcome.Outcome
		}
		if rec.Outcome.AppointmentAt != "" {
			parts = append(parts, "appt="+rec.Outcome.AppointmentAt)
		}
		if rec.Outcome.PriceUSD > 0 {
			parts = append(parts, fmt.Sprintf("price=$%.2f", rec.Outcome.PriceUSD))
		}
		if rec.Outcome.ConfirmationCode != "" {
			parts = append(parts, "conf="+rec.Outcome.ConfirmationCode)
		}
		if rec.Outcome.FollowUp || rec.Outcome.Outcome == "needs_owner" {
			tier = outbox.TierInterrupt
			parts = append(parts, "follow_up=true")
		}
	}
	parts = append(parts, fmt.Sprintf("duration=%ds", rec.DurationSecs), fmt.Sprintf("est_cost=$%.4f", rec.EstimatedCostUSD))
	_, _, _ = outbox.Add(s.vaultDir, outbox.OutboxItem{
		SourceSkill: "voice-call",
		Scope:       rec.CallID,
		Tier:        tier,
		Title:       fmt.Sprintf("Call Finished (%s): %s", rec.CalleeName, outcomeLabel),
		Summary:     fmt.Sprintf("%s (%s) — %s. Run `hq call summarize --call=%s` for a taint-free recap.", rec.CalleeName, rec.DestinationE164, strings.Join(parts, ", "), rec.CallID),
	}, time.Now())
}
