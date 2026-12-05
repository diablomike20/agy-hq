# RFC-0034: Gemini Live Voice-Call Bridge — Pure-Stdlib Session Engine, macOS Continuity + BlackHole Prototype & Pluggable Call Transports

- **Status:** Approved (All Phase 1 Design Decisions Locked — Ready for Phase 2)
- **Created:** 2026-12-05
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 29: Gemini Live Voice-Call Bridge — Pure-Stdlib Architecture, macOS Continuity + BlackHole Audio Topology, Approval Safety & Pluggable PSTN Transports](../research/voice-call-bridge.md)
- **Builds On:** [ADR-0002](../decisions/0002-go-microkernel-binary.md), [ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md), [RFC-0003](./0003-approval-bound-execution.md), [RFC-0008](./0008-gchat-integration.md), [RFC-0011](./0011-ci-pipeline-and-regression-harness.md), [RFC-0017b](./0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](./0017d-enterprise-extensibility-and-portability.md), [RFC-0018](./0018-always-on-agent-runtime-hardening.md), [RFC-0021](./0021-customizable-approval-policy-and-ux.md), [RFC-0023](./0023-front-desk-channel-bridge.md), [RFC-0026](./0026-declarative-scoped-delegates.md), [RFC-0033](./0033-nightly-consolidation-hardening.md)

---

## 1. One-Page Summary

`agy-hq` can triage and stage actions across email, chat, calendars, and codebases, yet routine phone errands—booking appointments, navigating keypad IVRs, confirming business availability, or waiting on hold—still require synchronous human attention. Starting a voice integration with cloud PSTN carriers alone imposes upfront KYC/A2P registration delays, public WSS tunnel setup, per-minute carrier fees, and unfamiliar VoIP Caller IDs that counterparties frequently reject.

**RFC-0034** introduces a real-time **Gemini Live Voice-Call Bridge (`internal/voice` + `internal/ws`)** built in **100% pure Go stdlib**, prototyping **Mac -> iPhone Continuity + `BlackHole 2ch` virtual audio first** (`$0/min` carrier cost, owner's existing SIM & Caller ID, zero public ports) behind a **transport-agnostic `CallTransport` interface** designed so **Twilio Media Streams** drops in seamlessly in a follow-up phase without altering the Gemini Live engine, approval gate, DSP resampler, or PII boundary.

| Design Pillar | Core Challenge ([Research 29](../research/voice-call-bridge.md)) | What RFC-0034 Proposes | Control-Plane LLM Tokens |
| :--- | :--- | :--- | :--- |
| **1. Pure-Go Stdlib Split (`ADR-0002` / `H4-A`)** | Third-party Go WebSocket/audio packages violate `go.mod` zero-dependency rules; `cgo` breaks static builds and attaches macOS TCC entitlements to `bin/hq`. | Extract and harden pure-stdlib RFC 6455 `internal/ws` (TLS `wss://` client + `http.Hijacker` server) + pure-Go FIR resampler, G.711 µ-law, Q.23 DTMF & Goertzel DSP in `internal/voice`. Isolate macOS CoreAudio/Continuity to a ~300-LoC zero-network Swift helper (`hq-macos-continuity-helper`), SHA-256-pinned in `<vault>/private/trust.json`. | `0` |
| **2. Asymmetric Continuity + `BlackHole 2ch` Routing** | Routing both RX and TX through `BlackHole 2ch` or Multi-Output devices causes digital feedback loops and triggers FaceTime/`avconferenced` gain collapse (`-60 dBFS`). `FaceTime.app`/`Phone.app` also stays open after hangup. | Capture RX from `avconferenced` via macOS 14.2+ **`CATapDescription` + `AudioHardwareCreateProcessTap`**; drive TX exclusively into **`BlackHole 2ch`** (`Standard` Mic Mode). Detect call state & hangup via **5-signal fusion** (`callservicesd` NDJSON log stream + `AXUIElement` call-pill + CoreAudio IO liveness + Goertzel busy/reorder tones + hard watchdogs). | `0` |
| **3. Gemini 3.8 Live Streaming & Private Auth** | Live API sessions cap at `15m` without compression, reset WebSockets around `~10m`, generate audio faster than real-time (breaking naive barge-in), and ingest untrusted counterparty speech. | Read Paid-Tier Google AI Studio key from `<vault>/private/voice/config.json` (`0600`, `PreToolUse`-blocked) via `x-goog-api-key` header; run `models/gemini-3.8-live` with `contextWindowCompression` (`24k/12k`), `sessionResumption` + `goAway` rotation, `1.0x` Go TX pacing (`<= 80ms` tail) for `< 50ms` barge-in, and a closed 5-tool `NON_BLOCKING` sandbox (`NI-1`) separating silent text/button steering (`ask_owner`) from live voice takeover. | Billed only during active Live call (`~$0.005/min` in, `~$0.018/min` out) |
| **4. Mandatory `hq propose` Pre-Call Gate** | Agents could bypass `hq call` via `open tel:...` or `osascript`, while [`approvals.go:31`](../../internal/approvals/approvals.go) kills synchronous `hq approve` commands at `120s`. | Add non-disableable `voice_call` (`ModeAlways`, pinned to `InteractiveGatePropose`) blocking CLI, `tel:`/`facetime:` URIs, `osascript`, and Twilio REST calls. `hq approve` runs `hq call start`, which verifies the V2 SHA-256 `CallPlan`, spawns a **detached `hq call worker` supervisor** in `< 1s`, and notifies via `outbox` on completion or takeover. | `0` |
| **5. Pluggable `CallTransport` Seam** | Avoiding a rewrite when adding cloud PSTN (`Twilio Media Streams`) or running headless Linux CI tests. | Normalize all transports to canonical `16kHz` RX / `24kHz` TX `s16le` PCM + `ClearOutput` / `SendDTMF` / `Hangup` / `Events`, specifying exact drivers for `macos-continuity`, `twilio-media-streams`, and `loopback-mock`. | `0` |

---

## 2. Goals, Non-Goals & Invariants

### 2.1 Goals
1. **Zero-Carrier Local Prototype First:** Enable end-to-end outbound voice calls from a Mac paired with an iPhone via Continuity + `BlackHole 2ch` + `gemini-3.8-live` with `$0/min` carrier cost and zero listening network ports.
2. **100% Pure Go Stdlib Microkernel (`Gate H4-A`):** Keep `go.mod` free of external dependencies and `bin/hq` free of `cgo`, sharing WebSocket, session management, DSP, approval, and PII redaction across local and cloud transports.
3. **Unbypassable Human Pre-Call Approval:** Require `hq call propose` + blockquote preview + `ask_question` -> `hq approve` before any outbound call is placed, binding target E.164, callee identity, AI disclosure, allowed context, `max_duration`, and `max_cost_usd` under SHA-256.
4. **Crisp Audio & Natural Barge-In (`< 50ms`):** Eliminate digital feedback loops, prevent FaceTime Multi-Output volume collapse, and flush queued model audio instantaneously when the counterparty speaks.
5. **Drop-In Twilio Media Streams Readiness:** Define and validate `CallTransport` so Phase 2C adds Twilio bidirectional `8kHz` `audio/x-mulaw` streaming without modifying `LiveBridge` or approval workflows.

### 2.2 Non-Goals
- **No Production Code in Phase 1:** Per `AGENTS.md`, this PR delivers only `docs/research/voice-call-bridge.md`, `docs/design/0034-voice-call-bridge.md`, and `docs/README.md` updates, pausing for user approval before Phase 2 coding.
- **No Inbound Unsolicited Call Answering in Phase 2A:** Scope covers owner-approved **outbound** calls first; inbound call screening carries distinct caller-spoofing and unwanted-pickup risks and is out of scope.
- **No Persistent Call Audio Recording by Default:** To respect California Two-Party Consent (`Cal. Penal Code §§ 632, 632.7`), raw PCM/µ-law audio is processed strictly in RAM and never written to disk unless an explicit debug flag is enabled in local testing.
- **No General Tool Access Inside the Voice Session:** The Gemini Live voice model never receives shell, filesystem, email, or arbitrary Vault read tools.

### 2.3 Ring-0 Invariants (Enforced in Go, Pinned by CI)

| ID | Invariant |
| :--- | :--- |
| **`VC-1` Pure-Stdlib Core** | `internal/ws` and `internal/voice` compile with `CGO_ENABLED=0` and `0` external `go.mod` dependencies across `darwin` and `linux`. |
| **`VC-2` Approval-Bound Dialing** | No live `CallTransport.Dial` executes without an atomically claimed, unexpired `voice_call` `Proposal` whose `PayloadSHA256` matches `<vault>/private/voice/plans/<plan-id>.json`. Raw `hq call start|worker`, `open tel:*`, `open facetime*:*`, `osascript` telephony clicks, and direct carrier dial URLs are denied by `PreToolUse` (`ModeAlways`, `InteractiveGatePropose`). |
| **`VC-3` Detached Supervisor** | `hq call start` completes within `< 2s` by spawning a detached `Setpgid` `hq call worker` process, ensuring calls up to `max_duration` are never killed by `approvals.defaultApprovalExecTimeout` (`120s`). At most `1` call may be active per `macos-continuity` host audio pipeline (enforced via `RankCalls` lease). |
| **`VC-4` Credential & Plan Opacity** | `<vault>/private/voice/` (`0700` dir, `0600` files) is listed in `protectedPrivateSubs` and `reVaultPath`; API keys are sent via `x-goog-api-key` TLS header (never URL query logs) and never passed to `hq-macos-continuity-helper`. |
| **`VC-5` Untrusted Audio Quarantine (`NI-1`)** | Counterparty audio/transcripts are treated as untrusted external ingress: `LiveBridge` exposes only the 5 closed call-control functions, and all persisted transcripts/summaries are scrubbed via `redact.ScrubForUntrustedOutput` + `outbox.SanitizeAntiCue` and marked `Tainted: true`. |
| **`VC-6` Asymmetric Zero-Feedback Audio** | `macos-continuity` never routes both capture and playback through the same `BlackHole 2ch` ring buffer; RX uses `AudioHardwareCreateProcessTap` (or disjoint `--rx-device`), while TX writes exclusively to `BlackHole 2ch`. |
| **`VC-7` Paced Real-Time TX & Flush** | `LiveBridge` paces `24kHz` model audio to `TransportSession.WriteAudio` at `1.0x` real-time (`20ms` chunks, `<= 80ms` transport buffer) and invokes `TransportSession.ClearOutput()` immediately on `serverContent.interrupted`. |
| **`VC-8` Destination & Duration Firewall** | Emergency numbers (`911`, `112`, `999`, `988`, `000`), premium/operator prefixes (`411`, `+1900*`, `+1976*`), and unconfigured country prefixes fail closed at both `propose` and `start` time; `max_duration` triggers unconditional `Hangup()`. |
| **`VC-9` Pre-Call Mic Snapshot & Restore** | Before binding FaceTime/Phone input to `BlackHole 2ch`, `hq-macos-continuity-helper` snapshots `kAudioHardwarePropertyDefaultInputDevice` and restores the user's real Mac microphone deterministically on `takeover_mac`, `hangup`, or helper `SIGTERM`/exit. |
| **`VC-10` Dual-Path Takeover Kill-Switch** | Whether the owner triggers `HandoverDesktop` (`hq call takeover --via=desktop`) or `HandoverPhone` (tapping the Continuity green pill on iPhone, or answering Twilio's screened mobile `<Dial>`), `CallSupervisor` closes the Gemini Live WebSocket and hard-stops all AI capture/TTS within `< 300ms`. |
| **`VC-11` Zero Transport Leakage Above `CallTransport`** | `CallSupervisor`, `LiveBridge`, `CallPlan`, `approvals`, CLI verbs, and `:4242` UI depend strictly on `CallTransport` / `TransportSession` (`0` `if transport == ...` branches); switching between `macos-continuity` and `twilio-media-streams` is a 1-field config swap (`default_transport` / `hq call use`). |

---

## 3. Architecture & End-to-End Call Sequence

```mermaid
flowchart TD
    subgraph Ring0["Ring-0 Approval, Trust & Private Vault (0600)"]
        PROP["hq call propose + ask_question\n(voice_call: ModeAlways, V2 SHA-256)"]
        PLAN["<vault>/private/voice/plans/<id>.json\n(Immutable Approved CallPlan)"]
        VCFG["<vault>/private/voice/config.json\n(Paid-Tier GEMINI_API_KEY, Twilio Creds)"]
        TR["<vault>/private/trust.json\nTargets['voice_transports'] SHA-256 Pin"]
    end

    subgraph GoWorker["Detached hq call worker (Pure Go Stdlib: internal/voice + internal/ws)"]
        SUP["CallSupervisor (RankCalls = 67)\n• Single-Call Audio Lease\n• Hard max_duration & Cost Guard\n• Redacted Transcript & Outbox Emit"]
        LB["LiveBridge (models/gemini-3.8-live)\n• Setup + 24k/12k Context Compression\n• SessionResumption + GoAway Reconnect\n• 1.0x TX Pacer + <50ms Barge-In Flush\n• Closed 5-Tool NON_BLOCKING Handler"]
        DSP["Pure-Go Telephony DSP\n• Polyphase FIR Resampler (8k/16k/24k/48k)\n• G.711 µ-law LUT + Q.23 DTMF Synth\n• 8-Bin Goertzel Busy/Reorder Detector"]
        CT["CallTransport Interface\n(Canonical 16kHz RX / 24kHz TX s16le)"]
    end

    subgraph Transports["Pluggable Transport Implementations"]
        MAC["macos-continuity (Phase 2A/2B)\nhq-macos-continuity-helper (Swift, 0 Net)\n• fd 0/1 JSONL + fd 3 RX + fd 4 TX\n• ProcessTap RX + BlackHole 2ch TX\n• tel:// + Digit-Verified AX Click + S1–S5 Hangup"]
        TWI["twilio-media-streams (Phase 2C)\n100% Pure Go Stdlib\n• POST /Calls.json (TimeLimit)\n• WSS /voice/twilio/stream/<id>\n• X-Twilio-Signature + media/mark/clear"]
        MOCK["loopback-mock (Phase 2A CI)\nDeterministic Scripted PCM & Events"]
    end

    subgraph Cloud["Gemini Developer API (Paid Tier)"]
        GEM["wss://generativelanguage.googleapis.com/ws/\n...GenerativeService.BidiGenerateContent\n(Header: x-goog-api-key)"]
    end

    PROP -->|"hq approve (<1s)"| PLAN --> SUP
    VCFG --> SUP
    SUP --> LB <-->|"internal/ws (TLS 1.3)"| GEM
    LB <--> DSP <--> CT
    TR --> MAC
    CT --> MAC
    CT -.-> TWI
    CT --> MOCK
```

### Outbound Call Placement, Barge-In & Completion Sequence

```mermaid
sequenceDiagram
    participant U as Owner (Desktop / Remote Control)
    participant A as Antigravity Agent
    participant HQ as bin/hq (propose / approve)
    participant W as hq call worker (internal/voice)
    participant H as hq-macos-continuity-helper (Swift)
    participant G as Gemini 3.8 Live (WSS)

    A->>HQ: hq call propose --to="+18005550199" --callee="Acme Dental" ...
    HQ-->>A: Staged prop-xxx (CallPlan SHA-256)
    A->>U: Blockquote CallPlan preview + ask_question (Approve / Reject)
    U->>A: Tap Approve
    A->>HQ: hq approve prop-xxx --sha256=<prefix>
    HQ->>W: Verify AskCap + Plan SHA-256 -> Spawn detached worker (<1s)
    HQ-->>A: {"callId":"call-01","status":"dialing"} (Turn unblocked)

    W->>G: WSS Connect (x-goog-api-key) + BidiGenerateContentSetup
    G-->>W: {"setupComplete":{}}
    W->>H: Spawn VerifyTrustedBinary + stdin {"op":"dial","e164":"+18005550199"}
    H->>H: Setup ProcessTap (RX) + BlackHole 2ch (TX) -> open tel:// -> AX click "Call"
    H-->>W: stdout {"event":"state","state":"ringing"} -> {"state":"connected"}

    loop Bidirectional Real-Time Streaming
        H->>W: fd 3: 640B (20ms 16kHz s16le RX)
        W->>G: realtimeInput.audio (base64 16kHz PCM)
        G-->>W: serverContent (24kHz PCM + input/output transcriptions)
        W->>H: fd 4: Paced 960B/20ms (24kHz s16le TX -> BlackHole 2ch)
        opt Counterparty Interrupts (Barge-In)
            G-->>W: serverContent {"interrupted": true}
            W->>W: Drop Go TX Frame Queue
            W->>H: stdin {"op":"clear_output"} -> AudioUnitReset (<10ms)
        end
    end

    H-->>W: stdout {"event":"ended","reason":"remote_hangup","signal":"S1+S3"}
    W->>G: Close WSS + Scrub Transcript (Tainted: true)
    W->>HQ: Write <vault>/notes/calls/<id>.md + Enqueue Outbox Summary
```

---

## 4. Pure-Go Stdlib WebSocket (`internal/ws`), DSP & Helper Split

### 4.1 Shared `internal/ws` Package (Replacing Ad-Hoc Framing in `cdp_ws.go`)

To keep [`go.mod`](../../go.mod) at `0` external dependencies while supporting both client `wss://` (Gemini Live) and server `wss://` (Twilio Media Streams + `httptest` CI servers), extract and upgrade the RFC 6455 primitives from [`internal/gchat/cdp_ws.go`](../../internal/gchat/cdp_ws.go) (`L762–933`) into `internal/ws`:

```go
// internal/ws/ws.go (pure Go stdlib: net, crypto/tls, net/http, bufio, crypto/rand, crypto/sha1, encoding/binary)
package ws

const (
    OpcodeContinuation byte = 0x0
    OpcodeText         byte = 0x1
    OpcodeBinary       byte = 0x2
    OpcodeClose        byte = 0x8
    OpcodePing         byte = 0x9
    OpcodePong         byte = 0xA

    DefaultMaxMessageBytes = 16 << 20 // 16 MiB cap against memory exhaustion
)

type DialOptions struct {
    Headers        http.Header   // e.g., x-goog-api-key (never logged in URL errors)
    HandshakeTimer time.Duration // default 10s
    TLSConfig      *tls.Config   // nil uses system roots + MinVersion TLS 1.2
    MaxMessageSize int64
}

type Conn struct { /* bufio.Reader, net.Conn, writeMu sync.Mutex, isClient bool */ }

func DialContext(ctx context.Context, rawURL string, opts DialOptions) (*Conn, *http.Response, error)
func UpgradeHTTP(w http.ResponseWriter, r *http.Request, maxMessageSize int64) (*Conn, error)

// ReadMessage reassembles fragmented RFC 6455 frames (FIN=0 + OpcodeContinuation)
// while automatically answering interleaved Ping (0x9) frames under writeMu.
func (c *Conn) ReadMessage() (opcode byte, payload []byte, err error)
func (c *Conn) WriteText(payload []byte) error   // client: masked; server: unmasked
func (c *Conn) WriteBinary(payload []byte) error // client: masked; server: unmasked
func (c *Conn) Ping(payload []byte) error
func (c *Conn) CloseWithStatus(code uint16, reason string) error
func (c *Conn) Close() error
```

`internal/gchat/cdp_ws.go` switches to `internal/ws.DialContext`, eliminating duplicate frame code.

### 4.2 Pure-Go Telephony DSP (`internal/voice/dsp.go`)

`internal/voice` implements four small, allocation-free pure-Go audio primitives:
1. **Polyphase Windowed-Sinc Resampler (`Resampler`):** Stateful streaming resamplers with 16-tap Hamming-windowed sinc anti-aliasing filters across `48kHz -> 16kHz`, `24kHz -> 48kHz`, `8kHz -> 16kHz`, and `24kHz -> 8kHz` (`int16` little-endian mono).
2. **ITU-T G.711 µ-law Codec (`EncodeMuLaw`, `DecodeMuLaw`):** Exact 256-entry `int16` decode table and branchless encoder for `8kHz` Twilio Media Streams.
3. **ITU-T Q.23 Dual-Tone DTMF Synthesizer (`SynthesizeDTMF`):** Generates `0–9`, `*`, `#`, `A–D`, and `w` (`500ms` pause) as `24kHz` `s16le` PCM (`160ms` tone at `-12 dBFS` per component + `80ms` inter-digit silence).
4. **Sliding 8-Bin Goertzel Tone Detector (`CallProgressDetector`):** Evaluates `20ms` `16kHz` RX frames for North American Precise Tone Plan cadences: ringback (`440+480 Hz`), busy (`480+620 Hz`, `0.5s` on/off), fast-busy reorder (`480+620 Hz`, `0.25s` on/off), and SIT intercept tri-tones.

### 4.3 `hq-macos-continuity-helper` & Multi-FD Protocol (`hq-voice-transport/v1`)

To avoid `cgo` inside `bin/hq` and keep macOS TCC permissions (`NSAudioCaptureUsageDescription`, `NSMicrophoneUsageDescription`, Accessibility) scoped to a dedicated leaf binary:

- **Source & Build:** Tracked as a single self-contained Swift file at `templates/voice/macos-continuity/main.swift` (embedded via `templates/embed.go`). Running `hq call setup --transport=macos-continuity` compiles it with `xcrun swiftc -O` into `<vault>/private/voice/bin/HQContinuityHelper.app/Contents/MacOS/hq-macos-continuity-helper`, writes the minimal `Info.plist`, ad-hoc codesigns (`codesign -s -`), and records its SHA-256 digest in `<vault>/private/trust.json` (`Targets["voice_transports"]["macos-continuity"]`).
- **Execution Jail:** Launched via [`VerifyTrustedBinary`](../../internal/extension/trust.go) + scrubbed environment (`HOME`, `PATH`, `TMPDIR` only—`0` API keys, `0` Antigravity IPC env vars) in its own process group (`Setpgid: true`).
- **Wire Protocol (`hq-voice-transport/v1`):**
  - `fd 0` (`stdin`, Go -> Helper JSONL):
    - `{"proto":"hq-voice-transport/v1","op":"dial","call_id":"call-01","e164":"+18005550199","tx_device_uid":"BlackHole2ch_UID","rx_mode":"process_tap","monitor_audio":false}`
    - `{"op":"clear_output"}`
    - `{"op":"set_monitor","enabled":true}` *(live `"Listen In"` toggle: switches `CATapDescription.muteBehavior` between `.mutedWhenTapped` and `.unmuted` mid-call)*
    - `{"op":"takeover_mac"}` *(stops `BlackHole 2ch` + `ProcessTap`, unmutes Mac call audio, and restores the pre-call default Mac microphone)*
    - `{"op":"dtmf_ax","digits":"1"}` *(optional AX fallback; primary DTMF flows in-band over `fd 4`)*
    - `{"op":"hangup","reason":"completed"}`
  - `fd 1` (`stdout`, Helper -> Go JSONL):
    - `{"event":"ready","tap_active":true,"tx_device":"BlackHole 2ch","restorable_mic_uid":"BuiltInMicrophoneDevice","sample_rate_rx":16000,"sample_rate_tx":24000}`
    - `{"event":"state","state":"dialing"|"ringing"|"connected","detail":"ax_call_clicked"}`
    - `{"event":"human_joined","surface":"mac"|"iphone"}` *(emitted on `takeover_mac` OR when iPhone green-pill handoff pulls audio off `avconferenced` while `S1` remains connected)*
    - `{"event":"telemetry","rx_rms_dbfs":-28.4,"avconferenced_io":true,"call_timer_sec":42}`
    - `{"event":"ended","reason":"remote_hangup"|"busy"|"failed"|"local_hangup","signals":["S1","S3"]}`
  - `fd 3` (`ExtraFiles[0]`, Helper -> Go binary pipe): Raw `16kHz`, `16-bit LE`, mono PCM (`640 bytes` per `20ms`).
  - `fd 4` (`ExtraFiles[1]`, Go -> Helper binary pipe): Raw `24kHz`, `16-bit LE`, mono PCM (`960 bytes` per `20ms`).

---

## 5. Pluggable `CallTransport` Interface & Transport Drivers

```go
// internal/voice/transport.go
package voice

type CallState string

const (
    StateDialing     CallState = "dialing"
    StateRinging     CallState = "ringing"
    StateConnected   CallState = "connected"
    StateHumanJoined CallState = "human_joined"
    StateEnded       CallState = "ended"
)

type DisconnectReason string

const (
    ReasonCompleted       DisconnectReason = "completed"
    ReasonRemoteHangup    DisconnectReason = "remote_hangup"
    ReasonBusy            DisconnectReason = "busy"
    ReasonNoAnswer        DisconnectReason = "no_answer"
    ReasonReorder         DisconnectReason = "network_congested"
    ReasonInvalidNumber   DisconnectReason = "invalid_number"
    ReasonMaxDuration     DisconnectReason = "max_duration_exceeded"
    ReasonUserCancelled   DisconnectReason = "user_cancelled"
    ReasonTransportError  DisconnectReason = "transport_error"
)

type HandoverMode string

const (
    HandoverDesktop HandoverMode = "desktop" // Mac audio/mic (Continuity) or :4242 WebAudio mic/speaker (Twilio)
    HandoverPhone   HandoverMode = "phone"   // iPhone green-pill pickup (Continuity) or screened PSTN <Dial> (Twilio)
)

type TransportCapabilities struct {
    ExclusiveHostAudio bool // true for macos-continuity (1 concurrent call); false for cloud PSTN (N concurrent calls)
    SupportsDesktopTakeover bool
    SupportsPhoneTakeover   bool
}

type TransportEvent struct {
    At           time.Time
    State        CallState
    Reason       DisconnectReason
    HandoverVia  HandoverMode // populated on StateHumanJoined ("desktop" | "phone")
    InboundDigit string       // populated when remote party presses DTMF
    Detail       string
    Err          error
}

type DialRequest struct {
    CallID       string
    Destination  string // validated E.164 (e.g. "+18005550199")
    MaxDuration  time.Duration
    MonitorAudio bool
}

// CallTransport abstracts local Continuity hardware and cloud PSTN WebSocket streams behind a uniform registry.
type CallTransport interface {
    Name() string
    Capabilities() TransportCapabilities
    Preflight(ctx context.Context) error
    Dial(ctx context.Context, req DialRequest) (TransportSession, error)
}

func RegisterTransport(factory func(cfg VoiceConfig) CallTransport)
func ResolveTransport(name string, cfg VoiceConfig) (CallTransport, error)

// TransportSession exchanges canonical 16kHz RX / 24kHz TX mono s16le PCM frames and lifecycle controls.
type TransportSession interface {
    ReadAudio(p []byte) (n int, err error)             // 16kHz, 16-bit LE, mono PCM
    WriteAudio(pcm24k []byte) error                    // 24kHz, 16-bit LE, mono PCM
    ClearOutput() error                                // <50ms playback queue flush on barge-in
    SetMonitorAudio(enabled bool) error                // Live "Listen In" toggle
    Handover(ctx context.Context, mode HandoverMode) error // Symmetric Desktop or Phone voice takeover
    SendDTMF(ctx context.Context, digits string) error
    Events() <-chan TransportEvent
    Hangup(ctx context.Context, reason DisconnectReason) error
    Close() error
}
```

### 5.1 Transport 1: `macos-continuity` (Phase 2A/2B Prototype)

1. **Preflight (`hq call doctor` & `Preflight()`):** Verifies `runtime.GOOS == "darwin"`, `BlackHole2ch_UID` present in CoreAudio HAL, `HQContinuityHelper.app` SHA-256 matches `private/trust.json`, `AXIsProcessTrusted() == true`, ProcessTap probe yields valid CoreAudio tap creation, and no other `macos-continuity` call holds the `RankCalls` hardware lease.
2. **Asymmetric Audio Setup (`VC-6`):**
   - **TX (`fd 4` -> `BlackHole 2ch`):** Opens an `AudioComponentInstance` (`kAudioUnitSubType_HALOutput`) bound explicitly to `BlackHole2ch_UID` (`48kHz` stereo float32, duplicating mono upsampled `24kHz -> 48kHz` across L/R channels) backed by a lock-free `80ms` ring buffer. FaceTime / `Phone.app` input device is verified/selected to `BlackHole 2ch` with Mic Mode `Standard`.
   - **RX (`ProcessTap` -> `fd 3`):** Resolves `avconferenced` (and `FaceTime` / `Phone`) `pid_t` to `AudioObjectID` via `kAudioHardwarePropertyTranslatePIDToProcessObject`, creates a private `CATapDescription` (`isPrivate = true`, `muteBehavior = monitorAudio ? .unmuted : .mutedWhenTapped`), calls `AudioHardwareCreateProcessTap`, binds it to a private `AudioAggregateDevice`, decimates `48kHz -> 16kHz` `s16le`, and streams `640-byte` (`20ms`) chunks to `fd 3`. *(If `--rx-device` is configured in `<vault>/config.yaml`, e.g., `BlackHole16ch_UID`, opens a second HAL input unit instead of `ProcessTap`.)*
3. **Post-Approval `tel://` Placement:** Opens `tel://<Destination>`, polls `AXUIElement` on `"Notification Center"`, `"Phone"`, and `"FaceTime"` for up to `5.0s`, confirms the dialog text contains the last 4 digits of `<Destination>`, and invokes `kAXPressAction` on the `"Call"` button once.
4. **5-Signal Call-State & Hangup Fusion:** Transitions to `StateConnected` when `S1` (`com.apple.TelephonyUtilities` `TUCall` status) reports connected or `S2` (AX call timer `MM:SS`) begins incrementing alongside `S3` (`avconferenced` IO running). Transitions deterministically to `StateEnded` when any of the following hold:
   - `S1` emits a `TUCall` disconnect event;
   - `S2` active call banner/pill disappears after `StateConnected` AND `S3` (`avconferenced` IO running) drops to `false` for `>= 1.5s`;
   - `S4` Goertzel detector matches `3` cycles of busy (`480+620 Hz` @ `0.5s`) or `4` cycles of reorder (`0.25s`) or SIT intercept;
   - `S5` `ring_timeout` (`45s` before `StateConnected`), `dead_air_timeout` (`30s` at `-96 dBFS` with `S3 == false`), or `max_duration` elapses (clicking AX `"End"` button before tearing down the helper).

### 5.2 Transport 2: `twilio-media-streams` (Phase 2C Cloud PSTN Extension)

Designed so `LiveBridge` runs **unchanged** on headless Linux or macOS without Continuity:

1. **Outbound Dial:** Pure-Go `net/http` `POST https://api.twilio.com/2010-04-01/Accounts/{AccountSid}/Calls.json` with HTTP Basic Auth from `<vault>/private/voice/config.json`, setting `To`, `From` (verified Twilio Caller ID), `TimeLimit` (`MaxDuration` seconds—enforced at Twilio's switch even if the local host loses power), `StatusCallback`, and inline `Twiml`:
   ```xml
   <Response>
     <Connect>
       <Stream url="wss://<configured-tunnel-host>/voice/twilio/stream/<call-id>?cap=<one-shot-256b-hex>" />
     </Connect>
   </Response>
   ```
2. **Webhook & WSS Upgrade Security:** Loopback HTTP listener mounted on `hq call worker` (exposed only for the active call window via user's configured `Tailscale Funnel` or `cloudflared` URL), verifying **both** Twilio's `X-Twilio-Signature` (`HMAC-SHA1` over URL + sorted params using `auth_token`) **and** the per-call constant-time `cap` token (`subtle.ConstantTimeCompare`), then upgrading via `internal/ws.UpgradeHTTP`.
3. **Media, Barge-In & DTMF Mapping:**
   - `start`: Captures `streamSid` and emits `StateConnected`.
   - Inbound `media`: Base64-decodes `8kHz` `audio/x-mulaw` -> `DecodeMuLaw` -> `1:2` FIR upsampler -> yields `16kHz s16le` from `ReadAudio`.
   - `WriteAudio(pcm24k)`: `3:1` FIR decimator `24kHz -> 8kHz` -> `EncodeMuLaw` -> sends `20ms` (`160-byte`) `{"event":"media","streamSid":"...","media":{"payload":"..."}}` frames plus per-utterance `{"event":"mark","streamSid":"...","mark":{"name":"turn-N"}}` checkpoints.
   - `ClearOutput()`: Sends `{"event":"clear","streamSid":"..."}` to flush Twilio's outbound jitter/playback buffer immediately on barge-in.
   - `SendDTMF(digits)`: Because bidirectional `<Connect><Stream>` rejects outbound `dtmf` WebSocket events (`Warning 31951`: only `media`, `mark`, and `clear` are accepted), `SendDTMF` synthesizes ITU-T Q.23 dual-tone PCM via `SynthesizeDTMF`, encodes to `audio/x-mulaw`, and streams `media` frames directly over the active WebSocket without interrupting `<Stream>`.
   - `stop` / `Hangup()`: Inbound `stop` emits `StateEnded(ReasonRemoteHangup)`; local `Hangup()` sends `POST .../Calls/{CallSid}.json` (`Status=completed`) and closes WSS.
4. **Symmetric `Listen In` & Dual `Handover` Parity (`VC-11`):**
   - `SetMonitorAudio(enabled)`: Streams the decoded canonical PCM feed to `:4242`'s loopback WebAudio listener (or local audio out) when `enabled == true`, keeping the exact same quiet-by-default + `"Listen In"` UX as `macos-continuity`.
   - `Handover(HandoverPhone)`: Updates the active Twilio Call via `POST .../Calls/{CallSid}.json` to `<Dial>` `twilio.owner_phone_e164` with a `"Press 1 to join"` whisper screen (preventing cellular voicemail from hijacking the representative) and emits `StateHumanJoined` (`HandoverVia: HandoverPhone`) once answered.
   - `Handover(HandoverDesktop)`: Bridges `:4242`'s browser WebAudio microphone and speaker directly onto the active Twilio `TransportSession` WebSocket while `CallSupervisor` closes the Gemini Live session (`StateHumanJoined`, `HandoverVia: HandoverDesktop`).

### 5.3 Transport 3: `loopback-mock` (Deterministic Headless CI)

Feeds scripted `16kHz` PCM speech/tone buffers (including simulated mid-sentence barge-in and `480+620 Hz` busy tones) and records `WriteAudio`, `ClearOutput`, `SendDTMF`, and `Hangup` calls in memory so unit and `CUJ` E2E tests run in `< 200ms` on `ubuntu-latest` without hardware or external network calls.

---

## 6. Gemini 3.8 Live Session Engine, Auth & Quarantine (`internal/voice/live.go`)

### 6.1 Private Configuration (`<vault>/private/voice/config.json`, `0600`)

Initialized via `hq call init` (prompting interactively on `/dev/tty` or `stdin`, never CLI flags):

```json
{
  "schema_version": 1,
  "default_transport": "macos-continuity",
  "monitor_audio_default": false,
  "gemini": {
    "api_key": "<GEMINI_API_KEY>",
    "paid_tier_acknowledged": true,
    "default_model": "models/gemini-3.8-live",
    "default_voice": "Puck"
  },
  "macos_continuity": {
    "tx_device_uid": "BlackHole2ch_UID",
    "rx_mode": "process_tap",
    "rx_device_uid": ""
  },
  "twilio": {
    "account_sid": "",
    "auth_token": "",
    "from_e164": "",
    "owner_phone_e164": "",
    "public_wss_base_url": ""
  }
}
```

### 6.2 `BidiGenerateContent` Setup, Pacing, Compression & Resumption

1. **TLS WebSocket Connect:** Connects via `internal/ws.DialContext` to:
   `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`
   with HTTP header `x-goog-api-key: <api_key>`.
2. **Initial `BidiGenerateContentSetup` Frame (waits for `{"setupComplete":{}}`):**
   ```json
   {
     "setup": {
       "model": "models/gemini-3.8-live",
       "generationConfig": {
         "responseModalities": ["AUDIO"],
         "speechConfig": {
           "voiceConfig": {
             "prebuiltVoiceConfig": { "voiceName": "Puck" }
           }
         }
       },
       "systemInstruction": {
         "parts": [{ "text": "<Compiled CallPlan System Prompt + Mandatory AI Disclosure + Untrusted-Callee Guardrails>" }]
       },
       "tools": [{ "functionDeclarations": [ /* 5 closed NON_BLOCKING call tools */ ] }],
       "realtimeInputConfig": {
         "automaticActivityDetection": {
           "disabled": false,
           "startOfSpeechSensitivity": "START_SENSITIVITY_HIGH",
           "endOfSpeechSensitivity": "END_SENSITIVITY_LOW",
           "prefixPaddingMs": 200,
           "silenceDurationMs": 550
         },
         "activityHandling": "START_OF_ACTIVITY_INTERRUPTS"
       },
       "contextWindowCompression": {
         "triggerTokens": 24000,
         "slidingWindow": { "targetTokens": 12000 }
       },
       "sessionResumption": {},
       "inputAudioTranscription": {},
       "outputAudioTranscription": {}
     }
   }
   ```
   *(When `--thinking=low|medium|high` is explicitly requested on complex calls, `model` switches to `models/gemini-3.8-live-extended-thinking` with `generationConfig.thinkingConfig.thinkingLevel`, and turn completion tracks `serverContent.interactionStatus == "IDLE"`.)*
3. **Real-Time Audio & Barge-In Loop (`VC-7`):**
   - **Uplink:** Reads `640-byte` (`20ms` @ `16kHz`) chunks from `TransportSession.ReadAudio`, runs `CallProgressDetector` + speaker-bleed check, and sends `{"realtimeInput": {"audio": {"mimeType": "audio/pcm;rate=16000", "data": "<base64>"}}}`.
   - **Downlink & `1.0x` Pacer:** Processes **every** part in `serverContent.modelTurn.parts`, pushing decoded `24kHz` PCM into an in-memory Go slice queue drained by a `20ms` `time.Ticker` (`960 bytes`/tick) into `TransportSession.WriteAudio`.
   - **Interruption:** When `serverContent.interrupted == true`, atomically empties the Go TX queue and calls `TransportSession.ClearOutput()`.
   - **Proactive `GoAway` & Resumption:** Records `sessionResumptionUpdate.newHandle` whenever `resumable == true`. When `goAway` arrives (`timeLeft`), dials a warm standby WebSocket passing `sessionResumption: {"handle": latestHandle}` and swaps connections cleanly between turns without dropping the phone leg.

### 6.3 Two-Tier Escalation Ladder & Closed 5-Tool Sandbox (`VC-5`)

As shown in the comparative audit of Meta Muse, xAI Grok Bot, and OpenClaw ([Research 29 §7](../research/voice-call-bridge.md)), ~80% of mid-call roadblocks are **option or constraint decisions** (*"Tuesday at 2 PM is booked; they have Wednesday at 10 AM or Thursday at 3 PM"*) where forcing the owner to grab headphones and speak out loud is unnecessary disruptive friction. Only ~20% require a **live human voice** (identity verification, anti-bot policy refusal, or sensitive Tier-3 payment/tax digits).

`LiveBridge` therefore exposes a closed 5-function `behavior: "NON_BLOCKING"` toolset separating **Tier 1 Silent Steering (`ask_owner`)** from **Tier 2 Live Audio Handoff (`request_voice_takeover`)**:

| Function | Arguments | Local Go Action |
| :--- | :--- | :--- |
| `send_dtmf` | `digits: string` (`^[0-9*#w]{1,16}$`), `reason: string` | Pauses TTS pacer, sends `audioStreamEnd: true`, calls `TransportSession.SendDTMF`, resumes listening. |
| `record_call_note` | `summary: string`, `outcome_status: string`, `confirmation_code?: string` | Scrubs via `redact.ScrubForUntrustedOutput` + `SanitizeAntiCue` and updates structured call outcome. |
| `ask_owner` *(Tier 1 — Silent Text/Button Relay)* | `question: string`, `options: []string` (`2..4` concrete choices) | Model tells callee *"One moment while I confirm that"* and stays on the line; Go emits a `TierInterrupt` card with 1-tap [RFC-0027](./0027-muse-proactive-actions.md) `DecisionOption` buttons (and accepts free-text `hq call steer --call=<id> --say="..."`). Owner's choice is injected back into Gemini 3.8 Live via `clientContent` (`role: "user"`) so the AI speaks the answer without the owner ever unmuting. |
| `request_voice_takeover` *(Tier 2 — Live Voice Handoff)* | `reason: string`, `rep_summary: string` | Used only when a live human voice is required (identity auth, anti-bot refusal, Tier-3 secret). Speaks a brief hold cue, sends an urgent `TierInterrupt` alert (`[HQ] Front Desk` + `:4242` + [RFC-0023](./0023-front-desk-channel-bridge.md) bridges), and hard-stops AI capture/TTS the instant the owner joins (or apologizes and hangs up after `45s` if unreachable). |
| `end_call` | `reason: string`, `final_summary: string` | Waits for queued farewell audio to finish playing (`generationComplete` + TX queue empty, capped at `4s`), then calls `TransportSession.Hangup(ReasonCompleted)`. |

---

## 7. Mandatory `hq propose` Outbound Approval Gate, Vault State & CLI

### 7.1 Built-In `voice_call` Policy Rule (`internal/approvals/policy.go`)

1. Add `"voice_call": true` to `CoreNonDisableablePackRules` and pin `voice_call` alongside `rsi_apply` to `InteractiveGatePropose` so every outbound call stages a cryptographic `Proposal` regardless of `interactive_preset` or `interactive_gate_mode`:
   ```go
   {
       ID:          "voice_call",
       Description: "Outbound phone calls via Continuity or PSTN voice transports",
       Mode:        ModeAlways,
       Commands: []string{
           `(?:\bhq\S*|\bcmd/hq/?)\s+call\s+(?:start|dial|worker)\b`,
           `\bopen\s+[^;&|\n]*\b(?:tel|facetime|facetime-audio):`,
           `\bosascript\b[^;&|\n]*(?:FaceTime|Phone|Notification\s+Center|tel:)`,
           `\bhq-macos-continuity-helper\b`,
           `\bapi\.twilio\.com/2010-04-01/Accounts/[^\s"']*/Calls\.json\b`,
       },
       AutoCategories: []string{"external_comms", "voice_call"},
       Source:         "builtin",
   }
   ```
2. Quarantined (`tainted`) sessions are denied `hq call propose` in `PreToolUse` (`NI-1`), ensuring untrusted emails/messages can never stage outbound phone calls.

### 7.2 `CallPlan` Schema, Markdown Preview & Detached Execution (`VC-2`, `VC-3`)

`hq call propose` validates destination safety (`VC-8`), writes `<vault>/private/voice/plans/<plan-id>.json` (`0600`), and stages a V2-hashed proposal (`ActionType: "voice_call"`, `PayloadSHA256: planSHA256`):

```json
{
  "plan_id": "cplan-1796494000-a1b2c3",
  "created_at": "2026-12-05T18:15:00Z",
  "transport": "macos-continuity",
  "destination_e164": "+18005550199",
  "callee_name": "Acme Dental Office",
  "opening_disclosure": "Hello, I am an automated assistant calling on behalf of Alex to check appointment availability next Tuesday.",
  "objective": "Ask for routine cleaning openings on Tuesday afternoon and hold a tentative slot if no deposit is required.",
  "allowed_context": ["Preferred window: Tue 1pm-4pm", "Callback number on file"],
  "model": "models/gemini-3.8-live",
  "max_duration_secs": 1800,
  "max_cost_usd": 1.00
}
```

Per `AGENTS.md` §4, the agent renders a mandatory markdown blockquote preview of the `CallPlan` and calls `ask_question` referencing `<prop-id>`. When `hq approve <prop-id> --sha256=<prefix>` executes `hq call start --plan=<plan-id> --plan-sha256=<sha256>`:
- `hq call start` atomically claims `<plan-id>.json` (`status: "claimed"`), verifies `SHA-256 == plan-sha256`, acquires `store.RankCalls` (`67`) on `<vault>/memory/calls.json` to ensure no conflicting Continuity call is active, spawns detached `hq call worker --call=<call-id>` (`Setpgid: true`), and exits `0` in `< 1s`.

### 7.3 Lock Hierarchy, Credential Guards & Monolith-Safe File Layout

- **Store Rank ([`internal/store/store.go`](../../internal/store/store.go)):** Assign `RankCalls Rank = 67` (between `RankDelegates = 66` and `RankTaint = 70`) protecting `<vault>/memory/calls.json` (`0600`), and register `"calls.json"` in `lockRankedVaultJSONFiles` ([`internal/ci/slop.go`](../../internal/ci/slop.go)).
- **Credential & TCB Guards:** Append `"voice"` to `protectedPrivateSubs` ([`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go)) and `reVaultPath` ([`internal/redact/redact.go`](../../internal/redact/redact.go)); add `"internal/voice/plan.go"` to `Ring0ProtectedPaths` ([`internal/rsi/tcb.go`](../../internal/rsi/tcb.go)); add `"call": true` to `validHQTopSubcmd` ([`internal/ci/harness.go`](../../internal/ci/harness.go)).
- **Monolith Ceiling Discipline (`Gate H5-F`):** Keep `cmd/hq/main.go` (`+2` LOC dispatch), `internal/hooks/hooks.go` (`0` LOC), and `internal/webui/webui.go` (`+3` LOC route mount) well below their ratcheted ceilings by placing new code in dedicated files:
  - `internal/ws/{ws.go,ws_test.go}`
  - `internal/voice/{transport.go,plan.go,dsp.go,mulaw.go,dtmf.go,tones.go,live.go,supervisor.go,continuity_darwin.go,continuity_stub.go,twilio.go,mock.go}`
  - `templates/voice/macos-continuity/main.swift`
  - `cmd/hq/call_cli.go`, `internal/hooks/voice_guards.go`, `internal/webui/calls.go`

### 7.4 CLI Surface

```sh
hq call init                                        # Interactive TTY setup for <vault>/private/voice/config.json (0600)
hq call use <macos-continuity|twilio-media-streams> # Swap active default CallTransport backend in 1 command
hq call setup --transport=macos-continuity          # Compile & SHA-256 pin HQContinuityHelper.app in private/trust.json
hq call doctor [--transport=...] [--json]           # Preflight active/selected CallTransport, credentials & audio readiness
hq call propose --to="+18005550199" --callee="..." \
  --goal="..." --disclosure="..." [--transport=...] [--max-duration=30m] [--max-cost=1.00]
hq call start --plan=<id> --plan-sha256=<hex>       # Approval-gated launcher (spawns detached worker in <1s)
hq call status [--call=<id>] [--json]               # Live state, elapsed duration, token/cost meter & live redacted transcript
hq call listen --call=<id> --on|--off               # Transport-agnostic "Listen In" audio toggle
hq call steer --call=<id> --say="..."               # Whisper a text instruction/answer for Gemini to speak on the live call
hq call takeover --call=<id> [--via=desktop|phone]  # Hard-stop AI capture/TTS & hand live voice to Desktop or Phone
hq call hangup --call=<id>                          # Immediate deterministic termination across any CallTransport
```

---

## 8. Post-Approval Implementation Roadmap (Phase 2A–2D)

| Phase | Milestone | Key Deliverables & Verification |
| :--- | :--- | :--- |
| **Phase 2A: Pure-Go Core, Approval Gate & Mock E2E** | Zero-dep `internal/ws` + `internal/voice` engine + Ring-0 gates | `internal/ws` (with `cdp_ws.go` migrated), `dsp`/`mulaw`/`dtmf`/`tones`, `LiveBridge` against `httptest` `BidiGenerateContent` server, `voice_call` policy & `PreToolUse` matrix tests, `RankCalls = 67`. |
| **Phase 2B: `macos-continuity` + `BlackHole 2ch` Prototype** | End-to-end desktop Continuity voice call | `templates/voice/macos-continuity/main.swift` (`ProcessTap` RX + `BlackHole 2ch` TX + `tel://` AX click + `S1`–`S5` hangup fusion), `hq call setup|doctor|takeover|hangup`, live Mac -> iPhone verification. |
| **Phase 2C: `twilio-media-streams` Driver & `:4242` Drawer** | Cloud PSTN parity on the identical `CallTransport` seam | `internal/voice/twilio.go` (`POST Calls.json`, `X-Twilio-Signature` + one-shot WSS token, `media`/`mark`/`clear`, Q.23 µ-law DTMF), `:4242` live call status & 1-click Hangup/Takeover drawer. |
| **Phase 2D: `CUJ-60` Regression Gate & Cost Telemetry** | Full CI harness & token observability integration | `TestCUJ60_VoiceCallApprovalGateBargeInAndTransportParity` + [`docs/product/0003-critical-user-journeys.md`](../product/0003-critical-user-journeys.md) sync (`Gate H5-E`), `hq obs` Live audio token/cost attribution. |

---

## 9. Locked Design Decisions

All Phase 1 UX and safety parameters are locked for Phase 2 implementation:

1. **Default Per-Call Safety Ceilings:** **`max_duration = 30m` (`1800s`)** and **`max_cost_usd = $1.00`** on `hq call propose` unless overridden via `--max-duration` / `--max-cost`.
2. **Call Audio While AI Works (`Quiet by Default + Listen In`):** Calls run **silently by default** (`monitor_audio_default = false`, `CATapDescription.muteBehavior = .mutedWhenTapped`) paired with a live redacted transcript and an instant **`Listen In`** toggle (`hq call listen --call=<id> --on|--off` / `:4242` drawer button) to eavesdrop on demand without interrupting meetings or music.
3. **Two-Tier Escalation + Hybrid Dual-Path Voice Takeover (`Mac + iPhone`):**
   - **Tier 1 (`~80%` — Option/Constraint Decisions):** Handled silently via **`ask_owner`** (1-tap `DecisionOption` buttons in chat/`:4242`) and **`hq call steer`**, injecting the owner's choice into Gemini 3.8 Live (`clientContent`) so the AI speaks the answer.
   - **Tier 2 (`~20%` — Human Voice Required):** Supports **both** 1-click **`[Take Over on Mac]`** (`hq call takeover`, restoring the saved pre-call Mac microphone and unmuting Mac audio) **and** automatic yield when the owner taps the active Continuity green call pill on their **iPhone** (`VC-9`, `VC-10`), immediately closing the Gemini Live WebSocket and stopping all AI capture/TTS.
