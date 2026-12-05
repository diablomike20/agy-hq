# Research 29: Gemini Live Voice-Call Bridge — Pure-Stdlib Architecture, macOS Continuity + BlackHole Audio Topology, Approval Safety & Pluggable PSTN Transports

- **Status:** Complete
- **Date:** 2026-12-05
- **Companion RFC:** [RFC-0034: Gemini Live Voice-Call Bridge & Pluggable Call Transport Architecture](../design/0034-voice-call-bridge.md)
- **Prior Specs Reviewed:** [ADR-0002](../decisions/0002-go-microkernel-binary.md), [ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md), [RFC-0003](../design/0003-approval-bound-execution.md), [RFC-0008](../design/0008-gchat-integration.md), [RFC-0011](../design/0011-ci-pipeline-and-regression-harness.md), [RFC-0017a](../design/0017a-connector-protocol-and-watcher-engine.md), [RFC-0017b](../design/0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](../design/0017d-enterprise-extensibility-and-portability.md), [RFC-0018](../design/0018-always-on-agent-runtime-hardening.md), [RFC-0021](../design/0021-customizable-approval-policy-and-ux.md), [RFC-0023](../design/0023-front-desk-channel-bridge.md), [RFC-0026](../design/0026-declarative-scoped-delegates.md), [RFC-0033](../design/0033-nightly-consolidation-hardening.md)

---

## 1. Executive Summary & Scope

Outbound voice calls—scheduling appointments, checking business inventory or service status, navigating keypad IVRs, and waiting through hold queues—remain a major operational gap in `agy-hq`. Cloud PSTN carriers (Twilio, Telnyx) provide headless scale and server-grade call control, but starting a prototype purely on cloud PSTN introduces upfront carrier KYC/A2P registration friction, public WSS tunnel ingress requirements, per-minute PSTN + media charges, and unfamiliar VoIP caller IDs that many businesses screen or block.

By contrast, prototyping **Mac -> iPhone Continuity + `BlackHole 2ch` virtual audio + Gemini Live API (`gemini-3.8-live`) first**—behind a **transport-agnostic `CallTransport` abstraction**—delivers an immediate `$0/min` carrier prototype using the owner's existing cellular line and trusted mobile Caller ID, with zero public ingress ports. When cloud PSTN scale or away-from-desk operation is needed later, **Twilio Media Streams** plugs into the exact same session engine, approval gate, resampler/DSP pipeline, and PII redaction boundary as a second transport implementation.

This study audits five technical areas required before authoring [RFC-0034](../design/0034-voice-call-bridge.md):

1. **Pure-Go Stdlib Compliance (`ADR-0002` / CI Gate `H4-A`):** Keeping `go.mod` at `0` external dependencies while handling TLS WebSockets, real-time PCM resampling/DSP, and macOS CoreAudio + Continuity automation.
2. **macOS FaceTime / Phone Continuity + `BlackHole 2ch` Signal Path:** `tel:` URI initiation, avoiding the single-BlackHole digital feedback & FaceTime gain-collapse bugs via CoreAudio Process Taps (`AudioHardwareCreateProcessTap`), echo/VAD/barge-in queue flushing, and multi-signal hangup detection.
3. **Gemini Live API (`gemini-3.8-live`) Raw WebSocket Protocol & Private Vault Auth:** Handshake, `16kHz`/`24kHz` PCM framing, `contextWindowCompression` cost bounding, `sessionResumption` across ~10-minute WebSocket lifetimes, `<vault>/private/voice/` secret isolation, and untrusted-audio prompt-injection quarantine (`NI-1`).
4. **Mandatory `hq propose` Outbound Approval Gating:** Preventing unapproved dialing across CLI, URI schemes, and AppleScript while avoiding [`internal/approvals/approvals.go`](../../internal/approvals/approvals.go)'s `120s` synchronous execution timeout (`defaultApprovalExecTimeout`).
5. **Pluggable Transport Seam for Twilio Media Streams:** Mapping `8kHz` `G.711 µ-law` WebSocket media, `mark`/`clear` barge-in primitives, in-band ITU-T Q.23 DTMF, and `X-Twilio-Signature` verification onto the shared `CallTransport` interface.

---

## 2. Investigation 1: Preserving `go.mod` Pure Go Stdlib (`ADR-0002` / Gate `H4-A`)

[`internal/ci/harness.go`](../../internal/ci/harness.go) (`checkGateH4AGoContract`, `L924–952`) fails CI if [`go.mod`](../../go.mod) contains any `require` directive or if `go.sum` exists. A voice-call bridge requires two capabilities typically pulled from third-party libraries: (a) bidirectional RFC 6455 WebSockets (`wss://` client for Gemini Live and `wss://` server upgrade for Twilio Media Streams), and (b) low-latency macOS CoreAudio device capture/playback + Continuity UI control.

### 2.1 Comparison of Four Candidate Architectures

| Architecture Option | `go.mod` Deps | `CGO_ENABLED=0` Static `bin/hq` | Secret & Ring-0 Isolation | Barge-In Flush Latency | Reuse for Twilio Media Streams | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A. Split-Plane Hybrid:** Pure-Go Stdlib Core (`internal/ws` + `internal/voice` DSP/Session/Gates) + Thin Zero-Network Swift Helper (`hq-macos-continuity-helper`) | **`0`** | **Yes (`100%`)** | **Highest** (`GEMINI_API_KEY` stays in Go; helper has `0` env secrets & `0` network sockets, SHA-256 pinned in `private/trust.json`) | **`< 15ms`** (direct `AudioUnitReset` via control pipe) | **`~90%` code shared** (Twilio runs 100% in pure Go stdlib with zero helper process) | **Selected** |
| **B. Full Python / Node.js Sidecar** (`google-genai` / `@google/genai` + `sounddevice` / `portaudio`) | `0` | Yes | **Weak** (requires passing `GEMINI_API_KEY` and raw call context into external Python/Node runtime + pip/npm supply chain) | `30–80ms` | Low (requires rewriting or running sidecar for cloud calls too) | Rejected |
| **C. In-Process `cgo` CoreAudio & `ApplicationServices` inside `bin/hq`** | `0` | **No** (breaks `CGO_ENABLED=0` & complicates Linux CI) | Medium (attaches macOS audio/accessibility TCC entitlements directly to `bin/hq`) | `< 10ms` | High | Rejected |
| **D. Shell Pipeline (`ffmpeg -f avfoundation` / `sox` + `osascript`)** | `0` | Yes | High | **Poor (`100–250ms` pipe buffer tail; cannot call `AudioHardwareCreateProcessTap`)** | Medium | Fallback smoke-test only |

### 2.2 Codebase Audit: Generalizing `internal/gchat/cdp_ws.go` into `internal/ws`

Inspection of [`internal/gchat/cdp_ws.go`](../../internal/gchat/cdp_ws.go) (`L762–933`) shows `agy-hq` **already implements pure-stdlib RFC 6455 client handshakes and frame encoding/decoding** (`computeWSAccept`, `writeWSFrame`, `writeWSControlFrame`, `readWSFrame`) in ~170 lines of Go using `net`, `bufio`, `crypto/rand`, `crypto/sha1`, `encoding/base64`, and `encoding/binary`.

However, `cdp_ws.go` was written for short-lived loopback `ws://127.0.0.1` request/response RPCs and has five specific gaps for long-lived `wss://` media streaming:

1. **Plain TCP Only (`net.DialTimeout`):** `cdp_ws.go:771` dials raw TCP on port `80`. Gemini Live requires TLS 1.3 (`crypto/tls.DialWithDialer` with SNI `generativelanguage.googleapis.com:443` and custom HTTP headers such as `x-goog-api-key`).
2. **No Fragmented Frame Reassembly (`FIN=0` / `opcode 0x0`):** `readWSFrame` (`cdp_ws.go:892–933`) ignores the `FIN` bit (`b2[0] & 0x80`) and treats every frame as standalone. Gemini `BidiGenerateContentServerMessage` payloads containing `24kHz` PCM chunks + transcripts regularly span multiple TCP/WS fragments (`32–64 KB`) and must accumulate `opcode 0x0` continuation frames until `FIN == 1` while still servicing interleaved control frames (`0x8` close, `0x9` ping, `0xA` pong) per RFC 6455 §5.4–5.5.
3. **Concurrent Read/Write Serialization:** Bidirectional audio sends `20ms` input frames continuously on one goroutine while receiving model audio and replying to server `Ping` frames on another. `internal/ws.Conn` needs a write `sync.Mutex` so client-masked frames never interleave bytes on the underlying `tls.Conn`.
4. **Server-Side `http.Hijacker` Upgrade & Unmasked Server Frames:** Per RFC 6455 §5.1, client-to-server frames MUST be masked (`0x80`), whereas server-to-client frames MUST NOT be masked (`0x00`). Supporting an `UpgradeHTTP(w http.ResponseWriter, r *http.Request)` constructor in `internal/ws` enables both the Phase 2C Twilio Media Streams WSS server and deterministic `httptest.Server` mock Gemini Live servers in CI.

### 2.3 Pure-Go Audio Codec & DSP Budget

All sample-rate conversion and telephony signaling needed by both Continuity and Twilio fit in ~350 LoC of pure Go stdlib (`math`, `encoding/binary`):

- **Resampling:** Windowed-sinc FIR + linear polyphase resampler supporting `48kHz -> 16kHz` (`3:1` decimation with `7.5kHz` low-pass anti-aliasing cutoff), `24kHz -> 48kHz` (`1:2` upsampling), `8kHz -> 16kHz` (`1:2` upsampling for Twilio inbound), and `24kHz -> 8kHz` (`3:1` decimation with `3.7kHz` cutoff for Twilio outbound). CPU cost on Apple Silicon M-series is `< 40 µs` per `20ms` frame.
- **G.711 µ-law (`audio/x-mulaw`):** Exact ITU-T G.711 `pcm16 <-> mulaw8` conversion via a `256`-entry `int16` decode lookup table and branchless exponent/mantissa encoder (~60 LoC, `0` allocations).
- **ITU-T Q.23 In-Band DTMF & Goertzel Call-Progress Tones:** Dual-sine synthesis (`697/770/852/941 Hz` row + `1209/1336/1477/1633 Hz` column at `-12 dBFS` per tone, `160ms` mark / `80ms` space) and 8-bin sliding Goertzel power detectors (`440`, `480`, `620`, `913.8`, `985.2`, `1370.6`, `1428.5`, `1776.7 Hz`) for ringback, busy, fast-busy reorder, and SIT intercept detection.

### 2.4 Zero-Network Swift `.app` Bundle, LaunchServices TCC Isolation & Epoch-Framed `AF_UNIX` IPC

On macOS (`darwin`), copying a bare Mach-O binary into `private/exec-cache/` strips `Info.plist` (`NSAudioCaptureUsageDescription`, `NSMicrophoneUsageDescription`) and attributes macOS TCC grants to the parent app (`Antigravity.app` or `Terminal.app`), which would unsafely expose `AXUIElement` to agent shell commands. Instead, `hq call setup --transport=macos-continuity` compiles the embedded Swift source (`templates/voice/macos-continuity/main.swift`, ~650 LoC) via `/usr/bin/xcrun swiftc -O` into `<vault>/private/voice/bin/HQContinuityHelper.app` (`com.agyhq.continuity-helper`), signs it with a persistent local Keychain certificate (`agy-hq-continuity-local` so TCC grants survive upgrades), and stages a `TrustedTarget` pin via `StageTrustProposal` (`rsi_apply` human approval).

At runtime, Go verifies every file inside `HQContinuityHelper.app` + `codesign --verify --strict` **in place** and launches it via LaunchServices (`/usr/bin/open -n -a <BundlePath> --args --sock=<0600-unix-socket>`), verifying peer UID/PID (`LOCAL_PEERCRED`). Audio and control share a single epoch-framed `AF_UNIX` stream (`{kind, epoch, seq, len}`): RX writes from CoreAudio `IOProc` use a non-blocking drop-oldest ring, TX pacing is driven by `20ms` helper HAL pull-credit grants (zero clock drift), and `clear_output` bumps `epoch` so in-flight kernel socket bytes from prior epochs are dropped with `0ms` stale tail.

---

## 3. Investigation 2: macOS Continuity `tel:` Dialing, `BlackHole 2ch` Routing, Echo/VAD/Barge-In & Hangup Heuristics

### 3.1 Continuity Dialing Flow on macOS 15 (Sequoia) & macOS 26 (Tahoe)

Empirical verification on macOS 26 (`26.6.2`) shows both `/System/Applications/FaceTime.app` and `/System/Applications/Phone.app` are present, coordinated underneath by Apple's private `TelephonyUtilities.framework` daemon **`callservicesd`** and media engine **`avconferenced`**.

1. **System Prerequisites:** Mac and iPhone signed into the same Apple Account on the same Wi-Fi subnet with Bluetooth enabled; iPhone *Settings -> Apps -> Phone -> Calls on Other Devices* enabled; Mac FaceTime/Phone *Calls From iPhone* enabled.
2. **Mandatory macOS Anti-Toll-Fraud Confirmation Prompt:** Invoking `NSWorkspace.shared.open(URL(string: "tel://+18005550199")!)` **never dials immediately**. By OS security design, macOS stages a confirmation UI—either a **Notification Center** banner (`application process "Notification Center"`) with a `"Call"` action button, or a foreground confirmation sheet inside `Phone.app` / `FaceTime.app`.
3. **Bounded Post-Approval `AXUIElement` Click-Through:** Because `hq` has *already* obtained cryptographic human approval via `hq propose` + `ask_question` -> `hq approve`, requiring a second manual desktop mouse click would break remote/mobile Antigravity Remote Control initiation. The Swift helper therefore polls the `AXUIElement` tree of `"Notification Center"`, `"Phone"`, and `"FaceTime"` for up to `5.0s` immediately after opening the `tel://` URL, verifies that the UI text contains the normalized last-4 digits of the approved E.164 target (preventing race clicks on unrelated incoming banners), and dispatches `AXUIElementPerformAction(..., kAXPressAction)` on the `"Call"` button exactly once.

### 3.2 Avoiding the Single-`BlackHole 2ch` Loopback & FaceTime Gain-Collapse Traps

A naive setup that sets **both** FaceTime/Phone Input and Output (or a macOS Multi-Output Device) to `BlackHole 2ch` fails for three distinct acoustic and CoreAudio reasons:

1. **100% Digital Bus Loopback:** `BlackHole 2ch` is a zero-latency pass-through ring buffer: every sample written to Output Channels `1–2` appears instantaneously on Input Channels `1–2`. Sharing a single `BlackHole 2ch` device across both directions loops remote caller speech straight back into FaceTime's microphone and feeds Gemini's own `24kHz` speech straight back into Gemini's `16kHz` input stream.
2. **FaceTime / `avconferenced` Loopback Gain Suppression:** When `avconferenced` detects a Continuity call routed through a Multi-Output virtual loopback containing the active input driver, its internal feedback-protection limiter aggressively attenuates microphone and speaker gain toward `-60 dBFS` (near-silence).
3. **macOS Control Center *Voice Isolation* Clipping:** When FaceTime/Phone Mic Mode is set to *Voice Isolation* (neural human-voice extractor) rather than *Standard*, synthetic PCM without natural room tone—and especially dual-tone DTMF digits—can be gated or distorted.

#### Selected Asymmetric Audio Architecture (`ProcessTap` RX + `BlackHole 2ch` TX)

```mermaid
flowchart LR
    subgraph PSTN["iPhone Cellular Continuity"]
        SIM["iPhone Cellular Modem"]
        AVC["macOS avconferenced /\nFaceTime / Phone.app\n(Mic Mode: Standard)"]
        SIM <-->|"Continuity Relay"| AVC
    end

    subgraph HAL["macOS CoreAudio HAL (Zero Digital Cross-Talk)"]
        TAP["Private CATapDescription +\nAudioHardwareCreateProcessTap\n(RX Tap on avconferenced PID)"]
        BH2["BlackHole 2ch (BlackHole2ch_UID)\nUsed EXCLUSIVELY for TX Uplink\n(48kHz Stereo Ring Buffer)"]
    end

    subgraph Helper["hq-macos-continuity-helper (Swift, 0 Network)"]
        DEC["48kHz f32 -> 16kHz s16le\n+ RMS Liveness Meter"]
        RING["Paced 20ms TX Ring Buffer\n(24kHz s16le -> 48kHz f32)\n+ <10ms AudioUnitReset Flush"]
    end

    subgraph GoCore["bin/hq (internal/voice, Pure Go Stdlib)"]
        ENG["LiveBridge + Resampler\n+ Goertzel / Q.23 DTMF\n+ Approval & PII Gate"]
    end

    AVC -->|"Speaker Render Stream"| TAP --> DEC -->|"fd 3 (16kHz PCM)"| ENG
    ENG -->|"fd 4 (24kHz PCM)"| RING --> BH2 -->|"Selected Mic Input"| AVC
```

- **Downlink (`RX`: Caller -> Gemini):** Uses macOS 14.2+ **`CATapDescription` + `AudioHardwareCreateProcessTap`** (`CoreAudio/AudioHardwareTapping.h`) attached to a private `AudioAggregateDevice` (`kAudioAggregateDeviceIsPrivateKey: true`, `kAudioAggregateDeviceTapListKey`). By tapping `avconferenced` / `FaceTime` / `Phone` process audio directly (`muteBehavior = .mutedWhenTapped` in silent mode, or `.unmuted` when the user opts into live headphone monitoring via `--monitor-audio`), **macOS System Output never switches to BlackHole**, avoiding Multi-Output gain suppression completely.
- **Uplink (`TX`: Gemini -> Caller):** Uses **`BlackHole 2ch` (`BlackHole2ch_UID`) solely in one direction**—helper writes `48kHz` PCM into `BlackHole 2ch` Output, and FaceTime/Phone's Audio Input is bound to `BlackHole 2ch` Input. Nothing else reads `BlackHole 2ch`, yielding `$-\infty\text{ dB}$` digital cross-talk.
- **TCC Silence Preflight (`CATapDescription` Gotcha):** On macOS, `AudioHardwareCreateProcessTap` returns `noErr` (`0`) even when *System Audio Recording* permission is denied, silently delivering `0.0` samples. `hq doctor --voice` and preflight verify `AXIsProcessTrusted()` and run a `150ms` CoreAudio tap non-zero noise/loopback probe before placing live calls.
- **Documented Dual-Driver Fallback (`BlackHole 2ch` TX + `BlackHole 16ch` RX):** If an operator prefers explicit virtual devices without Process Tap TCC permissions, installing `blackhole-16ch` alongside `blackhole-2ch` provides two physically separate CoreAudio ring buffers (`BlackHole 2ch` = Mic TX, `BlackHole 16ch` = Output RX) via `--rx-device="BlackHole16ch_UID"`.

### 3.3 Echo Defense, VAD & Sub-50ms Barge-In Handling

1. **Paced Real-Time Output Buffering (Critical Gemini Live Requirement):** Per the official `BidiGenerateContentServerContent` specification, Gemini generates output audio *"as quickly as possible, and not in real time."* If Go writes 6 seconds of generated `24kHz` PCM directly into an OS pipe, the OS/CoreAudio buffer absorbs seconds of future speech that cannot be cancelled cleanly when the callee interrupts. Instead, `internal/voice` holds generated audio in an in-memory **Go TX Frame Queue** and releases frames at `1.0x` wall-clock pace (`960 bytes` every `20ms`), keeping at most `60–80ms` (`3–4` frames) buffered inside the Swift `AudioUnit` ring buffer.
2. **Two-Stage Barge-In Flush (`< 50ms` End-to-End):**
   - **Stage 1 (Local Instant Ducking / Pre-Flush):** If local RX energy exceeds `-26 dBFS` with speech-band zero-crossing density (`300–3400 Hz`) for `>= 120ms` while Gemini is speaking (and `ProcessTap` is isolated or exceeds the `+9 dB` speaker-bleed margin), Go immediately pauses dequeuing TX frames so Gemini does not talk over the human while the network round-trip to Google's server VAD completes.
   - **Stage 2 (Authoritative Server `interrupted: true`):** Upon receiving `{"serverContent": {"interrupted": true}}`, Go drops all unplayed frames from the Go TX Frame Queue and writes `{"op":"clear_output"}` to the helper (`TransportSession.ClearOutput()`), invoking `AudioUnitReset` to zero the `60ms` tail in `< 10ms`.
3. **VAD Tuning for Telephony:** Configure `realtimeInputConfig.automaticActivityDetection` with `activityHandling: "START_OF_ACTIVITY_INTERRUPTS"`, `prefixPaddingMs: 200`, and `silenceDurationMs: 550` (slightly longer than desktop chat's `300ms` so natural telephone breath pauses or PSTN codec comfort-noise dips do not prematurely cut off the counterparty mid-sentence). When muting uplink audio locally (e.g., during DTMF tone injection or human takeover), send `{"realtimeInput": {"audioStreamEnd": true}}` per Hybrid VAD best practices.

### 3.4 Multi-Signal Call-State & Hangup Detection Heuristics

Unlike cloud SIP/PSTN carriers that send deterministic RFC 3261 `200 OK` and `BYE` webhooks, macOS Continuity exposes **no public CallKit `CXCallObserver` delegate to third-party macOS CLI apps**, and `FaceTime.app` / `Phone.app` often remains running in the background after a call ends (making naive `pgrep FaceTime` checks unreliable).

To achieve reliable state transitions (`DIALING -> RINGING -> CONNECTED -> ENDED`) without false hangups during silent hold queues, `macos-continuity` fuses **five independent local signals**:

| Signal | Mechanism | Transitions Detected | Failure Mode Covered |
| :--- | :--- | :--- | :--- |
| **`S1` TelephonyUtilities Log Stream** | Filtered `log stream --style ndjson --predicate 'subsystem == "com.apple.TelephonyUtilities"'` inside helper (matching state tokens only; zero PII logged) | `DIALING -> RINGING -> CONNECTED -> ENDED(remote_hangup \| busy \| failed)` | Catches exact `callservicesd` `TUCall` disconnect events even when `FaceTime.app` stays open in background |
| **`S2` AX Call-Control Banner / Window** | `AXUIElement` inspection of active Continuity call banner/window (`"End"` button + `MM:SS` duration label / `"Call Failed"` label) | Confirms `CONNECTED` when `MM:SS` ticks `00:01`; detects `ENDED` within `500ms` when active call banner disappears while previously `CONNECTED` | Works even if macOS unified log predicates change across minor OS point releases |
| **`S3` CoreAudio Process Stream State** | `kAudioDevicePropertyDeviceIsRunningSomewhere` on `avconferenced` + ProcessTap callback cadence | Confirms media path active; corroborates `ENDED` (`1.5s` grace) when `avconferenced` stops voice IO | Distinguishes an active silent hold queue (`IO running == 1`) from a dead call (`IO running == 0`) |
| **`S4` Goertzel Call-Progress Tones** | Pure-Go 8-bin sliding Goertzel detector on `16kHz` RX PCM | `440+480 Hz` (`2s/4s`) -> `RINGING`; `480+620 Hz` (`0.5s/0.5s` × 3) -> `ENDED(busy)`; `480+620 Hz` (`0.25s/0.25s` × 4) -> `ENDED(reorder)`; SIT tri-tone -> `ENDED(intercept)` | Catches carrier in-band busy/intercept tones before `callservicesd` times out |
| **`S5` Hard Watchdog Timers** | Go supervisor wall-clock timers (`ring_timeout = 45s`, `dead_air_timeout = 30s` when `RMS == -96 dBFS` & `S3 == 0`, `max_duration = CallPlan.MaxDurationSecs`) | Unconditional `Hangup()` (`kAXPressAction` on `"End"` + helper kill) | Guarantees bounded call duration and prevents zombie sessions if iPhone walks out of Bluetooth/Wi-Fi Continuity range |

---

## 4. Investigation 3: Gemini Live API (`gemini-3.8-live`) Streaming, Auth & Vault Isolation

### 4.1 Verified Endpoint, Handshake & Audio Protocol

Cross-checking the upstream Gemini Live API documentation confirms the following production protocol invariants:

- **Models:**
  - **`models/gemini-3.8-live`** *(Default)*: Lowest-latency audio-to-audio model with built-in interleaved reasoning, permanent proactive audio, asynchronous tool calling (`behavior: "NON_BLOCKING"`), and full-session `clientContent` context updates. **Important Gemini 3.8 migration constraints:** `thinkingConfig` / `thinkingLevel` MUST be omitted on `gemini-3.8-live` (supported only on `models/gemini-3.8-live-extended-thinking`), `proactiveAudio: false` MUST NOT be set (returns an error), `enableAffectiveDialog` is removed, and `responseModalities` MUST be `["AUDIO"]` only (pairing with `inputAudioTranscription: {}` and `outputAudioTranscription: {}` for text transcripts).
  - **`models/gemini-3.8-live-extended-thinking`** *(Opt-in `--thinking=low|medium|high`)*: Streams natural spoken conversational fillers while performing multi-step background reasoning; turn completion is tracked via `serverContent.interactionStatus` (`"IN_PROGRESS"` vs `"IDLE"`) rather than `turnComplete` alone.
- **WebSocket Endpoint & Header Auth:**
  - URL: `wss://generativelanguage.googleapis.com/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent`
  - Authentication: While browser/quickstart snippets pass `?key=YOUR_API_KEY` in the query string, server-side Go TLS WebSockets SHOULD pass **`x-goog-api-key: <API_KEY>` in the HTTP Upgrade request headers** so the secret never appears in URL structs, panic traces, or HTTP error wrappers (`net/url.Error` prints raw URLs!). Ephemeral tokens (`BidiGenerateContentConstrained?access_token=...`) are unnecessary because `bin/hq` connects directly from the trusted host rather than an untrusted browser.
- **Message Sequence:**
  1. Client sends `{"setup": { ... }}` (`BidiGenerateContentSetup`) as the **first and only setup message**, then blocks audio transmission until receiving `{"setupComplete": {}}`.
  2. Client streams `20ms` chunks (`640 bytes` raw -> `856 chars` base64) via `{"realtimeInput": {"audio": {"mimeType": "audio/pcm;rate=16000", "data": "<base64>"}}}` (never using the deprecated `mediaChunks` array).
  3. Server emits `BidiGenerateContentServerMessage` events where a single `serverContent` message can carry **multiple `modelTurn.parts` (`inlineData` at `audio/pcm;rate=24000`) alongside `inputTranscription`, `interimInputTranscription`, `outputTranscription`, `interrupted`, `generationComplete`, `turnComplete`, and `interactionStatus`**—requiring the client loop to inspect every field on every frame.

### 4.2 Session Longevity, Context Compression & Paid-Tier Cost Math

| Parameter | Uncompressed Default | With `contextWindowCompression` + `sessionResumption` |
| :--- | :--- | :--- |
| **Max Audio-Only Session Length** | `15 minutes` hard server cutoff | **Unlimited** (up to `CallPlan.MaxDurationSecs`) |
| **Single WebSocket Connection Lifetime** | `~10 minutes` (`goAway` sent with `timeLeft` before `ABORTED`) | Seamless reconnect using latest `sessionResumptionUpdate.newHandle` (when `resumable == true`; token valid `2h`) |
| **Audio Token Accumulation Rate** | `~25 tokens/sec` (`~1,500 tokens/min`) | Trigger at `24,000` tokens -> sliding window trims to `12,000` tokens (preserving `systemInstruction`) |
| **Paid-Tier Unit Pricing (`gemini-3.8-live`)** | Input audio: `$3.00 / 1M` (`~$0.005/min`) · Output audio: `$12.00 / 1M` (`~$0.018/min`) · Text in/out: `$0.75 / $4.50` per `1M` | **Paid Tier required** so Google Terms of Service guarantee `Used to improve our products = No` (zero training on call audio) |

Because Live API re-bills active context window tokens on every conversational turn (`12k–24k` retained tokens × `N` turns can reach `$3–$8` over 100+ turns if noisy hold music triggers spurious `START_SENSITIVITY_HIGH` turns), `LiveBridge` pairs `contextWindowCompression` (`24k/12k`) + `sessionResumption: {"transparent": true}` with **real-time `usageMetadata` cost metering** (graceful wrap-up at `85%` of `max_cost_usd = $1.00`) and a **local DSP Hold Mode** that gates continuous uplink audio during hold music / non-speech queues until speech-band energy breaks hold.

### 4.3 Optional Personal Voice Replication (`--voice=my-voice`) vs. Native Live (`--voice=assistant`)

Upstream Gemini 3.8 documentation confirms **Voice Replication (`POST /v1beta/voices`, `type: "replicated"`)** is supported on **`gemini-3.8-flash-tts` and `gemini-3.8-flash-lite-tts`** (requiring Paid Tier, a `10–30s` `24kHz` mono `source_audio` WAV, and a `consent_audio` WAV reciting the verbatim consent statement in any of 30 locales such as `en-US` or `zh-CN`), whereas `models/gemini-3.8-live` uses studio `prebuiltVoiceConfig` voices (`Puck`, `Kore`, `Orus`, etc.):

- **Zero-Cloud Biometric Persistence (`store=false` Default):** Calling `POST /v1beta/voices` with `store: false` returns an encrypted client-managed **`voicekey_...`** (`7-day` TTL) with **zero server-side biometric profile stored by Google**. `hq` stores `source.wav`, `consent.wav`, and `voicekey_...` inside `<vault>/private/voice/persona/` (`0600`) and automatically renews `voicekey_...` when `< 24h` remains—no re-recording required.
- **Clean `SpeechEngine` Abstraction:** `gemini-3.8-flash-lite-tts` with `stream: true` emits **headerless `24kHz` `audio/l16` mono PCM**—the exact canonical output format of `models/gemini-3.8-live`. Abstracting `SpeechEngine` (`NativeLiveEngine` @ `~350ms` turn latency vs. `ReplicatedVoiceEngine` chaining `gemini-3.5-transcribe-live` + `gemini-4-hydrogen` + clause-streamed `gemini-3.8-flash-lite-tts` `voicekey_...` @ `~550–750ms` turn latency) lets every `CallTransport` (`macos-continuity` and `twilio-media-streams`) support `--voice=my-voice` with zero transport changes, while still speaking a non-deceptive opening AI disclosure and blocking `my-voice` on `bank`/`gov` lines (where SynthID-watermarked synthetic clones risk triggering `Pindrop`/`Nuance` voice-biometric fraud locks).

### 4.4 Private Credential Vault (`local/private/voice/`), CIPA/TCPA Consent & `NI-1` Quarantine

1. **LLM-Invisible Secret Storage:** Store the Google AI Studio Paid-Tier API key (and later Twilio `account_sid` / `auth_token`) in `<vault>/private/voice/config.json` (`0600` file inside `0700` directory, initialized via `hq call init` reading from interactive TTY or stdin—never CLI flags visible in `ps` or Antigravity transcripts). Adding `"voice"` to `protectedPrivateSubs` in [`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go) (`L23–26`) and `reVaultPath` in [`internal/redact/redact.go`](../../internal/redact/redact.go) (`L27`) mechanically blocks all `read_file`, `grep_search`, and shell access across every LLM session.
2. **Quarantining Untrusted Counterparty Speech & Authenticated `toolResponse` Steering (`NI-1`):** Everything spoken by the remote party on a phone call is **untrusted external ingress** ([RFC-0026](../design/0026-declarative-scoped-delegates.md) `NI-1`):
   - The `LiveBridge` exposes **only** a closed 5-tool `NON_BLOCKING` schema (`send_dtmf`, `record_call_note`, `ask_owner`, `request_voice_takeover`, `end_call`), delivering owner steering **strictly via `BidiGenerateContentToolResponse`** (never `clientContent` `role: "user"`, which would share the counterparty's role and allow voice spoofing).
   - Transcripts are spoken-digit/PAN/SSN/phone scrubbed (`internal/voice/scrub.go`) and stored in `<vault>/private/voice/transcripts/<id>.jsonl` (`0600`); reading transcripts via `hq call transcript` marks the caller LLM session `tainted`.
   - Because streaming audio to a cloud model and persisting transcripts still implicates `Cal. Penal Code §§ 631–632.7` (CIPA) and `FCC 24-17` (TCPA artificial voice), `CallSupervisor` prepends a fixed, non-editable opening disclosure covering both **automated AI assistant identity** and **live transcription notice**, hanging up politely if the callee objects.

---

## 5. Investigation 4: In-Binary Approval Proof & Non-Blocking `Setsid` Worker

Placing a phone call is an irreversible real-world external side effect. Adversarial review of [`internal/approvals/`](../../internal/approvals/) and [`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go) surfaced four critical requirements:

1. **In-Binary `HQ_APPROVAL_EXEC_*` Proof + `{{payload_file}}` Zero-TOCTOU:** Shell regexes alone can be bypassed via symlinked binaries, Python `subprocess.run`, or case variations, and `config.yaml` could set `mode: never`. `voice_call` is therefore hard-coded in Go (`Ring0ProposeOnlyRuleIDs` at `pre_tool.go:418, 564, 719`), `ApproveProposal` requires canonical `CommandArgv` `["hq", "call", "start", "--plan-file={{payload_file}}"]` (rejecting generic `hq propose --type=voice_call --cmd=...`), mints a single-use `HQ_APPROVAL_EXEC_*` capability (`presence.go:580`), deletes the payload file before exec, and pipes verified `CallPlan` bytes over `/dev/fd/3`. `hq call start` verifies & consumes the capability in-binary.
2. **Preventing `cmd.CombinedOutput()` Grandchild Hang (`approvals.go:806`):** `ApproveProposal` uses `cmd.CombinedOutput()` (`120s` timeout), which blocks `Wait()` if a detached worker inherits stdout/stderr pipes. `hq call start` therefore spawns `hq call worker` with `Setsid: true`, `Stdin: /dev/null`, and `O_CLOEXEC` log fds (`<vault>/private/voice/run/<id>.log`), returning in `< 500ms` under a `RankCalls = 38` (`< RankEvents = 40`) heartbeat lease in protected `calls.json`.
3. **Canonical Destination & Timezone Firewall:** Strip postdial `,`/`;`/`w` and vanity letters before E.164 validation; block emergency (`911`/`933`/`112`/`999`/`988`/`000`), `N11` (`211`–`811`), `+1900*`/`+1976*`, high-risk NANP international/premium area codes (`809`/`829`/`849`/`876`/`284`/`473`/`649`, etc.), and calls outside `08:00–20:00` callee local time unless `--allow-off-hours` was explicitly approved (`NotAfter = 30m`).

---

## 6. Investigation 5: Pluggable Transport Interface for Twilio Media Streams

To ensure Phase 2C (`twilio-media-streams`) requires **zero** changes to `LiveBridge`, `CallSupervisor`, `CallPlan`, CLI verbs, or approval hooks, the `CallTransport` registry normalizes audio to Gemini Live's native rates (`16kHz` mono `s16le` inbound, `24kHz` mono `s16le` outbound) and routes worker IPC over `0600` `<call-id>.sock`:

| Capability | `macos-continuity` (Phase 2B Prototype) | `twilio-media-streams` (Phase 2C Drop-In Swap) | `loopback-mock` (Deterministic CI) |
| :--- | :--- | :--- | :--- |
| **Activation / Swap** | `hq call use macos-continuity` (`ExclusiveHostAudio: true`) | `hq call use twilio-media-streams` (`ExclusiveHostAudio: false`, parallel calls supported) | `--transport=loopback-mock` in unit/CUJ tests |
| **Call Initiation** | `tel://` open + post-approval `AXUIElement` `"Call"` press via `HQContinuityHelper.app` | Callee placed in TwiML `<Conference>` (no `TimeLimit` cut on human leg) + AI participant leg (`TimeLimit`, `<Connect><Stream>`) | Instant in-memory session creation |
| **Inbound Audio (`-> 16kHz s16le`)** | Dynamic-format `ProcessTap` (`16k/24k/48k`) -> `16kHz s16le` over `AF_UNIX` | WSS `media.payload` (`base64` `8kHz` `G.711 µ-law`) -> 256-entry LUT -> `1:2` FIR upsample to `16kHz s16le` | Scripted PCM16 / WAV fixture frames |
| **Outbound Audio (`24kHz s16le ->`)** | Helper pull-credit `24kHz s16le` -> `48kHz` `BlackHole 2ch` TX (`mic_restore.json` crash guard) | `3:1` FIR decimate `24kHz -> 8kHz` -> `G.711 µ-law` -> `20ms` (`160B`) WSS `media` + `mark` checkpoints (`streamSid` required) | Captured into test assertion ring buffer |
| **Barge-In Queue Flush (`ClearOutput`)** | `tx_epoch++` + `AudioUnitReset` (`0ms` stale socket tail) | Outbound WSS `{"event":"clear","streamSid":"..."}` (flushes Twilio edge buffer immediately) | Increments `ClearCount` & empties mock buffer |
| **`Listen In` (`SetMonitorAudio`)** | Zero-gap software PCM tee to secondary output `AudioUnit` | Streams canonical PCM via `<call-id>.sock` -> `:4242` CSRF-gated WebAudio | Toggles `MonitorEnabled` bool |
| **Voice `Handover(Desktop \| Phone)`** | `Desktop`: restores pre-call Mac mic + unmutes Mac; `Phone`: debounced iPhone pickup (`S1` live + `S3` off), disarming watchdogs | `Desktop`: `:4242` CSRF WebAudio mic/speaker onto AI leg; `Phone`: 3rd conference leg `<Dial>` with `Press-1` `<Gather>` whisper (AI drops only after `1`) | Emits `StateHumanJoined` & disarms watchdogs |
| **Outbound IVR `SendDTMF`** | **Out-of-band `AXUIElement` keypad click primary** (immune to AMR/EVS distortion) + Q.23 fallback | **In-band ITU-T Q.23 dual-tone `audio/x-mulaw` `media` frames** (bidirectional `<Stream>` rejects outbound `dtmf` with warning `31951`) | Appends digits to `SentDTMF` slice |
| **Ingress Security** | Zero listening network ports (`0600` `AF_UNIX` `LOCAL_PEERCRED`) | **Dedicated daemon port `127.0.0.1:4243`** (never `:4242`!), gated by public-URL `X-Twilio-Signature` + `<Stream><Parameter name="cap">` | `httptest.Server` loopback |

---

## 7. Comparative Product & UX Audit: Meta Muse (`muse.ai`), xAI Grok Bot, and OpenClaw

Before locking `agy-hq`'s local audio monitoring and mid-call takeover defaults, we audited how three frontier agent systems—**Meta Muse (`muse.ai`)** ([Research 10](./10_muse_ai_proactive_and_context_study.md), [Research 22](./22_muse_proactive_actions_and_living_artifacts_audit.md)), **xAI Grok Bot** ([Research 01 §2.12](./01_products.md)), and **OpenClaw (`@openclaw/voice-call`)** ([Research 01 §2.5](./01_products.md))—handle live outbound phone calls in practice:

| UX & Architecture Dimension | **Meta Muse (`muse.ai`)** | **xAI Grok Bot (`x.ai`)** | **OpenClaw (`@openclaw/voice-call`)** | **Design Implication for `agy-hq`** |
| :--- | :--- | :--- | :--- | :--- |
| **1. Pre-Call Authorization** | **Sentinel** out-of-band permission dialog outside the LLM chat stream (recipient, purpose, spend/data scope). | Inline **Outbound-Call Card** showing recipient + purpose; requires explicit user confirmation tap before dialing. | Plugin config (`openclaw.json`); many community skills dial immediately from prompt text (vulnerable to prompt injection). | `hq call propose` + `ask_question` matches Sentinel and Grok Bot's out-of-band authorization while cryptographically pinning the `CallPlan` (`30m` / `$1.00` default ceilings). |
| **2. Caller ID & The "Hang-Up Problem"** | Places calls from cloud VoIP pools; businesses frequently hang up on unfamiliar VoIP numbers or synthetic openers. Investigative reports (*404 Media*, *Reuters*) revealed Meta fell back to **human call-center contractors** when AI calls hit roadblocks—triggering severe privacy pushback. | Places calls from cloud VoIP numbers (Twilio/PSTN); faces carrier spam-labeling and receptionist skepticism on unknown numbers. | Uses a user-rented Twilio VoIP number (`fromNumber`); unfamiliar to local businesses/doctors. | **Starting with Mac -> iPhone Continuity is a major product advantage:** calls originate from the owner's **real personal mobile number/SIM** (high pickup trust) with **100% local Vault privacy** and zero human call-center middlemen. |
| **3. Speaker Audio During the Call (Monitoring UX)** | **100% silent on user device.** Call runs inside Muse's cloud VM; returns transcript + summary so hold music never disrupts the user's speakers. | **Silent audio by default + real-time scrolling Live Transcript Card**, paired with live call controls in the card. | Silent background WebSocket; writes transcript turns to session log. | **Keep Mac speakers silent by default** so 20 minutes of hold music or IVR menus never interrupt meetings, music, or focus—paired with a **Live Transcript view** and an on-demand **`Listen In` (`hq call listen --on`)** toggle when the user wants to eavesdrop. |
| **4. Mid-Call Escalation: Soft Decisions vs. Hard Voice Takeover** | Uses inline **2–4 button Decision Pills (`hatch_widget`)** in chat for option choices; lacked a clean sovereign user-voice bridge (hence the call-center fallback). | Live Call Card exposes **`[Take over]`** (bridges user's mic/audio into the call immediately) and **`[End call]`**. | Explicitly separates **two mid-call tools**: (a) **`ask_owner` + `voicecall steer`** (texts the owner *"7 PM is full, is 8:15 OK?"*; owner replies by text and the AI speaks the answer!), and (b) **`transfer_to_owner`** (warm PSTN `<Dial>` transfer when a human voice is mandatory). | **Critical insight: ~80% of mid-call blockers do NOT need the user to talk out loud.** Splitting **`ask_owner` / `hq call steer`** (silent text/button reply while staying in a meeting) from **`request_voice_takeover`** (live voice handoff for the ~20% of identity/anti-bot/payment blockers) gives a dramatically calmer UX. |

### Trade-Off Matrix for Physical Voice Takeover (The Remaining ~20% of Escalations)

When a call genuinely requires the owner's live voice (e.g., IRS/bank identity verification, a receptionist who refuses to speak with an automated assistant, or reading a Tier-3 sensitive number), three physical handoff patterns exist across Continuity and Twilio:

| Voice Takeover Option | How It Works Physically | Pros | Cons / Failure Modes |
| :--- | :--- | :--- | :--- |
| **Option 1: Pick Up on iPhone ("Green-Pill / Mobile Handover")** | `hq` sends an urgent alert; on Continuity, tapping the green active-call pill on your iPhone natively moves mic/earpiece from Mac to iPhone (`hq` detects `avconferenced` IO drop and instantly kills AI TTS/capture). On Twilio, `hq` dials your iPhone (`Press 1` voicemail screen) and bridges the call. | • **Zero laptop speaker echo** (uses phone earpiece/AirPods naturally)<br>• Works even if you walked away from your desk<br>• **Identical mental model across Continuity & Twilio**<br>• Hardware-guaranteed privacy once on iPhone | • Requires picking up your iPhone (cannot stay purely hands-on-keyboard at your Mac)<br>• On Twilio later, adds ~4–6s ring/bridge delay |
| **Option 2: 1-Click Takeover on Mac (Grok Bot Desktop Style)** | Clicking **`[Take Over on Mac]`** (`hq call takeover`) immediately kills AI capture/TTS, unmutes call audio on your Mac, and switches FaceTime/Phone input from `BlackHole 2ch` back to your Mac's real mic/AirPods. | • **Fastest desk flow (`< 1s`, 1 click)** when you are already wearing AirPods/headphones at your Mac<br>• Never have to reach for your phone | • **Echo hazard without headphones:** open MacBook speakers + live mic can echo<br>• CoreAudio mid-call input swap causes a ~0.5s audio click/blip<br>• Requires browser WebRTC mic code in `:4242` later to work on Twilio |
| **Option 3: Hybrid Dual-Path (`ask_owner` Text First + Both Mac & iPhone Takeover)** | Default to silent **`ask_owner` 1-tap text buttons** first; if live voice is needed, the alert card offers **`[Take Over on Mac]`** *and* automatically detects & yields if you tap the green call pill on your **iPhone** instead. | • Covers both *"at desk with AirPods"* and *"away from desk with iPhone"*<br>• Auto-yielding on iPhone pickup prevents AI + human double-talk | • Slightly larger Phase 2B scope (~80 extra LoC in the Swift helper to snapshot & restore the pre-call default Mac microphone cleanly) |

---

## 8. Key Takeaways Driving RFC-0034

1. **Build `internal/ws` + `internal/voice` in 100% Pure Go Stdlib, Isolating macOS Hardware to a ~300-LoC Swift Leaf:** Generalizing `cdp_ws.go` into `internal/ws` keeps `go.mod` dependency-free while sharing the entire Gemini Live engine, DSP/resampler, and security gates across Continuity, Twilio, and CI tests.
2. **Never Loop Both Directions Through a Single `BlackHole 2ch` Bus:** Use `AudioHardwareCreateProcessTap` (`CATapDescription`) for `RX` capture alongside `BlackHole 2ch` (`BlackHole2ch_UID`, `Standard` Mic Mode) exclusively for `TX` uplink, with `BlackHole 16ch` supported as an explicit `--rx-device` fallback.
3. **Pace Outbound Gemini Audio at `1.0x` Real Time in Go:** Keep `<= 80ms` buffered in the transport so `serverContent.interrupted` + `ClearOutput()` achieves `< 50ms` barge-in across both CoreAudio and Twilio `clear`.
4. **Two-Tier Mid-Call Escalation (`ask_owner` `toolResponse` Steering Before Voice Takeover):** Following OpenClaw, Muse Decision Pills, and Grok Bot's Live Call Card, resolve option/constraint questions silently via 1-tap text/button steering (`BidiGenerateContentToolResponse`, never `clientContent` `role: "user"`) and reserve full audio takeover (`HandoverDesktop` / `HandoverPhone`) for identity, payment, or anti-bot walls.
5. **In-Binary `HQ_APPROVAL_EXEC_*` Proof & Non-Blocking `Setsid` Worker (`RankCalls = 38`):** `hq call propose` binds a SHA-256 `CallPlan` (`{{payload_file}}`, `30m` / `$1.00` default ceilings); `hq approve` verifies capability tokens in-binary and spawns a `Setsid` `hq call worker` (`< 500ms`, zero inherited stdout/stderr pipes), keeping Twilio webhooks isolated on `:4243` away from `:4242`.
