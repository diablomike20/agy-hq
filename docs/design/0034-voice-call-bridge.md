# RFC-0034: Gemini Live Voice-Call Bridge — Pure-Stdlib Session Engine, macOS Continuity + BlackHole Prototype & Pluggable Call Transports

- **Status:** Implemented (v1.1 Hardened: Pure-Go `internal/ws` + `internal/voice`, Embedded `HQContinuityHelper.app`, Cross-Process `:4243` Twilio AF_UNIX Bridge, `hq call setup` Wizard, `CallBrief`, `hq call summarize` & `CUJ-60`)
- **Created:** 2026-12-05
- **Authors:** `agy-hq` Architecture
- **Companion Research:** [Research 29: Gemini Live Voice-Call Bridge — Pure-Stdlib Architecture, macOS Continuity + BlackHole Audio Topology, Approval Safety & Pluggable PSTN Transports](../research/voice-call-bridge.md)
- **Builds On:** [ADR-0002](../decisions/0002-go-microkernel-binary.md), [ADR-0003](../decisions/0003-two-layer-oss-and-private-vault.md), [RFC-0003](./0003-approval-bound-execution.md), [RFC-0008](./0008-gchat-integration.md), [RFC-0011](./0011-ci-pipeline-and-regression-harness.md), [RFC-0017b](./0017b-provenance-taint-and-offer-gateway.md), [RFC-0017d](./0017d-enterprise-extensibility-and-portability.md), [RFC-0018](./0018-always-on-agent-runtime-hardening.md), [RFC-0021](./0021-customizable-approval-policy-and-ux.md), [RFC-0023](./0023-front-desk-channel-bridge.md), [RFC-0026](./0026-declarative-scoped-delegates.md), [RFC-0033](./0033-nightly-consolidation-hardening.md)

---

## 1. One-Page Summary

`agy-hq` can triage and stage actions across email, chat, calendars, and codebases, yet routine phone errands—booking appointments, navigating keypad IVRs, confirming business availability, or waiting on hold—still require synchronous human attention. Starting a voice integration with cloud PSTN carriers alone imposes upfront KYC/A2P registration delays, public WSS tunnel setup, per-minute carrier fees, and unfamiliar VoIP Caller IDs that counterparties frequently reject.

**RFC-0034** introduces a real-time **Gemini Live Voice-Call Bridge (`internal/voice` + `internal/ws`)** built in **100% pure Go stdlib**, prototyping **Mac -> iPhone Continuity + `BlackHole 2ch` virtual audio first** (`$0/min` carrier cost, owner's existing SIM & Caller ID, zero public ports) behind a **transport-agnostic `CallTransport` registry** so **Twilio Media Streams** swaps in via a single `hq call use` command without altering the Gemini Live engine, approval gate, DSP resampler, or PII boundary.

| Design Pillar | Core Challenge ([Research 29](../research/voice-call-bridge.md)) | What RFC-0034 Proposes | Control-Plane LLM Tokens |
| :--- | :--- | :--- | :--- |
| **1. Pure-Go Stdlib Split (`ADR-0002` / `H4-A`)** | External Go WebSocket/audio packages violate `go.mod` zero-dependency rules; `cgo` breaks static builds; copying Mach-O binaries out of `.app` bundles breaks `Info.plist` & attributes macOS TCC grants to `Antigravity.app`/`Terminal.app`. | Build strict RFC 6455 `internal/ws` (TLS `wss://` client + `http.Hijacker` server) + pure-Go FIR resampler, G.711 µ-law, DTMF & Goertzel DSP in `internal/voice`. Ship macOS audio/Continuity as an in-place verified, self-signed **`HQContinuityHelper.app`** (~650 LoC Swift, pinned via `StageTrustProposal`), launched via LaunchServices (`open -n -a`) over a `0600` `AF_UNIX` socket so TCC binds strictly to `com.agyhq.continuity-helper`. | `0` |
| **2. Asymmetric Continuity + `BlackHole 2ch` Routing** | Single-device `BlackHole 2ch` / Multi-Output routing loops audio digitally and triggers `avconferenced` gain collapse (`-60 dBFS`); global mic hijacking breaks active calls or strands the user's mic on `SIGKILL`; `FaceTime.app` stays open after hangup. | Capture RX via dynamic-format **`CATapDescription` + `AudioHardwareCreateProcessTap`** (with software tee for live `"Listen In"` so the tap is never recreated mid-call); drive TX via helper pull-credits into **`BlackHole 2ch`**, persisting `mic_restore.json` for daemon/doctor crash recovery. Detect state & hangup via debounced **5-signal fusion** (`S1`–`S5`) that disarms AI watchdogs once a human joins. | `0` |
| **3. Pluggable `SpeechEngine`: Prebuilt Live & "My Voice" Replication** | Live API caps at `15m` without compression, re-bills context per turn, ingests untrusted speech (`NI-1`), and `gemini-3.8-live` supports studio voices while Voice Replication (`voicekey_...`) runs on `gemini-3.8-flash-lite-tts` / `gemini-3.8-flash-tts`. | Abstract `SpeechEngine` behind `CallSupervisor`: (a) **`NativeLiveEngine`** (`models/gemini-3.8-live`, studio voice, `24k/12k` compression, `transparent` resume), and (b) **`ReplicatedVoiceEngine` (`--voice=my-voice`)** (`gemini-3.5-transcribe-live` + `gemini-4-hydrogen` + streaming `gemini-3.8-flash-lite-tts` `24kHz` `audio/l16` using stateless `store=false` `voicekey_...` keys auto-renewed from `<vault>/private/voice/persona/`). Both share the 5-tool `toolResponse` sandbox and `usageMetadata` + Hold Mode metering. | Billed only during active speech (`30m` / `$1.00` default caps) |
| **4. Cryptographic Approval & Non-Blocking Worker** | Shell regexes alone can be bypassed via symlinks/Python/case; `config.yaml` could set `mode: never`; `cmd.CombinedOutput()` in `ApproveProposal` blocks `hq approve` if a grandchild inherits stdout/stderr pipes. | Hard-code `voice_call` in Go (`Ring0ProposeOnlyRuleIDs`, canonical `CommandArgv` + `{{payload_file}}` `/dev/fd/3` pipe + in-binary `HQ_APPROVAL_EXEC_*` capability verification). `hq call start` spawns a `Setsid` worker with `/dev/null` + `O_CLOEXEC` log redirection, returning in `< 500ms`. | `0` |
| **5. Symmetric Modular `CallTransport` Swap** | Swapping `macos-continuity` <-> `twilio-media-streams` fails if `:4242` is exposed to public tunnels, if Twilio `<Stream>` teardown kills transferred calls, or if CLI/UI lacks worker IPC. | Isolate Twilio webhooks/WSS on a separate daemon port (`127.0.0.1:4243`, never `:4242`), route worker control/WebAudio over `0600` `<call-id>.sock`, and run Twilio calls in a `<Conference>` leg (`<Parameter name="cap">` auth + screened `Press-1` owner `<Dial>`). | `0` |

---

## 2. Goals, Non-Goals & Ring-0 Invariants

### 2.1 Goals
1. **Zero-Carrier Local Prototype First:** Place outbound voice calls from a Mac paired with an iPhone via Continuity + `BlackHole 2ch` + `gemini-3.8-live` using the owner's personal SIM/Caller ID with `$0/min` carrier cost and zero public ports.
2. **1-Command Modular Swap to Twilio (`hq call use`):** Keep `LiveBridge`, `CallSupervisor`, `CallPlan`, `approvals`, CLI verbs, and `:4242` UI `100%` transport-agnostic so `twilio-media-streams` drops in via config without modifying upper layers.
3. **100% Pure Go Stdlib Microkernel (`Gate H4-A`):** Zero external `go.mod` dependencies and zero `cgo` inside `bin/hq`.
4. **In-Binary Cryptographic Pre-Call Approval:** Enforce `hq call propose` + blockquote preview (including transport & Caller ID) + `ask_question` -> `hq approve` via in-binary capability tokens and `{{payload_file}}` streaming.
5. **Quiet-by-Default UX, Two-Tier Escalation & Dual Takeover:** Keep local speakers silent by default with a live `"Listen In"` toggle; handle ~80% of mid-call choices via silent `ask_owner` 1-tap buttons/text (`toolResponse`) and support both **Desktop** and **Phone** live voice handovers for the remaining ~20%.

### 2.2 Non-Goals
- **No Production Code in Phase 1:** Per `AGENTS.md`, Phase 1 delivers only research and RFC specifications on `hq/voice-call-bridge`, pausing for explicit user sign-off before Phase 2 coding.
- **No Inbound Unsolicited Call Answering in Phase 2A:** Scope covers owner-approved outbound calls only.
- **No General Tool Access Inside the Voice Session:** The Gemini Live model never receives shell, filesystem, email, or arbitrary Vault read tools.

### 2.3 Ring-0 Invariants (Enforced in Go, Pinned by CI)

| ID | Invariant |
| :--- | :--- |
| **`VC-1` Pure-Stdlib Core & Dual-GOOS Hygiene** | `internal/ws` and `internal/voice` compile with `CGO_ENABLED=0` and `0` external `go.mod` dependencies; CI runs `go vet` across both `GOOS=darwin` and `GOOS=linux` with OS-specific helpers isolated inside build-tagged files (`Gate H5-B`). |
| **`VC-2` In-Binary Approval Proof & Zero-TOCTOU Plan** | `voice_call` is hard-coded non-disableable in Go (`Ring0ProposeOnlyRuleIDs`, ignoring `config.yaml` `mode: never`). `ApproveProposal` only accepts `ActionType == "voice_call"` with canonical `CommandArgv` `["hq", "call", "start", "--plan-file={{payload_file}}"]`, mints a one-shot `HQ_APPROVAL_EXEC_*` capability (`presence.go`), deletes the payload file before exec, and streams verified `CallPlan` bytes over `/dev/fd/3`. `hq call start` verifies & consumes the capability in-binary and mints a single-use `0600` worker launch token (`HQ_VOICE_WORKER_AUTH`) verified & deleted by `hq call worker` before reading fd 3. |
| **`VC-3` Non-Blocking `Setsid` Worker & `RankCalls = 38` Lease** | `hq call start` spawns `hq call worker` with `Setsid: true`, `Stdin: /dev/null`, and `O_CLOEXEC` log fds (never inheriting `CombinedOutput` pipes), returning in `< 500ms`. `RankCalls = 38` (`< RankEvents = 40`) records a `(CallID, WorkerPID, StartedAt, HeartbeatAt)` lease in protected `<vault>/memory/calls.json`, reaped on crash by `hq daemon`. |
| **`VC-4` Credential Opacity & Bundle-Scoped TCC** | `<vault>/private/voice/` (`0700` dir, `0600` files) is guarded by `protectedPrivateSubs` and `reVaultPath`. `HQContinuityHelper.app` is verified **in place** (all bundle files + `codesign --verify --strict` against `private/trust.json`, staged via `StageTrustProposal`) and launched via LaunchServices (`open -n -a`) so macOS TCC binds strictly to `com.agyhq.continuity-helper` (never `Antigravity.app` or `Terminal.app`). |
| **`VC-5` Quarantined Transcripts, Authenticated Steering & Taint-Free Summaries (`NI-1`)** | Counterparty speech is untrusted external ingress: raw transcripts (`<id>.jsonl`) and free-text notes/summaries (`<id>.meta.json`) live strictly inside `<vault>/private/voice/transcripts/` (`0600`, scrubbed); `<vault>/memory/calls.json` stores only kernel-validated typed `CallOutcome` fields. Reading raw transcripts via `hq call transcript` taints the caller session, while `hq call summarize` performs Go-internal Gemini Flash structured extraction without tainting. Replies to `ask_owner` use authenticated `BidiGenerateContentToolResponse`, unprompted owner directives use per-session cryptographic `[OWNER_DIRECTIVE:<nonce>]` tags, and mutating `<call-id>.sock` commands require a per-call `0600` control token. |
| **`VC-6` Asymmetric Audio & Crash-Safe Mic Restore** | `macos-continuity` captures RX via dynamic-format `AudioHardwareCreateProcessTap` (with software speaker tee for `"Listen In"`) and drives TX into `BlackHole 2ch` via helper pull-credits. Pre-call input state is persisted to `private/voice/run/mic_restore.json` before switching, refused if another app is using the mic, and restored on exit, daemon reap, or `hq call doctor --repair`. |
| **`VC-7` Epoch-Framed Zero-Tail Barge-In** | Outbound audio frames carry a monotonic `tx_epoch`; `ClearOutput()` increments `tx_epoch` and resets the transport buffer so any in-flight socket/pipe frames from prior epochs are dropped with `0ms` stale speech tail (paused while DTMF digits are actively transmitting). |
| **`VC-8` Canonical Destination, Timezone & Consent Firewall** | Postdial/vanity characters are stripped before validation; emergency (`911`, `933`, `112`, `999`, `988`, `000`), `N11` (`211`–`811`), `+1900`/`+1976`, and high-risk NANP international/premium area codes fail closed; calls outside `08:00–20:00` callee local time fail unless `--allow-off-hours` was explicitly approved; opening disclosure defaults to **`standard`** (a concise ~4-second Duplex-style AI + recording opener in Gemini's natural voice on the first human turn, configurable via `voice.disclosure: standard \| recording_only \| strict_clip` in `config.yaml` for `CIPA` / `AB 2905` / Twilio AUP compliance). |
| **`VC-9` Disarmed Watchdogs on Human Join** | Entering `StateHumanJoined` (`HandoverDesktop` or `HandoverPhone`) immediately closes the Gemini Live WebSocket, stops AI capture/TTS, **disarms all AI `max_duration`/`dead_air` watchdogs**, and forbids `Hangup()` so `hq` never disconnects the owner's live human conversation. |
| **`VC-10` Isolated Ingress (`:4243` != `:4242`), Cross-Process Bridge & Zero Transport Leakage** | Twilio webhooks/WSS mount exclusively on an isolated daemon port (`127.0.0.1:4243`), never on `:4242` (which additionally rejects `X-Forwarded-For`, `Forwarded`, `Cf-*`, and `Tailscale-*` headers). Verified `:4243` requests forward across OS processes to the call worker's `0600` same-UID `AF_UNIX` socket (`<call-id>-tw.sock`). Upper layers contain `0` transport-specific branches (`TransportCapabilities.EstRatePerMinUSD`). |
| **`VC-11` Reserved — Future Personal Voice Replication** | Personal voice cloning (`ReplicatedVoiceEngine`) was removed in v1.1 to keep the core engine lean on `models/gemini-3.8-live`; `VC-11` (`store=false` stateless `voicekey_...` + bank/gov anti-spoofing guard) remains reserved for any future v2 voice-cloning RFC. |

---

## 3. Architecture & End-to-End Sequence

```mermaid
flowchart TD
    subgraph Ring0["Ring-0 Approval, Trust & Private Vault (0600)"]
        PROP["hq call propose + ask_question\n(Ring0ProposeOnly · {{payload_file}} SHA-256)"]
        CAP["HQ_APPROVAL_EXEC_ID/TOKEN\n(In-Binary Single-Use Exec Cap)"]
        VCFG["<vault>/private/voice/config.json\n(Paid-Tier GEMINI_API_KEY, Twilio Creds)"]
        TR["<vault>/private/trust.json\nTrustedTarget 'voice:macos-continuity'"]
    end

    subgraph Daemon["hq daemon Control & Isolated Ingress"]
        UI[":4242 Console (CSRF-Gated)\n• RejectsCf/Tailscale/Forwarded Headers\n• Live Call Drawer & WebAudio Relay"]
        TWING["127.0.0.1:4243 Twilio Ingress ONLY\n/voice/twilio/{twiml,stream,status,whisper}"]
        REAP["Orphan Call & Mic-Restore Reaper\n(RankCalls = 38 < RankEvents = 40)"]
    end

    subgraph GoWorker["Detached Setsid hq call worker (Pure Go Stdlib)"]
        SOCK["0600 <call-id>.sock (LOCAL_PEERCRED)\nCLI / :4242 / :4243 IPC"]
        SUP["CallSupervisor\n• Consent Prefix + Scrubbing\n• UsageMetadata Budget & Hold Mode\n• Disarms Watchdogs on HumanJoined"]
        LB["LiveBridge (models/gemini-3.8-live)\n• 24k/12k Compression + Transparent Resume\n• Epoch-Framed TX + <50ms Barge-In\n• 5-Tool NON_BLOCKING + toolResponse Auth"]
        CT["CallTransport Registry\n(Canonical 16kHz RX / 24kHz TX s16le)"]
    end

    subgraph Transports["Swappable CallTransport Drivers"]
        MAC["macos-continuity (Phase 2B)\nHQContinuityHelper.app (LaunchServices)\n• AF_UNIX Epoch-Framed Audio + Pull Credits\n• Dynamic ProcessTap RX + Software Listen-In\n• BlackHole 2ch TX + AX Out-of-Band DTMF"]
        TWI["twilio-media-streams (Phase 2C)\n100% Pure Go Stdlib\n• <Conference> Callee Leg + AI Stream Leg\n• X-Twilio-Signature + <Parameter cap>\n• Screened Press-1 Owner <Dial>"]
        MOCK["loopback-mock (Phase 2A CI)\nDeterministic Scripted PCM & Events"]
    end

    PROP -->|"hq approve (<500ms)"| CAP --> SUP
    VCFG --> SUP
    UI <--> SOCK
    TWING --> SOCK
    SOCK <--> SUP --> LB --> CT
    TR --> MAC
    CT --> MAC
    CT -.-> TWI
    CT --> MOCK
```

### Outbound Call Placement, Authenticated Steering & Takeover Sequence

```mermaid
sequenceDiagram
    participant U as Owner (Desktop / Mobile)
    participant A as Antigravity Agent
    participant HQ as bin/hq (propose / approve / start)
    participant W as hq call worker (Setsid)
    participant T as CallTransport (Continuity / Twilio)
    participant G as Gemini 3.8 Live (WSS)

    A->>HQ: hq call propose --to="+18005550199" --callee="Acme Dental" ...
    HQ-->>A: Staged prop-xxx (CallPlan SHA-256 + Caller-ID/Transport preview)
    A->>U: Blockquote preview + ask_question (Approve / Reject)
    U->>A: Tap Approve
    A->>HQ: hq approve prop-xxx --sha256=<prefix>
    HQ->>W: Consume HQ_APPROVAL_EXEC_* + pipe verified CallPlan via fd 3 -> Setsid spawn
    W-->>HQ: Close readiness pipe (<500ms; no stdout/stderr inherited)
    HQ-->>A: {"callId":"call-01","status":"dialing"} (Agent turn finishes immediately)

    W->>G: WSS Connect (x-goog-api-key) + Setup (transparent:true, 5 tools)
    G-->>W: {"setupComplete":{}}
    W->>T: Dial(Destination) -> StateRinging -> StateConnected
    Note over W,G: Mandatory AI + live-transcription disclosure spoken first

    opt Tier 1 (~80%): Silent Option / Constraint Question
        G-->>W: toolCall: ask_owner(id="tc1", question="Tue full; Wed 10am or Thu 3pm?")
        W->>U: TierInterrupt card with 1-tap DecisionOptions [opt_1: Wed 10am] [opt_2: Thu 3pm]
        U->>W: Select opt_1 (via :4242 / CLI / Bridge)
        W->>G: toolResponse(id="tc1", response={selected:"Wed 10am"}, scheduling="WHEN_IDLE")
    end

    opt Tier 2 (~20%): Human Voice Required (Desktop or Phone Handover)
        U->>T: Click [Take Over] OR tap iPhone green pill / press '1' on Twilio ring
        T-->>W: StateHumanJoined(HandoverVia)
        W->>G: Close Gemini WSS, stop AI capture/TTS, disarm max_duration & Hangup!
    end
```

---

## 4. Pure-Go Stdlib WebSocket (`internal/ws`), DSP & Bundle-Safe Helper

### 4.1 Strict RFC 6455 `internal/ws` Package

`internal/ws` implements client `wss://` (`crypto/tls`, `MinVersion: tls.VersionTLS12` negotiating TLS 1.3 when supported, honoring `http.ProxyFromEnvironment`) and server `http.Hijacker` upgrades (draining any buffered `bufio.Reader` bytes from the HTTP handshake) with full RFC 6455 compliance:
- Cumulative `MaxMessageSize` (`16 MiB` default) enforced across `FIN=0` continuation fragments (`0x0`);
- Strict masking validation (`§5.1`: client->server frames masked, server->client unmasked), `RSV1..3 == 0` (`§5.2`), 64-bit length MSB `== 0`, UTF-8 validation on `OpcodeText` (`§8.1`), `<= 125`-byte unfragmented control frames (`§5.5`), validated `Close` echo (`§5.5.1`), read deadlines + `Ping`/`Pong` keepalive, and `sync.Mutex`-serialized writes.
- *(To minimize regression blast radius, `internal/gchat/cdp_ws.go` remains untouched in Phase 2A and migrates in an isolated follow-up cleanup PR.)*

### 4.2 Pure-Go Telephony DSP & PII Scrubber (`internal/voice/`)

1. **`dsp.go` & `mulaw.go`:** Stateful polyphase FIR resamplers (`16k/24k/48k/8k` arbitrary integer ratios for Bluetooth HFP `16k/24k` or CoreAudio `48k` and Twilio `8k`) plus 256-entry ITU-T G.711 µ-law codec.
2. **`dtmf.go` & `tones.go`:** ITU-T Q.23 dual-tone synthesizer (used on Twilio `<Stream>` and as Continuity fallback) plus a 16-bin sliding Goertzel bank covering both **North American call-progress tones** (`440+480` ringback, `480+620` busy/reorder, SIT tri-tone) and **inbound DTMF row/column bins** (`697–941 Hz` × `1209–1633 Hz`) so `InboundDigit` works uniformly across all transports.
3. **`scrub.go`:** Extends [`internal/redact`](../../internal/redact/redact.go) specifically for spoken transcripts: normalizes number words (`"four one five..."` -> digit runs) to redact spoken/numeric PAN cards (Luhn-checked `13–19` digits), SSNs/ITINs (dashed or 9-digit contextual), DOBs, routing/account numbers, and non-target phone numbers before writing to disk or UI.

### 4.3 `HQContinuityHelper.app` Bundle Trust, LaunchServices TCC & Epoch-Framed `AF_UNIX` IPC

Copying a bare Mach-O binary into `private/exec-cache/` breaks `Info.plist` lookup and causes macOS TCC to attribute audio/accessibility permissions to the parent app (`Antigravity.app` or `Terminal.app`), which would dangerously grant agent shell commands `AXUIElement` access. Instead:

1. **Staged Build & Persistent Self-Signed Identity (`hq call setup`):**
   - Reads embedded Swift source from `//go:embed` (`templates/voice/macos-continuity/main.swift`, ~650 LoC—never reading mutable workspace files!), compiles via `/usr/bin/xcrun swiftc -O` under a scrubbed environment into `<vault>/private/voice/bin/HQContinuityHelper.app` (`0700` parent dir, bundle ID `com.agyhq.continuity-helper`), embeds `Info.plist` (`NSAudioCaptureUsageDescription`, `NSMicrophoneUsageDescription`), signs with a persistent local Keychain code-signing certificate (`agy-hq-continuity-local` so TCC permissions survive upgrades), and stages a `TrustedTarget` (`SourceID: "voice:macos-continuity"`) update via [`StageTrustProposal`](../../internal/extension/trust.go) (`rsi_apply` human approval).
2. **In-Place Bundle Verification & LaunchServices Disclaim (`VC-4`):**
   - Before launch, `VerifyTrustedAppBundle` opens every file inside `HQContinuityHelper.app` with `store.OpenReadNoFollow`, verifies SHA-256 parity against `private/trust.json`, and runs `/usr/bin/codesign --verify --deep --strict`.
   - `hq call worker` binds a `0600` Unix socket `<vault>/private/voice/run/<call-id>-helper.sock`, launches the helper via `/usr/bin/open -n -a <BundlePath> --args --sock=<path>` (so LaunchServices assigns TCC responsibility exclusively to `HQContinuityHelper.app`), and verifies the connecting client's UID/binary via `LOCAL_PEERCRED` + `LOCAL_PEERPID`.
   - `hq call doctor` checks `AXIsProcessTrusted()` *inside* the helper + non-zero tap probe, and **fails closed with a security warning if `Antigravity.app` or `Terminal.app` holds Accessibility permission**.
3. **Epoch-Framed `AF_UNIX` Wire Protocol & Helper Pull-Credits (`VC-7`):**
   - Frames on `<call-id>-helper.sock` use an 11-byte header (`kind: u8`, `epoch: u32`, `seq: u32`, `len: u16`) for JSON control (`kind=1`), RX `16kHz` PCM (`kind=2`, written from CoreAudio `IOProc` via a lock-free non-blocking drop-oldest ring so `IOProc` never blocks), TX `24kHz` PCM (`kind=3`), and **TX Pull-Credit Grants (`kind=4`)** issued by the helper's `BlackHole 2ch` `IOProc` every `20ms` (eliminating clock drift, GC jitter, and App Nap between Go and CoreAudio HAL).
   - On barge-in, Go increments `tx_epoch` and sends `{"op":"clear_output","epoch":N}` (`kind=1`); the helper atomically updates `active_epoch = N`, resets its `80ms` ring buffer, and drops any queued socket frames with `epoch < N` (`0ms` stale kernel buffer tail).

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

type HandoverMode string

const (
    HandoverDesktop HandoverMode = "desktop" // Mac mic/speakers (Continuity) or :4242 WebAudio (Twilio)
    HandoverPhone   HandoverMode = "phone"   // iPhone green-pill (Continuity) or screened Conference <Dial> (Twilio)
)

type TransportCapabilities struct {
    ExclusiveHostAudio      bool
    CallerIDLabel           string // e.g. "Personal iPhone SIM (Continuity)" or "+14155550100 (Twilio)"
    SupportsDesktopTakeover bool
    SupportsPhoneTakeover   bool
}

type CallTransport interface {
    Name() string
    Capabilities() TransportCapabilities
    Preflight(ctx context.Context) error
    Dial(ctx context.Context, req DialRequest) (TransportSession, error)
}

type TransportSession interface {
    ReadAudio(p []byte) (n int, err error)                  // Canonical 16kHz, 16-bit LE, mono PCM
    WriteAudio(pcm24k []byte) error                         // Canonical 24kHz, 16-bit LE, mono PCM
    ClearOutput() error                                     // Epoch bump + <15ms buffer flush
    SetMonitorAudio(enabled bool) error                     // Live "Listen In" toggle
    Handover(ctx context.Context, mode HandoverMode) error  // Symmetric Desktop or Phone voice takeover
    SendDTMF(ctx context.Context, digits string) error
    Events() <-chan TransportEvent
    Hangup(ctx context.Context, reason DisconnectReason) error
    Close() error
}
```

### 5.1 Driver 1: `macos-continuity` (Phase 2B Prototype)

1. **Safe Input Handling & Crash Recovery (`VC-6`):**
   - Preflight aborts if the current default input device reports `kAudioDevicePropertyDeviceIsRunningSomewhere != 0` (protecting active Zoom/Meet/dictation sessions) or an active `TUCall` already exists.
   - Writes `{prev_input_uid, worker_pid, call_id, saved_at}` to `<vault>/private/voice/run/mic_restore.json` (`0600`) *before* switching input to `BlackHole2ch_UID`, verifies FaceTime/Phone's selected input menu via `AXUIElement`, registers a `kAudioHardwarePropertyDefaultInputDevice` listener (muting TX immediately if Bluetooth/AirPods steals the route mid-call), and restores the original mic on `HandoverDesktop`, `Close()`, `hq daemon` orphan reaping (covering `SIGKILL`/crash), and `hq call doctor --repair`.
2. **Dynamic `ProcessTap` RX & Zero-Gap Software `"Listen In"`:**
   - Observes `kAudioHardwarePropertyProcessObjectList` to attach `CATapDescription` (`muteBehavior = .mutedWhenTapped`) to `avconferenced` as soon as call IO starts, reads `kAudioTapPropertyFormat` dynamically (`16k/24k/48k` under cellular/Bluetooth HFP), and resamples to canonical `16kHz s16le`.
   - `SetMonitorAudio(true)` tees the captured RX + TX mix into a secondary output `AudioUnit` targeting the default output device—toggling `"Listen In"` instantaneously with zero mid-call tap recreation gap.
3. **Dialing, Out-of-Band AX DTMF & Debounced Hangup vs. iPhone-Pickup State Machine:**
   - Opens `tel://<E.164>` and clicks `"Call"` via `AXUIElement` only when the confirmation dialog matches an outbound Continuity prompt (never an incoming call banner).
   - `SendDTMF` clicks FaceTime/Phone keypad buttons via `AXUIElement` as primary (emitting carrier out-of-band RFC 4733 DTMF immune to cellular AMR/EVS distortion), falling back to Q.23 tone injection.
   - **Hangup vs. iPhone Pickup Disambiguation:** When `S2` (Mac call pill) vanishes and `S3` (`avconferenced` local IO) stops, the helper checks `S1`/`AX` over a `1.5s` debounce: if `TUCall` logged `Disconnected` / `"Call Ended"`, emit `StateEnded`; if `TUCall` remains active/relayed on iPhone (`HandoverPhone`), emit `StateHumanJoined`—causing `CallSupervisor` to **disarm all watchdogs and never press `"End"` (`VC-9`)**.

### 5.2 Driver 2: `twilio-media-streams` (Phase 2C Drop-In Swap)

1. **Isolated Daemon Ingress (`127.0.0.1:4243`) & `<Conference>` Topology:**
   - `hq daemon` hosts Twilio routes on dedicated loopback port `:4243` (never `:4242`), routing by `call-id` over `<vault>/private/voice/run/<call-id>.sock` (supporting parallel calls).
   - Outbound dial places the callee into a TwiML `<Conference beep="false" startConferenceOnEnter="true" endConferenceOnExit="true">call-<id></Conference>` (with **no** `TimeLimit` on the callee leg so human handovers are never cut off at `30m`), while joining the AI as a second participant leg (`TimeLimit = MaxDuration`) running `<Connect><Stream url="wss://<public-host>/voice/twilio/stream/<call-id>"><Parameter name="cap" value="<256b-hex>"/></Stream></Connect>`.
2. **Webhook & Stream Authentication:** Validates `X-Twilio-Signature` (`HMAC-SHA1` computed against the exact configured public `https://` / `wss://` URL) on HTTP webhooks and upgrade, plus constant-time verification of `start.customParameters["cap"]` on the initial `start` frame (`2s` deadline before accepting `media`).
3. **Symmetric `Listen In` & Screened `Handover`:**
   - `SetMonitorAudio(true)` streams canonical PCM over `<call-id>.sock` -> `:4242` CSRF-authenticated WebAudio endpoint.
   - `Handover(HandoverDesktop)` bridges `:4242` CSRF-authenticated browser WebAudio mic/speaker into the AI participant's `<Stream>` while closing Gemini Live and lifting the AI leg's `TimeLimit`.
   - `Handover(HandoverPhone)` creates a 3rd participant leg dialing `twilio.owner_phone_e164` with a whisper `<Gather numDigits="1">` prompt (*"Press 1 to join call with <callee>"*): **only when digit `1` is confirmed** does `hq` emit `StateHumanJoined` and disconnect the AI stream leg (classified as intentional detach, not `ReasonRemoteHangup`!). If the owner misses the call or voicemail answers without pressing `1`, the AI leg remains uninterrupted on the conference.

---

## 6. Pluggable `SpeechEngine`: Native Live (`assistant`) & Personal Voice Replication (`my-voice`)

`CallSupervisor` drives dialogue through a transport-independent `SpeechEngine` interface (`PushInboundPCM16k`, `Events` yielding `24kHz` PCM + transcripts + tool calls, `SendToolResponse`, `Interrupt`), supporting two pure-Go stdlib engines across any `CallTransport`:

1. **Engine A — `NativeLiveEngine` (`--voice=assistant`, Default):**
   - Connects to `BidiGenerateContent` (`x-goog-api-key` header) with `models/gemini-3.8-live` (`prebuiltVoiceConfig`, e.g. `Puck` / `Kore`), `contextWindowCompression` (`24k` trigger / `12k` sliding window), `sessionResumption: {"transparent": true}`, `inputAudioTranscription: {}`, and `outputAudioTranscription: {}`. Unacknowledged client chunks after `lastConsumedClientMessageIndex` are ring-buffered in RAM for lossless `goAway` reconnects. *(If Live API enables `voicekey_...` on `speechConfig.voiceConfig.voice`, `NativeLiveEngine` can also synthesize `my-voice` directly in 1 hop.)*
2. **Engine B — `ReplicatedVoiceEngine` (`--voice=my-voice`, Optional Owner Voice Persona):**
   - Upstream Gemini Voice Replication (`POST /v1beta/voices`, `type: "replicated"`) is supported on `gemini-3.8-flash-tts` and `gemini-3.8-flash-lite-tts` (`stream: true` returns headerless `24kHz` `audio/l16` mono PCM—identical to `TransportSession.WriteAudio`'s canonical format).
   - **Enrollment & Zero-Cloud Biometric Storage (`VC-11`):** `hq call voice enroll [--lang=en-US|zh-CN|...]` records a `15s` reference WAV + verbatim consent WAV (`24kHz` mono `16-bit`) into `<vault>/private/voice/persona/` (`0600`) and calls `POST /v1beta/voices` with **`store: false`** by default, returning a client-managed `voicekey_...` (zero biometric profile stored on Google servers; `7-day` TTL auto-renewed from local WAVs when `< 24h` remains; or imports an existing AI Studio `voice_...` ID; `hq call voice revoke` wipes local/remote state).
   - **Low-Latency Streaming Pipeline:** Streams `16kHz` caller audio into `models/gemini-3.5-transcribe-live` (WSS Hybrid VAD + interim/final STT) -> streams reasoning & the 5 closed tools via `gemini-4-hydrogen` (`POST /v1/interactions`, `stream: true`) -> clause-pipelines `gemini-3.8-flash-lite-tts` (`POST /v1beta/interactions`, `stream: true`, `speech_config: [{"voice": "<voicekey_...>"}]`) into epoch-framed `24kHz` TX buffers (`~550–750ms` turn latency, instant cancellation on barge-in).
3. **`usageMetadata` Cost Metering & DSP Hold Mode:** Accumulates real token spend from `usageMetadata` plus transport carrier rate (`twilio.est_rate_per_min_usd`), wrapping up gracefully at `85%` of `max_cost_usd` (`$1.00` default). When continuous hold music or `>= 10s` of non-speech cadence is detected during an IVR/hold queue, the engine enters **Hold Mode**—gating continuous uplink audio until local speech-band energy breaks hold—preventing spurious `START_SENSITIVITY_HIGH` turns from re-billing context repeatedly during long holds.
4. **Fixed Consent Disclosure, Anti-Spoofing Guard & Closed 5-Tool `toolResponse` Sandbox (`VC-5`, `VC-8`, `VC-11`):**
   - `CallSupervisor` prepends a non-editable disclosure to the opening instruction—including when `--voice=my-voice` is active (*"Hello, this is <Owner>'s automated AI assistant speaking in <Owner>'s authorized voice, and this call is transcribed live to assist them..."*)—hanging up politely if the callee objects. `--voice=my-voice` is rejected on `bank`/`gov` calls so SynthID-watermarked replicated speech never triggers `Pindrop`/`Nuance` voice-biometric account freezes.
   - All 5 `NON_BLOCKING` tools (`send_dtmf`, `record_call_note`, `ask_owner`, `request_voice_takeover`, `end_call`) receive explicit `BidiGenerateContentToolResponse` (or Interactions tool-result) replies.
   - **Authenticated Owner Steering (`NI-1`):** `ask_owner` mints closed `ActionAnswerCallPrompt` options (`opt_1..opt_4`; labels marked `Tainted: true`) and delivers the owner's selection **exclusively via tool responses** (`scheduling: "WHEN_IDLE"`). Unprompted `hq call steer` requires interactive owner session/CSRF verification + `ScanOutboundContextualPII` (denied to `[Auto]`, `subagent`, and `tainted` sessions) and is delivered via a dedicated `poll_owner_directive` tool response—never `clientContent` `role: "user"`—eliminating counterparty role-spoofing.

---

## 7. Approval Hardening, Lock Rank (`RankCalls = 38`), Ring-0 TCB & CLI

1. **Hard-Coded `voice_call` Gate (`internal/approvals/` & `internal/hooks/`):**
   - Register `Ring0ProposeOnlyRuleIDs = {"rsi_apply": true, "voice_call": true}` across all `PreToolUse` evaluation sites (`pre_tool.go:418, 564, 719`) and ignore any `config.yaml` override attempting to weaken `voice_call` below `ModeAlways`.
   - `CreateWithOptions` and `ApproveProposal` reject `ActionType == "voice_call"` unless `CommandArgv` is canonically `[<hq>, "call", "start", "--plan-file={{payload_file}}"]`; `PreToolUse` denies raw `hq propose` wrapping `voice_call` commands and directs agents to `hq call propose`.
   - Extend `shouldMintExecApprovalCap` (`presence.go:580`) to `"voice_call"` and enforce `CallPlan.NotAfter` (default `30m` from proposal creation, plus `08:00–20:00` callee local-time check unless `--allow-off-hours` is set in the plan) so stale approvals clicked at 2 AM never dial overnight.
   - Defense-in-depth `(?i)` regexes block `hq call start|worker`, `open` (`tel:`, `facetime*:`), `osascript`, `swift`, `shortcuts`, `HQContinuityHelper`, and `*.twilio.com` mutation endpoints.
2. **Store Rank, Protected Ledgers & Ring-0 TCB:**
   - Assign **`RankCalls Rank = 38`** in [`internal/store/store.go`](../../internal/store/store.go) (`< RankEvents = 40`, `< RankOutbox = 60`, `< RankChannels = 65`, `< RankTaint = 70`), add `"calls.json"` to `lockRankedVaultJSONFiles` ([`internal/ci/slop.go`](../../internal/ci/slop.go)) and `protectedLedgerMemorySubs` ([`internal/hooks/pre_tool.go`](../../internal/hooks/pre_tool.go)), and add `"voice"` to `protectedPrivateSubs` and `reVaultPath`.
   - Add `"internal/voice/"`, `"internal/ws/"`, `"cmd/hq/call_cli.go"`, `"internal/hooks/voice_guards.go"`, `"internal/webui/calls.go"`, and `"templates/voice/"` to `Ring0ProtectedPaths` ([`internal/rsi/tcb.go`](../../internal/rsi/tcb.go)).

### CLI Surface

```sh
hq call init                                        # Interactive TTY setup for <vault>/private/voice/config.json (0600)
hq call use <macos-continuity|twilio-media-streams> # Swap default CallTransport backend in 1 command
hq call voice enroll [--lang=en-US|zh-CN]           # Record/import reference + consent WAVs -> stateless voicekey_... (store=false)
hq call voice test | revoke                         # Audition or wipe local/remote replicated voice persona
hq call setup --transport=macos-continuity          # Compile embedded Swift bundle & stage trust.json proposal
hq call doctor [--transport=...] [--repair] [--json]# Preflight bundle/TCC/AX isolation, tunnels, or repair mic state
hq call propose --to="+18005550199" --callee="..." \
  --goal="..." [--voice=assistant|my-voice] [--transport=...] [--max-duration=30m] [--max-cost=1.00]
hq call start --plan-file={{payload_file}}          # Approval-only (verifies HQ_APPROVAL_EXEC_* + fd 3 plan, returns <500ms)
hq call status [--call=<id>] [--json]               # Taint-free structured state, duration, cost meter & active transport
hq call transcript --call=<id>                      # Read scrubbed call transcript (marks LLM caller session tainted)
hq call listen --call=<id> --on|--off               # Transport-agnostic live "Listen In" audio toggle
hq call steer --call=<id> --say="..."               # Owner-authenticated mid-call instruction via toolResponse
hq call takeover --call=<id> [--via=desktop|phone]  # Hard-stop AI, disarm watchdogs & hand live voice to Desktop or Phone
hq call hangup --call=<id>                          # Immediate deterministic termination (disarmed once human joins)
```

---

## 8. Post-Approval Implementation Roadmap (Phase 2A–2D)

| Phase | Milestone | Key Deliverables & Verification |
| :--- | :--- | :--- |
| **Phase 2A: Pure-Go Core, In-Binary Approval Cap & Mock E2E** | Zero-dep `internal/ws` + `internal/voice` + Ring-0 gates | Strict RFC 6455 `internal/ws`, `dsp`/`mulaw`/`dtmf`/`tones`/`scrub`, `LiveBridge` (`transparent` resume, `usageMetadata` + Hold Mode, `toolResponse` steering), `HQ_APPROVAL_EXEC_*` + `{{payload_file}}` `Setsid` `< 2s` test, `RankCalls = 38`, dual-GOOS `go vet`. |
| **Phase 2B: `macos-continuity` + `BlackHole 2ch` Prototype** | End-to-end desktop Continuity call | `HQContinuityHelper.app` (`StageTrustProposal`, LaunchServices TCC isolation, epoch-framed `AF_UNIX` + pull credits, dynamic `ProcessTap` + software `Listen In`, `mic_restore.json` reaper, AX keypad DTMF, debounced hangup vs. iPhone-pickup state machine). |
| **Phase 2C: `twilio-media-streams` (`:4243`) & `:4242` Drawer** | 1-command cloud PSTN swap parity | Isolated `:4243` daemon ingress (`.webui.go` proxy-header hardening), `<Conference>` + AI `<Stream>` (`<Parameter cap>`), screened `Press-1` `HandoverPhone`, `:4242` CSRF-gated WebAudio `Listen In` & `HandoverDesktop`. |
| **Phase 2D: `CUJ-60` Regression Gate & Cost Telemetry** | Full CI harness & observability | `TestCUJ60_VoiceCallApprovalGateBargeInAndTransportParity` + [`docs/product/0003-critical-user-journeys.md`](../product/0003-critical-user-journeys.md) sync (`Gate H5-E`), `hq obs` voice cost attribution. |

---

## 9. Locked UX & Safety Parameters

1. **Default Per-Call Ceilings:** `max_duration = 30m` (`1800s`) and `max_cost_usd = $1.00` (metered via `usageMetadata` + carrier rate, graceful wrap-up at `85%`, `NotAfter = 30m` approval freshness + `08:00–20:00` callee local-time guard).
2. **Call Audio Monitoring:** **Quiet by default** (`monitor_audio_default = false`) with live `"Listen In"` toggle (`hq call listen --on|--off`) across both `macos-continuity` (software output tee) and `twilio-media-streams` (`:4242` CSRF WebAudio).
3. **Two-Tier Escalation & Dual Takeover:** Silent 1-tap `ask_owner` / `hq call steer` via authenticated `toolResponse` first; when live human voice is required, symmetric **`HandoverDesktop`** and **`HandoverPhone`** across both `macos-continuity` and `twilio-media-streams`, immediately disarming AI watchdogs and capture (`VC-9`).
4. **Optional Personal Voice Persona (`--voice=assistant | my-voice`):** Defaults to `assistant` (`models/gemini-3.8-live` studio voice for fastest `~350ms` turn latency), with opt-in `my-voice` backed by stateless `POST /v1beta/voices` (`store=false` `voicekey_...` auto-renewed from `<vault>/private/voice/persona/`) + streaming `gemini-3.8-flash-lite-tts` `24kHz` `audio/l16` PCM, explicit AI disclosure, and automatic `bank`/`gov` anti-spoofing blocks (`VC-11`).
