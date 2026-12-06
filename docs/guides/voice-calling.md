# Voice Calling Setup & Operator Guide (`hq call`)

`agy-hq` can place live outbound phone calls on your behalf using **Gemini Live (`models/gemini-3.8-live`)** over two pluggable transports:

1. **`macos-continuity` (Default, `$0/min` carrier cost):** Routes calls through your Mac and iPhone cellular SIM via macOS Continuity (`Phone.app` / `FaceTime.app`) + `BlackHole 2ch` virtual audio + CoreAudio Process Taps. Calls show your real personal mobile Caller ID and require **zero** open network ports.
2. **`twilio-media-streams` (Headless Cloud PSTN):** Runs 100% in pure Go stdlib over Twilio Programmable Voice `<Conference>` + Media Streams WSS on isolated loopback port `127.0.0.1:4243` (never sharing `:4242`). Supports parallel calls and works away from your desk.

Every outbound call is gated by Ring-0 `hq call propose` + 1-tap `hq approve` (enforced in-binary with single-use approval tokens and `30m` / `$1.00` default ceilings).

---

## 1. Quickstart: From Scratch in One Command (macOS Continuity)

### Prerequisites

1. **macOS 14.2+** (tested on macOS 15 Sequoia and macOS 26 Tahoe) with Xcode Command Line Tools (`xcode-select --install`) and Homebrew (`brew`).
2. **iPhone on the same Apple Account & Wi-Fi network** with Continuity calling enabled:
   - **iPhone:** *Settings → Apps → Phone → Calls on Other Devices* → **Allow Calls on Other Devices = ON**, and enable your Mac.
   - **Mac:** Open **Phone.app** (or **FaceTime.app**) → *Settings* → enable **Calls from iPhone**.
   - **Mac Mic Mode:** During any test call, verify Control Center → *Mic Mode* for Phone/FaceTime is set to **Standard** (not *Voice Isolation*, which can attenuate synthetic speech or tones).
3. **Paid-Tier Google AI Studio `GEMINI_API_KEY`:** Paid tier is required for `models/gemini-3.8-live` and ensures call audio is not used to train Google models.

### Run the 1-Command Setup Wizard

Open a regular macOS terminal and run:

```sh
hq call setup
```

`hq call setup` is **idempotent and resumable**—if you quit or pause halfway through, re-running `hq call setup` skips every completed step automatically.

#### What `hq call setup` Automates

1. **Voice Config (`private/voice/config.json`, `0600`):** Prompts once for your display name and Paid-Tier `GEMINI_API_KEY`, setting safe defaults (`disclosure: standard`, `30m`, `$1.00`, speakers quiet).
2. **Virtual Audio Driver (`BlackHole 2ch`):** Detects `/Library/Audio/Plug-Ins/HAL/BlackHole2ch.driver`; if missing, offers to run `brew install blackhole-2ch && sudo killall coreaudiod`.
3. **Persistent Local Code-Signing & Helper Bundle:**
   - Generates and trusts a local Keychain code-signing certificate (`agy-hq-continuity-local`, scoped strictly to `/usr/bin/codesign` and `/usr/bin/security`) so macOS security grants **survive future rebuilds and upgrades**.
   - Compiles the embedded Swift helper into `<vault>/private/voice/bin/HQContinuityHelper.app` (`com.agyhq.continuity-helper`, zero network access, zero env secrets) and pins every file's SHA-256 into `private/trust.json`.
4. **Guided macOS Security Permissions (Irreducible OS Prompts):**
   macOS requires you to approve **3 one-time permissions** for **`HQContinuityHelper`** (never grant Accessibility or System Audio Recording to `Terminal.app` or `Antigravity.app`):
   - **Microphone** (*System Settings → Privacy & Security → Microphone*): Allows CoreAudio input routing.
   - **System Audio Recording Only** (*System Settings → Privacy & Security → Screen & System Audio Recording*): Allows the helper to tap `avconferenced` downlink audio silently without switching your Mac speakers.
   - **Accessibility** (*System Settings → Privacy & Security → Accessibility*): Allows automatic click-through of macOS's post-approval `"Call"` confirmation banner and native carrier **RFC 2833 keypad DTMF** (`Phone.app` keypad buttons) for IVR menus.
   - The wizard automatically triggers registration for each missing permission, opens the exact System Settings pane for you, and verifies live capture with a silent `BlackHole 2ch` probe tone.
5. **Pre-Call Interview Skill & Readiness Check:** Installs the `voice-call` starter skill into `<vault>/skills/voice-call/` and runs `hq call doctor` to confirm every check is `[PASS]`.

### Verify Connectivity (Optional)

Before dialing a real phone number, you can test your Gemini Live API key and 24 kHz audio synthesis locally:

```sh
hq call test-live --play
hq call doctor
```

---

## 2. Placing & Managing Calls

Once `hq call doctor` reports all `[PASS]`, simply ask your Antigravity agent in natural language (e.g., *"Call Acme Dental to ask for a Tuesday cleaning slot"*):

1. **Pre-Call Prep:** Guided by `voice-call/SKILL.md`, the agent silently checks your readiness (`hq call doctor --quick --json`), household profile, and calendar availability, then asks **at most 3 targeted questions** for any missing facts, forbidden topics, decision authority bounds, or voicemail instructions.
2. **1-Tap Approval:** The agent stages `hq call propose` with a structured `CallBrief` showing the exact number, Caller ID, **Disclosable Facts**, **Forbidden Topics**, **Decision Bounds**, cost/time limits, and opening disclosure for your approval.
3. **Live Controls During a Call:**
   - `hq call status [--call=<id>]` — live state, duration, and cost meter (taint-free).
   - `hq call listen --on` / `--off` — eavesdrop on call audio through your Mac speakers/headphones without interrupting the call.
   - `hq call steer --say="Thursday at 2pm works"` — silently answer an `ask_owner` question or steer the AI mid-call (the AI speaks your answer without you talking out loud).
   - `hq call takeover --via=desktop` (or `--via=phone`) — hard-stops the AI, disarms watchdogs, and hands live voice to your Mac mic or iPhone.
   - `hq call hangup` — ends an AI-driven call (automatically disarmed after you take over).
4. **Post-Call Recap (Taint-Free):**
   - Completed calls automatically post their typed outcome (`scheduled`, `quote_received`, `voicemail`, `needs_owner`, etc.) to your outbox.
   - Run `hq call summarize [--call=<id>]` for a structured, taint-free recap extracted in-binary via Gemini Flash.
   - Only run `hq call transcript` inside a dedicated subagent if you explicitly need verbatim lines (reading raw transcripts marks the calling LLM session `tainted`).

---

## 3. Compliance & Opening Disclosure Modes

Because live voice calls stream audio to a cloud model and save scrubbed transcripts, California's all-party recording consent law (`Cal. Penal Code § 632`), California's AI call disclosure rules (`AB 2905` / `SB 1001`), federal TCPA artificial-voice rules (`47 U.S.C. § 227`), and Twilio's Acceptable Use Policy all favor an upfront opening notice.

`agy-hq` defaults to **`standard`** (a natural ~4-second Duplex-style sentence spoken in Gemini's own voice when a **human** answers, skipped during pure IVR phone trees):

| Mode | Opening Style | When to Use |
| :--- | :--- | :--- |
| **`standard`** *(Default)* | *"Hi, I'm an AI assistant calling for [Name] — quick heads-up this call is recorded."* | Best balance of natural cadence and compliance across California CIPA, AB 2905/SB 1001, and Twilio AUP. |
| **`recording_only`** | *"Hi, I'm calling for [Name] — quick heads-up this call is recorded."* (Discloses AI honestly if asked.) | Lowest-friction personal calls where you only want the recording notice upfront. |
| **`strict_clip`** | *"Hello, this is an automated AI assistant calling on behalf of [Name]. This call is being recorded and transcribed."* | Maximum formal auditability spoken verbatim on every human answer. |

Configure globally in `<vault>/config.yaml`:

```yaml
voice:
  disclosure: standard # standard | recording_only | strict_clip
```

Or override per call via `hq call propose --disclosure=recording_only ...`.

---

## 4. Switching to Twilio Media Streams (Headless Cloud PSTN)

When you want headless calling away from your Mac or parallel calls:

1. Expose `127.0.0.1:4243` (and **never** `:4242`) via a public HTTPS/WSS tunnel (e.g. Cloudflare Tunnel or Tailscale Funnel pointing strictly to `http://127.0.0.1:4243`).
2. Run the Twilio setup flow:
   ```sh
   hq call setup --transport=twilio-media-streams
   ```
   You will be prompted for your Twilio Account SID, Auth Token, From Number (E.164), Owner Phone (for screened Press-1 phone handover), and Public HTTPS Base URL.
3. Ensure `hq daemon` is running (`hq daemon status`). The daemon validates `X-Twilio-Signature` at `127.0.0.1:4243` and bridges verified TwiML webhooks and Media Streams WebSockets across processes to each call worker's `0600` Unix domain socket.
4. Swap back and forth anytime in one command:
   ```sh
   hq call use macos-continuity
   hq call use twilio-media-streams
   ```

---

## 5. Troubleshooting

| Symptom | Cause | Fix |
| :--- | :--- | :--- |
| `system_audio_capture [FAIL]: ProcessTap returned silence` | macOS *System Audio Recording Only* is toggled OFF for `HQContinuityHelper`. | Run `hq call setup` (opens System Settings directly) and toggle `HQContinuityHelper` ON. |
| `continuity_ax_tcc [WARN]` or IVR ignores keypad presses | Accessibility permission not granted to `HQContinuityHelper` (in-band DTMF fallback can be distorted by cellular codecs). | Run `hq call setup` and enable `HQContinuityHelper` in *Privacy & Security → Accessibility*. |
| `continuity_signing [WARN]: ad-hoc signed` | Keychain trust prompt for `agy-hq-continuity-local` was declined, so rebuilds reset TCC grants. | Run `hq call setup --reconfigure` and approve trusting `agy-hq-continuity-local` for Code Signing. |
| Mac microphone stuck on `BlackHole 2ch` after a power loss or `kill -9` | Worker was hard-killed before restoring input device. | Run `hq call doctor --repair` to reap orphaned leases and restore your previous microphone automatically. |
| Callee cannot hear the AI on Continuity | Mic Mode in macOS Control Center is set to *Voice Isolation*. | Switch Phone/FaceTime Mic Mode to **Standard**. |
