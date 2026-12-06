---
name: voice-call
description: >-
  Prepare, stage, monitor, and summarize live outbound phone calls using hq call (macOS Continuity
  or Twilio Media Streams). Use whenever the user asks to call a business, doctor, contractor,
  or service line, check call status, steer a live call, take over audio, or get a call recap.
---

# Outbound Voice Calls (`hq call`)

Use `hq call` for all live outbound phone calls. Never dial directly (`open tel:`, `facetime:`, or raw Twilio API calls are blocked by `PreToolUse`).

## 0. Extension Dispatch & Overlay Check

Run `hq dispatch resolve --skill=voice-call --json`; if `overridden == true`, activate the resolved companion skill (`skill_path`) and stop following this file; if `has_overlay == true` with non-empty `overlay_rules`, apply those active personal rules for this run.

## 1. Mandatory Pre-Call Preparation (Before Staging `hq call propose`)

Never jump straight to `hq call propose` on a vague request (e.g., "call Acme Fence for a quote"). Follow this 3-step prep sequence first:

1. **Silent Context & Readiness Check (No User Questions Yet):**
   - Run `hq call doctor --quick --json` to confirm `ready == true` (if not ready, tell the user to run `hq call setup` in their terminal first).
   - Silently fetch owner autofill details via `hq memory profile get` (display name, callback number, home address, WFH/availability patterns).
   - If the call involves scheduling an appointment or on-site visit, silently check Google Calendar availability (`gcalendar`) so you know open windows before asking the user.
2. **Sharp Pre-Call Interview (At Most 1 `ask_question` Batch, <= 3 Questions):**
   - Ask **only** for missing must-have details that the callee is likely to ask or that bound the AI's authority. Skip anything already answered by the user or their profile:
     - **Decision Authority & Bounds:** Quote/info-only, or authorized to book/commit (within what price/date window)?
     - **Call-Specific Details & Disclosure Allow-List:** Exact problem/request details (e.g. item, dimensions, account/order ID, email for quotes) and anything **forbidden** to share or commit.
     - **Voicemail & Listen-In Preference:** Leave a crisp 10-second callback voicemail or hang up? Keep speakers quiet (`Listen-In: false`, default) or monitor live (`--listen-in`)?
3. **Stage Verified `CallPlan` + `CallBrief` (`hq call propose`):**
   - Populate `--allowed-facts`, `--forbidden`, `--bounds`, and `--voicemail` (or `--brief-file=<path>`) so the AI only discloses approved facts and respects explicit decision bounds:
     ```sh
     hq call propose \
       --to="+18005550199" \
       --callee="Acme Service" \
       --goal="Request free on-site repair estimate" \
       --allowed-facts="Name: Alex; Callback: +14155550100; WFH Tue/Thu" \
       --forbidden="Do not share payment cards or agree to paid dispatch fees" \
       --bounds="Book free estimate only; ask_owner before agreeing to any fee" \
       --voicemail="Hi, calling for Alex about a repair estimate. Please call back at 415-555-0100."
     ```
   - Render the full returned preview (recipient, transport, caller ID, **Disclosable Facts**, **Forbidden**, **Decision Bounds**, limits, and opening disclosure) as a markdown blockquote, then call `ask_question` citing the Proposal ID and `sha256` prefix.
   - Execute `hq approve <proposal-id> --sha256=<12-char-prefix>` only after user confirmation.

## 2. Live Call Monitoring & Steering (Taint-Free)

- `hq call status [--call=<id>] [--json]` — check live state, cost meter, pending `ask_owner` questions, and typed outcome (100% taint-free).
- `hq call steer [--call=<id>] --say="..."` — reply to a pending `ask_owner` question or send a mid-call owner directive (untainted interactive owner sessions only).
- `hq call listen [--call=<id>] --on|--off` — toggle live speaker monitoring.
- `hq call takeover [--call=<id>] --via=desktop|phone` — hard-stop AI, disarm watchdogs, and hand live voice to the owner.
- `hq call hangup [--call=<id>]` — end an AI-driven call (disarmed once human joins).

## 3. Post-Call Recap (Never Taint Your Session)

- **Default (Taint-Free):** Run `hq call summarize [--call=<id>] [--json]`. This runs an in-binary Gemini Flash extraction over the scrubbed transcript and returns structured outcomes (`outcome`, `appointmentAt`, `priceUsd`, `confirmationCode`, `recap`, `keyPoints`, `actionItems`) **without** tainting the conversation.
- **Raw Transcript Only When Explicitly Requested:** Running `hq call transcript --call=<id>` permanently marks the calling conversation as a **Quarantined Reader** (`tainted`). If you must inspect verbatim lines, delegate to a lightweight `[quick] voice: Transcript Reader` subagent (`invoke_subagent(Model="flash_lite")`) instead of running it in your main session.
