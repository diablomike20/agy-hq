package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/voice"
)

func runCallCLI(rootDir, vaultDir string, args []string) {
	if len(args) == 0 {
		printCallUsage()
		os.Exit(1)
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "init":
		runCallInitCLI(vaultDir, rest)
	case "use":
		runCallUseCLI(vaultDir, rest)
	case "voice":
		runCallVoiceCLI(vaultDir, rest)
	case "setup":
		runCallSetupCLI(vaultDir, rest)
	case "doctor":
		runCallDoctorCLI(vaultDir, rest)
	case "test-live":
		runCallTestLiveCLI(vaultDir, rest)
	case "propose":
		runCallProposeCLI(vaultDir, rest)
	case "start":
		runCallStartCLI(vaultDir, rest)
	case "worker":
		runCallWorkerCLI(vaultDir, rest)
	case "status":
		runCallStatusCLI(vaultDir, rest)
	case "transcript":
		runCallTranscriptCLI(vaultDir, rest)
	case "listen":
		runCallListenCLI(vaultDir, rest)
	case "steer":
		runCallSteerCLI(vaultDir, rest)
	case "takeover":
		runCallTakeoverCLI(vaultDir, rest)
	case "hangup":
		runCallHangupCLI(vaultDir, rest)
	default:
		printCallUsage()
		os.Exit(1)
	}
}

func printCallUsage() {
	fmt.Println(`Usage: hq call <subcommand> [flags]

Subcommands:
  init [--stdin-json]                                  Configure <vault>/private/voice/config.json (0600)
  use <macos-continuity|twilio-media-streams|loopback-mock>  Swap default CallTransport in 1 command
  voice <enroll|import|status|test|revoke>             Manage optional personal voice replication (--voice=my-voice)
  setup [--transport=macos-continuity]                 Compile embedded HQContinuityHelper.app & stage trust.json proposal
  doctor [--transport=...] [--repair] [--request-ax] [--json] Verify bundle trust, signing, BlackHole 2ch, TCC, or repair mic state
  test-live [--prompt="..."] [--play]                  Verify real Gemini Live API WebSocket auth & 24kHz audio synthesis
  propose --to=<E.164> --callee="..." --goal="..."     Stage an approval-bound outbound call proposal (30m / $1.00 defaults)
  status [--call=<id>] [--json]                        Show active/recent call status, cost meter & transport (taint-free)
  transcript [--call=<id>] [--json]                    Read scrubbed call transcript (marks caller LLM session tainted)
  listen [--call=<id>] --on|--off                      Toggle live "Listen In" speaker audio
  steer [--call=<id>] --say="..."                      Send authenticated owner mid-call steering via toolResponse
  takeover [--call=<id>] [--via=desktop|phone]         Hard-stop AI, disarm watchdogs & hand live voice to Desktop/Phone
  hangup [--call=<id>]                                 End an active AI-driven call (disarmed once human joins)`)
}

func runCallInitCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call init", flag.ExitOnError)
	stdinJSON := fs.Bool("stdin-json", false, "Read partial/full Config JSON from stdin (never pass secrets via CLI flags)")
	_ = fs.Parse(args)

	cfg, err := voice.LoadConfig(vaultDir)
	dieIfErr("hq call init load config", err)

	if *stdinJSON {
		raw, rErr := io.ReadAll(io.LimitReader(os.Stdin, 64*1024))
		dieIfErr("hq call init read stdin", rErr)
		var patch voice.Config
		dieIfErr("hq call init decode json", json.Unmarshal(raw, &patch))
		if patch.DefaultTransport != "" {
			cfg.DefaultTransport = patch.DefaultTransport
		}
		if patch.GeminiAPIKey != "" {
			cfg.GeminiAPIKey = patch.GeminiAPIKey
		}
		if patch.GeminiLiveURL != "" {
			cfg.GeminiLiveURL = patch.GeminiLiveURL
		}
		if patch.GeminiAPIBaseURL != "" {
			cfg.GeminiAPIBaseURL = patch.GeminiAPIBaseURL
		}
		if patch.OwnerDisplayName != "" {
			cfg.OwnerDisplayName = patch.OwnerDisplayName
		}
		if patch.AssistantVoiceName != "" {
			cfg.AssistantVoiceName = patch.AssistantVoiceName
		}
		if patch.DefaultVoiceMode != "" {
			cfg.DefaultVoiceMode = patch.DefaultVoiceMode
		}
		if patch.MaxDurationSecs > 0 {
			cfg.MaxDurationSecs = patch.MaxDurationSecs
		}
		if patch.MaxCostUSD > 0 {
			cfg.MaxCostUSD = patch.MaxCostUSD
		}
		if patch.Twilio.AccountSID != "" {
			cfg.Twilio.AccountSID = patch.Twilio.AccountSID
		}
		if patch.Twilio.AuthToken != "" {
			cfg.Twilio.AuthToken = patch.Twilio.AuthToken
		}
		if patch.Twilio.FromNumberE164 != "" {
			cfg.Twilio.FromNumberE164 = patch.Twilio.FromNumberE164
		}
		if patch.Twilio.OwnerPhoneE164 != "" {
			cfg.Twilio.OwnerPhoneE164 = patch.Twilio.OwnerPhoneE164
		}
		if patch.Twilio.PublicBaseURL != "" {
			cfg.Twilio.PublicBaseURL = patch.Twilio.PublicBaseURL
		}
		if patch.Twilio.IngressBindAddr != "" {
			cfg.Twilio.IngressBindAddr = patch.Twilio.IngressBindAddr
		}
	} else {
		br := bufio.NewReader(os.Stdin)
		fmt.Printf("Default transport [%s]: ", cfg.DefaultTransport)
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			cfg.DefaultTransport = strings.TrimSpace(line)
		}
		fmt.Printf("Owner display name [%s]: ", cfg.OwnerDisplayName)
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			cfg.OwnerDisplayName = strings.TrimSpace(line)
		}
		fmt.Print("Paid-Tier Google AI Studio GEMINI_API_KEY (leave blank to keep existing): ")
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			cfg.GeminiAPIKey = strings.TrimSpace(line)
		}
	}

	dieIfErr("hq call init save config", voice.SaveConfig(vaultDir, cfg))
	fmt.Printf("Saved voice configuration to %s (0600, transport=%s, maxDuration=%ds, maxCost=$%.2f)\n",
		voice.ConfigPath(vaultDir), cfg.DefaultTransport, cfg.MaxDurationSecs, cfg.MaxCostUSD)
}

func runCallUseCLI(vaultDir string, args []string) {
	fs, asJSON := newJSONFlagSet("call use")
	_ = fs.Parse(args)
	if fs.NArg() < 1 {
		fatalf("usage: hq call use <macos-continuity|twilio-media-streams|loopback-mock>")
	}
	cfg, err := voice.SetDefaultTransport(vaultDir, fs.Arg(0))
	dieIfErr("hq call use", err)
	if *asJSON {
		printJSON(map[string]interface{}{
			"defaultTransport": cfg.DefaultTransport,
		})
		return
	}
	fmt.Printf("Active default CallTransport switched to %s\n", cfg.DefaultTransport)
}

func runCallVoiceCLI(vaultDir string, args []string) {
	if len(args) == 0 {
		fatalf("usage: hq call voice <enroll|import|status|test|revoke>")
	}
	cfg, err := voice.LoadConfig(vaultDir)
	dieIfErr("hq call voice load config", err)

	sub, rest := args[0], args[1:]
	switch sub {
	case "enroll":
		fs := flag.NewFlagSet("call voice enroll", flag.ExitOnError)
		lang := fs.String("lang", "en-US", "Locale for voice replication consent statement (e.g. en-US, zh-CN)")
		sourceWAV := fs.String("source", "", "Path to 10-30s 24kHz mono 16-bit source WAV sample")
		consentWAV := fs.String("consent", "", "Path to 24kHz mono 16-bit consent WAV reciting verbatim consent sentence")
		storeRemote := fs.Bool("store-remote", false, "Store voice profile on Google servers instead of stateless voicekey_... (default false)")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		if strings.TrimSpace(*sourceWAV) == "" || strings.TrimSpace(*consentWAV) == "" {
			fmt.Printf("Personal Voice Enrollment (%s):\n", *lang)
			fmt.Printf("1. Record a 15s natural speech sample (24kHz mono 16-bit WAV) -> --source=<path>\n")
			fmt.Printf("2. Record the verbatim consent line (24kHz mono 16-bit WAV) -> --consent=<path>:\n   %q\n", voice.ConsentStatementForLocale(*lang))
			fmt.Println("3. Re-run: hq call voice enroll --lang=" + *lang + " --source=<src.wav> --consent=<consent.wav>")
			os.Exit(1)
		}
		vp, eErr := voice.EnrollVoicePersona(context.Background(), vaultDir, cfg, *lang, *sourceWAV, *consentWAV, *storeRemote)
		dieIfErr("hq call voice enroll", eErr)
		if *asJSON {
			printJSON(vp)
			return
		}
		fmt.Printf("Enrolled personal voice persona (lang=%s, storeRemote=%v, expiresAt=%s)\n", vp.Language, vp.StoreRemote, vp.ExpiresAt)

	case "import":
		fs := flag.NewFlagSet("call voice import", flag.ExitOnError)
		voiceID := fs.String("id", "", "Existing Google AI Studio voice_... ID")
		lang := fs.String("lang", "en-US", "Locale")
		_ = fs.Parse(rest)
		vp, iErr := voice.ImportVoicePersona(vaultDir, *voiceID, *lang)
		dieIfErr("hq call voice import", iErr)
		fmt.Printf("Imported AI Studio voice persona %s (lang=%s)\n", vp.RemoteVoiceID, vp.Language)

	case "status":
		fs, asJSON := newJSONFlagSet("call voice status")
		_ = fs.Parse(rest)
		vp, ok, pErr := voice.LoadPersona(vaultDir)
		dieIfErr("hq call voice status", pErr)
		if *asJSON {
			printJSON(map[string]interface{}{"enrolled": ok, "persona": vp})
			return
		}
		if !ok {
			fmt.Println("No personal voice persona enrolled (defaulting to studio --voice=assistant).")
			return
		}
		fmt.Printf("Personal voice enrolled: lang=%s storeRemote=%v expiresAt=%s\n", vp.Language, vp.StoreRemote, vp.ExpiresAt)

	case "test":
		fs := flag.NewFlagSet("call voice test", flag.ExitOnError)
		text := fs.String("text", "Hi there! I'm Zhijie Shen's AI assistant calling in their authorized voice on a transcribed line. Do you offer free on-site quotes for backyard fence repairs in Santa Clara?", "Text to synthesize")
		play := fs.Bool("play", false, "Play synthesized 24kHz audio on Mac speakers via afplay")
		outFile := fs.String("out", "", "Optional output WAV file path")
		_ = fs.Parse(rest)
		ref, rErr := voice.EnsureValidVoiceRef(context.Background(), vaultDir, cfg)
		dieIfErr("hq call voice test", rErr)
		var pcm []byte
		dieIfErr("hq call voice test synthesize", voice.SynthesizeReplicatedSpeech(context.Background(), cfg, ref, *text, func(b []byte) {
			pcm = append(pcm, b...)
		}))
		durSec := float64(len(pcm)) / (24000.0 * 2.0)
		fmt.Printf("Synthesized %d bytes (%.2fs @ 24kHz) using personal voice persona\n", len(pcm), durSec)
		wavTarget := strings.TrimSpace(*outFile)
		if wavTarget == "" && *play {
			wavTarget = filepath.Join(os.TempDir(), "hq-my-voice-test.wav")
		}
		if wavTarget != "" && len(pcm) > 0 {
			dieIfErr("write test wav", writePCM24kWAV(wavTarget, pcm))
			if *play {
				_ = exec.Command("/usr/bin/afplay", wavTarget).Run()
			}
		}

	case "revoke":
		dieIfErr("hq call voice revoke", voice.RevokeVoicePersona(context.Background(), vaultDir, cfg))
		fmt.Println("Revoked and deleted personal voice persona.")

	default:
		fatalf("unknown `hq call voice` subcommand %q (expected enroll, import, status, test, revoke)", sub)
	}
}

func runCallSetupCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call setup", flag.ExitOnError)
	transport := fs.String("transport", "macos-continuity", "Transport to set up (macos-continuity)")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	if strings.ToLower(strings.TrimSpace(*transport)) != "macos-continuity" {
		fatalf("hq call setup only compiles helper bundles for --transport=macos-continuity")
	}
	convID := vault.ResolveConversationID()
	prop, bundle, signNote, err := voice.BuildAndStageContinuityHelper(vaultDir, convID)
	dieIfErr("hq call setup", err)
	if *asJSON {
		printJSON(map[string]interface{}{
			"proposal": prop,
			"sourceId": bundle.Target.SourceID,
			"files":    len(bundle.Target.Files),
			"signing":  signNote,
		})
		return
	}
	fmt.Printf("Compiled %s (%d files, %s)\n", voice.ContinuityBundlePath(vaultDir), len(bundle.Target.Files), signNote)
	fmt.Printf("Staged trust proposal %s (sha256: %s)\nApprove via `hq approve %s --sha256=%s` to pin into private/trust.json.\n",
		prop.ID, prop.SHA256[:12], prop.ID, prop.SHA256[:12])
}

func runCallDoctorCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call doctor", flag.ExitOnError)
	transport := fs.String("transport", "", "Transport to inspect (defaults to configured defaultTransport)")
	repair := fs.Bool("repair", false, "Reap orphaned calls and repair stale mic_restore.json")
	requestAX := fs.Bool("request-ax", false, "Register HQContinuityHelper.app in macOS Accessibility Settings via AXIsProcessTrustedWithOptions")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	if *requestAX {
		dieIfErr("hq call doctor --request-ax", voice.RequestContinuityAccessibilityPrompt(vaultDir))
	}
	checks := voice.RunDoctor(vaultDir, *transport, *repair)
	if *asJSON {
		printJSON(checks)
		return
	}
	for _, c := range checks {
		fmt.Printf("[%s] %-26s %s\n", c.Status, c.Name, c.Detail)
	}
}

func runCallTestLiveCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call test-live", flag.ExitOnError)
	prompt := fs.String("prompt", "Say a friendly one-sentence test greeting confirming that the Gemini Live voice bridge is working.", "Prompt to speak")
	play := fs.Bool("play", false, "Play synthesized 24kHz reply via macOS afplay")
	outWAV := fs.String("out", "", "Optional output WAV path")
	_ = fs.Parse(args)

	cfg, err := voice.LoadConfig(vaultDir)
	dieIfErr("hq call test-live load config", err)

	plan := voice.CallPlan{
		SchemaVersion:    1,
		CallID:           voice.NewCallID(),
		DestinationE164:  "+18005550199",
		CalleeName:       "Self Diagnostic",
		Goal:             "Verify live Gemini WebSocket voice synthesis",
		Transport:        "loopback-mock",
		VoiceMode:        voice.VoiceModeAssistant,
		MaxDurationSecs:  60,
		MaxCostUSD:       0.10,
		OwnerDisplayName: cfg.OwnerDisplayName,
	}
	eng := voice.NewNativeLiveEngine(cfg, plan)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	t0 := time.Now()
	dieIfErr("hq call test-live connect", eng.Start(ctx))
	defer eng.Close()
	connectMS := time.Since(t0).Milliseconds()

	t1 := time.Now()
	dieIfErr("hq call test-live prompt", eng.SendDiagnosticPrompt(*prompt))

	var pcm24k []byte
	var transcript strings.Builder
	var firstAudioMS int64 = -1
	for {
		select {
		case <-ctx.Done():
			fatalf("hq call test-live timed out waiting for Gemini Live reply (audio=%d bytes)", len(pcm24k))
		case ev := <-eng.Events():
			if ev.Err != nil {
				fatalf("hq call test-live stream error: %v", ev.Err)
			}
			if len(ev.Audio24k) > 0 {
				if firstAudioMS < 0 {
					firstAudioMS = time.Since(t1).Milliseconds()
				}
				pcm24k = append(pcm24k, ev.Audio24k...)
			}
			if ev.OutputTranscript != "" {
				transcript.WriteString(ev.OutputTranscript)
			}
			if ev.TurnComplete {
				durSec := float64(len(pcm24k)) / (24000.0 * 2.0)
				fmt.Printf("Gemini Live OK! connect=%dms firstAudio=%dms audio=%d bytes (%.2fs @ 24kHz)\n",
					connectMS, firstAudioMS, len(pcm24k), durSec)
				if s := strings.TrimSpace(transcript.String()); s != "" {
					fmt.Printf("Transcript: %s\n", s)
				}
				wavTarget := strings.TrimSpace(*outWAV)
				if wavTarget == "" && *play {
					wavTarget = filepath.Join(os.TempDir(), "hq-test-live.wav")
				}
				if wavTarget != "" && len(pcm24k) > 0 {
					dieIfErr("write wav", writePCM24kWAV(wavTarget, pcm24k))
					if *play {
						_ = exec.Command("/usr/bin/afplay", wavTarget).Run()
					}
				}
				return
			}
		}
	}
}

func writePCM24kWAV(path string, pcm []byte) error {
	hdr := make([]byte, 44)
	copy(hdr[0:4], "RIFF")
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(36+len(pcm)))
	copy(hdr[8:12], "WAVE")
	copy(hdr[12:16], "fmt ")
	binary.LittleEndian.PutUint32(hdr[16:20], 16)
	binary.LittleEndian.PutUint16(hdr[20:22], 1)     // PCM
	binary.LittleEndian.PutUint16(hdr[22:24], 1)     // mono
	binary.LittleEndian.PutUint32(hdr[24:28], 24000) // 24kHz
	binary.LittleEndian.PutUint32(hdr[28:32], 48000) // byte rate
	binary.LittleEndian.PutUint16(hdr[32:34], 2)     // block align
	binary.LittleEndian.PutUint16(hdr[34:36], 16)    // bits/sample
	copy(hdr[36:40], "data")
	binary.LittleEndian.PutUint32(hdr[40:44], uint32(len(pcm)))
	return os.WriteFile(path, append(hdr, pcm...), 0o600)
}

func runCallProposeCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call propose", flag.ExitOnError)
	toRaw := fs.String("to", "", "Destination phone number in E.164 format (e.g. +18005550199)")
	callee := fs.String("callee", "", "Callee display name (e.g. 'Acme Dental')")
	category := fs.String("category", "", "Optional callee category (business, personal, bank, gov)")
	goal := fs.String("goal", "", "Concise approved goal for the phone call")
	transportFlag := fs.String("transport", "", "Override CallTransport (defaults to config defaultTransport)")
	voiceFlag := fs.String("voice", "", "Voice persona mode: assistant (default) or my-voice")
	voiceName := fs.String("voice-name", "", "Optional Gemini studio voice name (e.g. Puck, Kore)")
	maxDur := fs.Duration("max-duration", 0, "Maximum call duration (default 30m)")
	maxCost := fs.Float64("max-cost", 0, "Maximum call cost in USD (default 1.00)")
	monitorAudio := fs.Bool("listen-in", false, "Start with Listen-In audio enabled (default false: quiet)")
	allowOffHours := fs.Bool("allow-off-hours", false, "Explicitly permit dialing outside 08:00-20:00 callee local time")
	calleeTZ := fs.String("tz", "", "Callee IANA timezone for 08:00-20:00 local-time check")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	cfg, err := voice.LoadConfig(vaultDir)
	dieIfErr("hq call propose load config", err)

	destE164, err := voice.NormalizeDestinationE164(*toRaw)
	dieIfErr("hq call propose destination firewall", err)

	trName := strings.TrimSpace(*transportFlag)
	if trName == "" {
		trName = cfg.DefaultTransport
	}
	reg := voice.NewRegistry(vaultDir, cfg)
	tr, err := reg.Get(trName)
	dieIfErr("hq call propose transport", err)

	vMode := voice.VoiceMode(strings.ToLower(strings.TrimSpace(*voiceFlag)))
	if vMode == "" {
		vMode = cfg.DefaultVoiceMode
	}
	if vMode == "" {
		vMode = voice.VoiceModeAssistant
	}

	durSecs := cfg.MaxDurationSecs
	if *maxDur > 0 {
		durSecs = int(maxDur.Seconds())
	}
	costCap := cfg.MaxCostUSD
	if *maxCost > 0 {
		costCap = *maxCost
	}

	now := time.Now()
	plan := voice.CallPlan{
		SchemaVersion:    1,
		CallID:           voice.NewCallID(),
		DestinationE164:  destE164,
		CalleeName:       strings.TrimSpace(*callee),
		CalleeCategory:   strings.TrimSpace(*category),
		Goal:             strings.TrimSpace(*goal),
		Transport:        tr.Name(),
		VoiceMode:        vMode,
		VoiceName:        strings.TrimSpace(*voiceName),
		MaxDurationSecs:  durSecs,
		MaxCostUSD:       costCap,
		MonitorAudio:     *monitorAudio || cfg.MonitorAudioDefault,
		AllowOffHours:    *allowOffHours,
		CalleeTimezone:   strings.TrimSpace(*calleeTZ),
		OwnerDisplayName: cfg.OwnerDisplayName,
		ConversationID:   vault.ResolveConversationID(),
		CreatedAt:        now.UTC().Format(time.RFC3339),
		NotAfter:         now.Add(voice.DefaultProposalWindow).UTC().Format(time.RFC3339),
	}
	dieIfErr("hq call propose validate plan", voice.ValidateCallPlan(plan, now))

	planBytes, err := json.MarshalIndent(plan, "", "  ")
	dieIfErr("hq call propose marshal plan", err)

	caps := tr.Capabilities()
	voiceBanner := "Studio Assistant (" + cfg.AssistantVoiceName + ")"
	if plan.VoiceMode == voice.VoiceModeMyVoice {
		voiceBanner = "PERSONAL REPLICATED VOICE (my-voice; transparent AI disclosure still spoken first)"
	}
	preview := fmt.Sprintf(
		"Call %s (%s)\nTransport: %s — Caller ID: %s\nVoice: %s\nGoal: %s\nLimits: max %dm | max $%.2f | Listen-In: %v | Expires: %s\nOpening disclosure: %q",
		plan.CalleeName, plan.DestinationE164, plan.Transport, caps.CallerIDLabel,
		voiceBanner, plan.Goal, plan.MaxDurationSecs/60, plan.MaxCostUSD, plan.MonitorAudio, plan.NotAfter,
		voice.MandatoryOpeningDisclosure(plan),
	)

	exe := extension.ResolveSelfHQExecutable()
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "voice_call",
		Summary:        fmt.Sprintf("Place voice call to %s (%s) via %s [%s]", plan.CalleeName, plan.DestinationE164, plan.Transport, plan.VoiceMode),
		CommandArgv:    []string{exe, "call", "start", "--plan-file={{payload_file}}"},
		ConversationID: plan.ConversationID,
		PayloadBytes:   append(planBytes, '\n'),
		Metadata: map[string]string{
			"callId":       plan.CallID,
			"destination":  plan.DestinationE164,
			"transport":    plan.Transport,
			"voiceMode":    string(plan.VoiceMode),
			"expiresAt":    plan.NotAfter,
			"bodyPreview":  preview,
			"draftPayload": string(planBytes),
		},
	})
	dieIfErr("hq call propose create proposal", err)

	if *asJSON {
		printJSON(map[string]interface{}{
			"proposal": prop,
			"plan":     plan,
			"preview":  preview,
		})
		return
	}
	fmt.Printf("Staged voice call proposal %s (sha256: %s)\n\n%s\n", prop.ID, prop.SHA256[:12], preview)
}

// runCallStartCLI is strictly approval-only: verifies HQ_APPROVAL_EXEC_* in-binary (VC-2),
// reads the SHA-256-verified CallPlan from /dev/fd/3, and spawns a detached Setsid worker
// returning in <500ms without leaking CombinedOutput pipes (VC-3).
func runCallStartCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call start", flag.ExitOnError)
	planFile := fs.String("plan-file", "", "Verified CallPlan path (typically /dev/fd/3 from hq approve)")
	_ = fs.Parse(args)

	dieIfErr("hq call start approval proof", approvals.VerifyAndConsumeVoiceExecApproval(vaultDir))

	if strings.TrimSpace(*planFile) == "" {
		fatalf("hq call start: --plan-file is required")
	}
	rawPlan, err := os.ReadFile(*planFile)
	dieIfErr("hq call start read plan", err)

	var plan voice.CallPlan
	dieIfErr("hq call start decode plan", json.Unmarshal(rawPlan, &plan))
	dieIfErr("hq call start validate plan", voice.ValidateCallPlan(plan, time.Now()))

	if err := os.MkdirAll(voice.RunDir(vaultDir), 0o700); err != nil {
		fatalf("hq call start mkdir run: %v", err)
	}
	logPath := filepath.Join(voice.RunDir(vaultDir), plan.CallID+".log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	dieIfErr("hq call start open worker log", err)
	defer logFile.Close()

	devNull, err := os.Open(os.DevNull)
	dieIfErr("hq call start open devnull", err)
	defer devNull.Close()

	planR, planW, err := os.Pipe()
	dieIfErr("hq call start plan pipe", err)
	readyR, readyW, err := os.Pipe()
	dieIfErr("hq call start ready pipe", err)

	exe, err := os.Executable()
	if err != nil || exe == "" {
		exe = extension.ResolveSelfHQExecutable()
	}
	workerCmd := exec.Command(exe, "call", "worker", "--call="+plan.CallID)
	workerCmd.Stdin = devNull
	workerCmd.Stdout = logFile
	workerCmd.Stderr = logFile
	workerCmd.ExtraFiles = []*os.File{planR, readyW} // child fd 3 = planR, fd 4 = readyW
	workerCmd.Env = approvals.SanitizedApprovalEnv(vaultDir)
	workerCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := workerCmd.Start(); err != nil {
		_ = planR.Close()
		_ = planW.Close()
		_ = readyR.Close()
		_ = readyW.Close()
		fatalf("hq call start spawn worker: %v", err)
	}
	_ = planR.Close()
	_ = readyW.Close()

	_, _ = planW.Write(rawPlan)
	_ = planW.Close()

	// Wait up to 5s for the worker to bind <call-id>.sock & write its initial RankCalls lease.
	readyCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(io.LimitReader(readyR, 1024))
		readyCh <- strings.TrimSpace(string(b))
	}()
	select {
	case msg := <-readyCh:
		_ = readyR.Close()
		if msg != "READY" {
			fatalf("hq call worker failed startup: %s", msg)
		}
	case <-time.After(5 * time.Second):
		_ = readyR.Close()
		fatalf("hq call worker startup timed out after 5s")
	}

	workerPID := workerCmd.Process.Pid
	_ = workerCmd.Process.Release()
	printJSON(map[string]interface{}{
		"callId":    plan.CallID,
		"status":    "dialing",
		"transport": plan.Transport,
		"voiceMode": plan.VoiceMode,
		"workerPid": workerPID,
	})
}

func runCallWorkerCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call worker", flag.ExitOnError)
	callID := fs.String("call", "", "Canonical call ID")
	_ = fs.Parse(args)

	planFile := os.NewFile(3, "plan-pipe")
	readyFile := os.NewFile(4, "ready-pipe")
	signalReady := func(msg string) {
		if readyFile != nil {
			_, _ = io.WriteString(readyFile, msg+"\n")
			_ = readyFile.Close()
			readyFile = nil
		}
	}

	rawPlan, err := io.ReadAll(io.LimitReader(planFile, 256*1024))
	_ = planFile.Close()
	if err != nil {
		signalReady("ERR: read plan: " + err.Error())
		os.Exit(1)
	}
	var plan voice.CallPlan
	if err := json.Unmarshal(rawPlan, &plan); err != nil {
		signalReady("ERR: parse plan: " + err.Error())
		os.Exit(1)
	}
	if strings.TrimSpace(*callID) != "" && plan.CallID != strings.TrimSpace(*callID) {
		signalReady("ERR: call id mismatch")
		os.Exit(1)
	}
	cfg, err := voice.LoadConfig(vaultDir)
	if err != nil {
		signalReady("ERR: load config: " + err.Error())
		os.Exit(1)
	}
	reg := voice.NewRegistry(vaultDir, cfg)
	tr, err := reg.Get(plan.Transport)
	if err != nil {
		signalReady("ERR: transport: " + err.Error())
		os.Exit(1)
	}

	sup, err := voice.NewCallSupervisor(voice.SupervisorOptions{
		VaultDir:  vaultDir,
		Config:    cfg,
		Plan:      plan,
		Transport: tr,
		OnReady:   func() { signalReady("READY") },
	})
	if err != nil {
		signalReady("ERR: supervisor: " + err.Error())
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if _, err := sup.Run(ctx); err != nil {
		signalReady("ERR: " + err.Error())
		fmt.Fprintf(os.Stderr, "hq call worker error: %v\n", err)
		os.Exit(1)
	}
}

func runCallStatusCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call status", flag.ExitOnError)
	callID := fs.String("call", "", "Specific call ID (defaults to active or most recent)")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call status", err)
	if *asJSON {
		printJSON(rec)
		return
	}
	fmt.Printf("Call %s [%s] -> %s (%s)\n  Transport: %s | Voice: %s | Listen-In: %v | Duration: %ds | Est Cost: $%.4f\n",
		rec.CallID, rec.State, rec.CalleeName, rec.DestinationE164, rec.Transport, rec.VoiceMode, rec.MonitorAudio, rec.DurationSecs, rec.EstimatedCostUSD)
	if rec.PendingPrompt != nil {
		fmt.Printf("  Pending Question: %s (options: %s)\n", rec.PendingPrompt.Question, strings.Join(rec.PendingPrompt.Options, " | "))
	}
	if len(rec.Notes) > 0 {
		fmt.Printf("  Notes: %s\n", strings.Join(rec.Notes, "; "))
	}
}

func runCallTranscriptCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call transcript", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call transcript lookup", err)

	// VC-5: Reading external counterparty speech transcripts taints the caller LLM session.
	if convID := vault.ResolveConversationID(); convID != "" {
		_ = taint.MarkSession(vaultDir, convID, "voice_transcript:"+rec.CallID)
	}

	entries, err := voice.ReadTranscriptEntries(vaultDir, rec.CallID)
	dieIfErr("hq call transcript read", err)
	if *asJSON {
		printJSON(map[string]interface{}{"callId": rec.CallID, "entries": entries})
		return
	}
	for _, e := range entries {
		fmt.Printf("[%s] %s: %s\n", e.Timestamp, e.Speaker, e.Text)
	}
}

func runCallListenCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call listen", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID (defaults to active call)")
	on := fs.Bool("on", false, "Enable live Listen-In speaker audio")
	off := fs.Bool("off", false, "Disable Listen-In (quiet mode)")
	_ = fs.Parse(args)
	if *on == *off {
		fatalf("hq call listen: specify exactly one of --on or --off")
	}
	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call listen lookup", err)
	resp, err := voice.SendControlCommand(vaultDir, rec.CallID, voice.ControlRequest{Op: "listen", Enabled: *on})
	dieIfErr("hq call listen", err)
	fmt.Printf("Call %s Listen-In set to %v\n", rec.CallID, resp.Record.MonitorAudio)
}

func runCallSteerCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call steer", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID (defaults to active call)")
	say := fs.String("say", "", "Owner directive or option answer to deliver via authenticated toolResponse")
	_ = fs.Parse(args)

	// VC-5: Deny unprompted steering from [Auto], subagent, or tainted sessions.
	if convID := vault.ResolveConversationID(); convID != "" {
		isFD := kernel.IsFrontDeskConversation(vaultDir, convID)
		pol := authz.Resolve(vaultDir, convID, authz.ResolveHints{
			IsFrontDesk:  isFD,
			IsSubagent:   !isFD && kernel.IsSubagentConversation(vaultDir, convID),
			IsAutoWorker: false,
		})
		if pol.Tainted || pol.IngressTrust != authz.IngressOwnerInteractive {
			fatalf("hq call steer denied (VC-5): only interactive untainted owner sessions may steer live calls (profile=%s)", pol.Profile)
		}
	}
	if flags := approvals.ScanOutboundContextualPII(vaultDir, *say); len(flags) > 0 {
		fatalf("hq call steer blocked by contextual PII guard: %s", strings.Join(flags, ", "))
	}
	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call steer lookup", err)
	resp, err := voice.SendControlCommand(vaultDir, rec.CallID, voice.ControlRequest{Op: "steer", Text: strings.TrimSpace(*say)})
	dieIfErr("hq call steer", err)
	fmt.Printf("Steered call %s (%s)\n", rec.CallID, resp.Detail)
}

func runCallTakeoverCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call takeover", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID (defaults to active call)")
	via := fs.String("via", "desktop", "Handover path: desktop or phone")
	_ = fs.Parse(args)

	mode := voice.HandoverMode(strings.ToLower(strings.TrimSpace(*via)))
	if mode != voice.HandoverDesktop && mode != voice.HandoverPhone {
		fatalf("hq call takeover: --via must be desktop or phone")
	}
	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call takeover lookup", err)
	resp, err := voice.SendControlCommand(vaultDir, rec.CallID, voice.ControlRequest{Op: "takeover", HandoverMode: mode})
	dieIfErr("hq call takeover", err)
	fmt.Printf("Call %s handed over via %s (%s)\n", rec.CallID, mode, resp.Detail)
}

func runCallHangupCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call hangup", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID (defaults to active call)")
	_ = fs.Parse(args)

	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call hangup lookup", err)
	_, err = voice.SendControlCommand(vaultDir, rec.CallID, voice.ControlRequest{Op: "hangup"})
	dieIfErr("hq call hangup", err)
	fmt.Printf("Ended call %s\n", rec.CallID)
}
