package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/store"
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
	case "setup":
		runCallSetupCLI(vaultDir, rest)
	case "init":
		runCallInitCLI(vaultDir, rest)
	case "use":
		runCallUseCLI(vaultDir, rest)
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
	case "summarize":
		runCallSummarizeCLI(vaultDir, rest)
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

Setup & Diagnostics:
  setup [--transport=macos-continuity|twilio-media-streams] [--reconfigure] [--stage-only] [--json]
                                                       Resumable 1-command voice-call setup wizard (config, signing, helper, TCC, skill)
  doctor [--transport=...] [--quick] [--repair] [--request-ax] [--json]
                                                       Verify bundle trust, signing, BlackHole 2ch, live TCC, or repair mic state
  use <macos-continuity|twilio-media-streams|loopback-mock>
                                                       Swap active default CallTransport in 1 command
  init [--stdin-json]                                  Configure <vault>/private/voice/config.json (0600) non-interactively or via prompts
  test-live [--prompt="..."] [--play]                  Verify real Gemini Live API WebSocket auth & 24kHz audio synthesis

Calling & Live Controls:
  propose --to=<E.164> --callee="..." --goal="..." [--brief-file=...] [--disclosure=standard|recording_only|strict_clip]
                                                       Stage an approval-bound outbound call proposal (30m / $1.00 defaults)
  status [--call=<id>] [--json]                        Show active/recent call status, typed outcome & cost meter (taint-free)
  summarize [--call=<id>] [--json]                     Return a taint-free structured recap via Go-internal Gemini Flash extraction
  transcript [--call=<id>] [--json]                    Read raw scrubbed call transcript (marks caller LLM session tainted)
  listen [--call=<id>] --on|--off                      Toggle live "Listen In" speaker audio
  steer [--call=<id>] --say="..."                      Send authenticated owner mid-call steering
  takeover [--call=<id>] [--via=desktop|phone]         Hard-stop AI, disarm watchdogs & hand live voice to Desktop/Phone
  hangup [--call=<id>]                                 End an active AI-driven call (disarmed once human joins)`)
}

func isInteractiveTTY() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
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
		if patch.DisclosureMode != "" {
			dm, dErr := voice.NormalizeDisclosureMode(string(patch.DisclosureMode))
			dieIfErr("hq call init disclosure mode", dErr)
			cfg.DisclosureMode = dm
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
		fmt.Printf("Opening disclosure mode (standard|recording_only|strict_clip) [%s]: ", cfg.DisclosureMode)
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			dm, dErr := voice.NormalizeDisclosureMode(line)
			dieIfErr("hq call init disclosure mode", dErr)
			cfg.DisclosureMode = dm
		}
		fmt.Print("Paid-Tier Google AI Studio GEMINI_API_KEY (leave blank to keep existing): ")
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			cfg.GeminiAPIKey = strings.TrimSpace(line)
		}
	}

	dieIfErr("hq call init save config", voice.SaveConfig(vaultDir, cfg))
	fmt.Printf("Saved voice configuration to %s (0600, transport=%s, disclosure=%s, maxDuration=%ds, maxCost=$%.2f)\n",
		voice.ConfigPath(vaultDir), cfg.DefaultTransport, cfg.DisclosureMode, cfg.MaxDurationSecs, cfg.MaxCostUSD)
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

func runCallSetupCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call setup", flag.ExitOnError)
	transport := fs.String("transport", "macos-continuity", "Transport to set up (macos-continuity or twilio-media-streams)")
	stageOnly := fs.Bool("stage-only", false, "Only compile helper & stage extension_trust proposal (non-interactive)")
	reconfigure := fs.Bool("reconfigure", false, "Re-prompt for config fields even if already set")
	skipSkill := fs.Bool("skip-skill", false, "Skip installing the voice-call starter skill")
	asJSON := fs.Bool("json", false, "Output JSON (non-interactive)")
	_ = fs.Parse(args)

	trName := strings.ToLower(strings.TrimSpace(*transport))
	if trName != "macos-continuity" && trName != "twilio-media-streams" {
		fatalf("hq call setup supports --transport=macos-continuity or --transport=twilio-media-streams (got %q)", *transport)
	}

	convID := vault.ResolveConversationID()
	interactive := !*stageOnly && !*asJSON && convID == "" && isInteractiveTTY()

	// Ensure voice-call pre-call interview starter skill is installed unless skipped.
	if !*skipSkill {
		_, _, _ = vault.AddStarterSkill(vaultDir, "", "voice-call", false)
	}

	// Non-interactive / agent path: strictly preserve VC-4 staged extension_trust proposal.
	if !interactive {
		if trName == "twilio-media-streams" {
			cfg, err := voice.SetDefaultTransport(vaultDir, trName)
			dieIfErr("hq call setup twilio", err)
			checks := voice.RunDoctor(vaultDir, trName, false)
			if *asJSON {
				printJSON(map[string]interface{}{
					"transport": cfg.DefaultTransport,
					"ready":     voice.CheckDoctorAllPassed(checks),
					"checks":    checks,
				})
				return
			}
			fmt.Printf("Default transport set to %s. Configure Twilio credentials via `hq call init --stdin-json`.\n", cfg.DefaultTransport)
			for _, c := range checks {
				fmt.Printf("[%s] %-26s %s\n", c.Status, c.Name, c.Detail)
			}
			return
		}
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
		return
	}

	// Interactive TTY resumable 1-command onboarding wizard for human operators.
	runInteractiveVoiceSetupWizard(vaultDir, trName, *reconfigure)
}

func runInteractiveVoiceSetupWizard(vaultDir, trName string, reconfigure bool) {
	br := bufio.NewReader(os.Stdin)
	fmt.Printf("=== agy-hq Voice Call Setup (%s) ===\n\n", trName)

	cfg, err := voice.LoadConfig(vaultDir)
	dieIfErr("load voice config", err)
	cfgChanged := false
	if cfg.DefaultTransport != trName {
		cfg.DefaultTransport = trName
		cfgChanged = true
	}

	// Step 1: Configuration (Gemini API key, owner display name, disclosure mode, optional Twilio).
	fmt.Println("[1/5] Voice Configuration (stored in 0600 private/voice/config.json)")
	if reconfigure || strings.TrimSpace(cfg.OwnerDisplayName) == "" {
		fmt.Printf("  Owner display name for call openings [%s]: ", cfg.OwnerDisplayName)
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			cfg.OwnerDisplayName = strings.TrimSpace(line)
			cfgChanged = true
		}
	} else {
		fmt.Printf("  [PASS] Owner display name: %s\n", cfg.OwnerDisplayName)
	}
	if reconfigure || strings.TrimSpace(cfg.GeminiAPIKey) == "" {
		fmt.Print("  Paid-Tier Google AI Studio GEMINI_API_KEY: ")
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			cfg.GeminiAPIKey = strings.TrimSpace(line)
			cfgChanged = true
		}
	} else {
		fmt.Println("  [PASS] GEMINI_API_KEY already configured")
	}
	if reconfigure {
		fmt.Printf("  Opening disclosure mode (standard|recording_only|strict_clip) [%s]: ", cfg.DisclosureMode)
		if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
			if dm, dErr := voice.NormalizeDisclosureMode(line); dErr == nil {
				cfg.DisclosureMode = dm
				cfgChanged = true
			}
		}
	} else {
		fmt.Printf("  [PASS] Opening disclosure mode: %s\n", cfg.DisclosureMode)
	}

	if trName == "twilio-media-streams" {
		if reconfigure || strings.TrimSpace(cfg.Twilio.AccountSID) == "" {
			fmt.Printf("  Twilio Account SID [%s]: ", cfg.Twilio.AccountSID)
			if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
				cfg.Twilio.AccountSID = strings.TrimSpace(line)
				cfgChanged = true
			}
		}
		if reconfigure || strings.TrimSpace(cfg.Twilio.AuthToken) == "" {
			fmt.Print("  Twilio Auth Token: ")
			if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
				cfg.Twilio.AuthToken = strings.TrimSpace(line)
				cfgChanged = true
			}
		}
		if reconfigure || strings.TrimSpace(cfg.Twilio.FromNumberE164) == "" {
			fmt.Printf("  Twilio From Number E.164 [%s]: ", cfg.Twilio.FromNumberE164)
			if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
				cfg.Twilio.FromNumberE164 = strings.TrimSpace(line)
				cfgChanged = true
			}
		}
		if reconfigure || strings.TrimSpace(cfg.Twilio.OwnerPhoneE164) == "" {
			fmt.Printf("  Owner Phone E.164 for handover [%s]: ", cfg.Twilio.OwnerPhoneE164)
			if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
				cfg.Twilio.OwnerPhoneE164 = strings.TrimSpace(line)
				cfgChanged = true
			}
		}
		if reconfigure || strings.TrimSpace(cfg.Twilio.PublicBaseURL) == "" {
			fmt.Printf("  Public HTTPS Base URL forwarding to %s [%s]: ", cfg.Twilio.IngressBindAddr, cfg.Twilio.PublicBaseURL)
			if line, _ := br.ReadString('\n'); strings.TrimSpace(line) != "" {
				cfg.Twilio.PublicBaseURL = strings.TrimSpace(line)
				cfgChanged = true
			}
		}
		if cfgChanged {
			dieIfErr("save voice config", voice.SaveConfig(vaultDir, cfg))
		}
		fmt.Println("\n[2/2] Running Twilio Doctor Checks...")
		checks := voice.RunDoctor(vaultDir, trName, true)
		for _, c := range checks {
			fmt.Printf("  [%s] %-26s %s\n", c.Status, c.Name, c.Detail)
		}
		if voice.CheckDoctorAllPassed(checks) {
			fmt.Println("\nTwilio Media Streams setup complete! Ensure `hq daemon` is running so :4243 receives webhooks.")
		}
		return
	}

	if cfgChanged {
		dieIfErr("save voice config", voice.SaveConfig(vaultDir, cfg))
	}

	if runtime.GOOS != "darwin" {
		fatalf("macos-continuity setup requires macOS (darwin); use --transport=twilio-media-streams on %s", runtime.GOOS)
	}

	// Step 2: Check / offer BlackHole 2ch installation.
	fmt.Println("\n[2/5] Checking Virtual Audio Driver (BlackHole 2ch)")
	bhInstalled := false
	if _, statErr := os.Stat("/Library/Audio/Plug-Ins/HAL/BlackHole2ch.driver"); statErr == nil {
		bhInstalled = true
		fmt.Println("  [PASS] BlackHole 2ch driver found")
	} else {
		fmt.Print("  BlackHole 2ch not found. Install now via `brew install blackhole-2ch`? [Y/n]: ")
		ans, _ := br.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a == "" || a == "y" || a == "yes" {
			brewCmd := exec.Command("brew", "install", "blackhole-2ch")
			brewCmd.Stdout = os.Stdout
			brewCmd.Stderr = os.Stderr
			if err := brewCmd.Run(); err != nil {
				fmt.Printf("  [WARN] brew install blackhole-2ch failed (%v); install manually and re-run `hq call setup`.\n", err)
			} else {
				fmt.Println("  Restarting CoreAudio daemon (`sudo killall coreaudiod`) so macOS loads BlackHole 2ch...")
				killCmd := exec.Command("sudo", "killall", "coreaudiod")
				killCmd.Stdin = os.Stdin
				killCmd.Stdout = os.Stdout
				killCmd.Stderr = os.Stderr
				_ = killCmd.Run()
				time.Sleep(1500 * time.Millisecond)
				bhInstalled = true
			}
		}
	}

	// Step 3: Compile & sign HQContinuityHelper.app with persistent Keychain identity + pin trust.
	fmt.Println("\n[3/5] Building & Signing HQContinuityHelper.app")
	bundlePath := voice.ContinuityBundlePath(vaultDir)
	needBuild := reconfigure || voice.VerifyTrustedAppBundle(vaultDir, bundlePath) != nil
	if !needBuild {
		fmt.Println("  [PASS] HQContinuityHelper.app already compiled, signed, and trusted in private/trust.json")
	} else {
		prop, bundle, signNote, bErr := voice.BuildAndStageContinuityHelper(vaultDir, "")
		dieIfErr("compile helper bundle", bErr)
		fmt.Printf("  Compiled %s (%d files, %s)\n", bundlePath, len(bundle.Target.Files), signNote)
		fmt.Printf("  Pin SHA-256 trust for %s into private/trust.json now? [Y/n]: ", bundle.Target.SourceID)
		ans, _ := br.ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(ans)); a == "" || a == "y" || a == "yes" {
			dieIfErr("pin helper trust", extension.UpsertTrustTarget(vaultDir, bundle.Target))
			_ = approvals.RejectProposalWithOptions(vaultDir, prop.ID, approvals.RejectOptions{
				Reason:         "pinned directly during interactive hq call setup",
				SuppressResume: true,
			})
			fmt.Println("  [PASS] Pinned HQContinuityHelper.app into private/trust.json")
		} else {
			fmt.Printf("  Staged proposal %s; run `hq approve %s --sha256=%s` then re-run `hq call setup`.\n", prop.ID, prop.ID, prop.SHA256[:12])
			return
		}
	}

	// Step 4: Guided macOS TCC Permissions (Microphone, System Audio Recording, Accessibility).
	fmt.Println("\n[4/5] Verifying macOS Permissions for HQContinuityHelper.app")
	if !bhInstalled {
		fmt.Println("  [WARN] Skipping live audio-capture verification until BlackHole 2ch is installed.")
	} else {
		rep, pErr := voice.RunContinuityOnboardProbe(vaultDir)
		if pErr != nil {
			fmt.Printf("  [WARN] Helper onboarding probe returned: %v\n", pErr)
		} else {
			type permItem struct {
				name    string
				granted bool
				url     string
				hint    string
			}
			checkPerms := func(r voice.ContinuityProbeReport) []permItem {
				return []permItem{
					{
						name:    "Microphone",
						granted: r.MicGranted,
						url:     "x-apple.systempreferences:com.apple.preference.security?Privacy_Microphone",
						hint:    "Enable HQContinuityHelper in System Settings -> Privacy & Security -> Microphone",
					},
					{
						name:    "System Audio Recording Only",
						granted: r.AudioCaptureGranted,
						url:     "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
						hint:    "Enable HQContinuityHelper under System Audio Recording Only in Screen & System Audio Recording",
					},
					{
						name:    "Accessibility (native carrier DTMF)",
						granted: r.AXTrusted,
						url:     "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
						hint:    "Enable HQContinuityHelper in System Settings -> Privacy & Security -> Accessibility",
					},
				}
			}
			for _, item := range checkPerms(rep) {
				if item.granted {
					fmt.Printf("  [PASS] %s\n", item.name)
					continue
				}
				fmt.Printf("  [ACTION NEEDED] %s: %s\n", item.name, item.hint)
				_ = exec.Command("/usr/bin/open", item.url).Run()
				fmt.Print("    Toggle it ON in System Settings, then press Enter to re-verify (or 's' to skip): ")
				line, _ := br.ReadString('\n')
				if strings.EqualFold(strings.TrimSpace(line), "s") {
					continue
				}
				if updated, uErr := voice.RunContinuityOnboardProbe(vaultDir); uErr == nil {
					rep = updated
				}
			}
		}
	}

	// Step 5: Final doctor summary.
	fmt.Println("\n[5/5] Final Readiness Check (`hq call doctor`)")
	checks := voice.RunDoctor(vaultDir, trName, true)
	for _, c := range checks {
		fmt.Printf("  [%s] %-26s %s\n", c.Status, c.Name, c.Detail)
	}
	if voice.CheckDoctorAllPassed(checks) {
		fmt.Println("\nAll checks passed! Next: verify iPhone -> Settings -> Apps -> Phone -> Calls on Other Devices is ON, then ask your agent to place a call.")
	} else {
		fmt.Println("\nRe-run `hq call setup` anytime to resume remaining steps (already-completed steps are skipped automatically).")
	}
}

func runCallDoctorCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call doctor", flag.ExitOnError)
	transport := fs.String("transport", "", "Transport to inspect (defaults to configured defaultTransport)")
	repair := fs.Bool("repair", false, "Reap orphaned calls and repair stale mic_restore.json")
	quick := fs.Bool("quick", false, "Emit concise ready status (sets exit code 1 if any check fails when non-JSON)")
	requestAX := fs.Bool("request-ax", false, "Register HQContinuityHelper.app in macOS Accessibility Settings via AXIsProcessTrustedWithOptions")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	if *requestAX {
		dieIfErr("hq call doctor --request-ax", voice.RequestContinuityAccessibilityPrompt(vaultDir))
	}
	checks := voice.RunDoctor(vaultDir, *transport, *repair)
	ready := voice.CheckDoctorAllPassed(checks)
	if *asJSON {
		if *quick {
			printJSON(map[string]interface{}{
				"ready":  ready,
				"checks": checks,
			})
			return
		}
		printJSON(checks)
		return
	}
	for _, c := range checks {
		fmt.Printf("[%s] %-26s %s\n", c.Status, c.Name, c.Detail)
	}
	if *quick && !ready {
		os.Exit(1)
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
		DisclosureMode:   cfg.DisclosureMode,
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
	briefFile := fs.String("brief-file", "", "Optional JSON file containing structured CallBrief")
	allowedFacts := fs.String("allowed-facts", "", "Optional semicolon-separated approved facts the AI may share if asked")
	forbidden := fs.String("forbidden", "", "Optional semicolon-separated facts or commitments forbidden on this call")
	decisionBounds := fs.String("bounds", "", "Optional decision authority / price / scheduling bounds")
	voicemailScript := fs.String("voicemail", "", "Optional short voicemail script if call goes to voicemail")
	transportFlag := fs.String("transport", "", "Override CallTransport (defaults to config defaultTransport)")
	voiceFlag := fs.String("voice", "", "Voice persona mode: assistant (default)")
	voiceName := fs.String("voice-name", "", "Optional Gemini studio voice name (e.g. Aoede, Puck, Kore)")
	disclosureFlag := fs.String("disclosure", "", "Opening disclosure mode: standard (default), recording_only, or strict_clip")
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
		vMode = voice.VoiceModeAssistant
	}

	discMode := cfg.DisclosureMode
	if strings.TrimSpace(*disclosureFlag) != "" {
		dm, dErr := voice.NormalizeDisclosureMode(*disclosureFlag)
		dieIfErr("hq call propose disclosure", dErr)
		discMode = dm
	}

	var brief *voice.CallBrief
	if strings.TrimSpace(*briefFile) != "" {
		rawBrief, bErr := os.ReadFile(strings.TrimSpace(*briefFile))
		dieIfErr("hq call propose read brief-file", bErr)
		var b voice.CallBrief
		dieIfErr("hq call propose decode brief-file", json.Unmarshal(rawBrief, &b))
		brief = &b
	}
	splitSemi := func(s string) []string {
		var out []string
		for _, part := range strings.Split(s, ";") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	if strings.TrimSpace(*allowedFacts) != "" || strings.TrimSpace(*forbidden) != "" ||
		strings.TrimSpace(*decisionBounds) != "" || strings.TrimSpace(*voicemailScript) != "" {
		if brief == nil {
			brief = &voice.CallBrief{}
		}
		if facts := splitSemi(*allowedFacts); len(facts) > 0 {
			brief.AllowedFacts = append(brief.AllowedFacts, facts...)
		}
		if forb := splitSemi(*forbidden); len(forb) > 0 {
			brief.Forbidden = append(brief.Forbidden, forb...)
		}
		if strings.TrimSpace(*decisionBounds) != "" {
			brief.DecisionBounds = strings.TrimSpace(*decisionBounds)
		}
		if strings.TrimSpace(*voicemailScript) != "" {
			brief.VoicemailScript = strings.TrimSpace(*voicemailScript)
		}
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
		Brief:            brief,
		Transport:        tr.Name(),
		VoiceMode:        vMode,
		VoiceName:        strings.TrimSpace(*voiceName),
		DisclosureMode:   discMode,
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
	voiceLabel := cfg.AssistantVoiceName
	if plan.VoiceName != "" {
		voiceLabel = plan.VoiceName
	}
	var previewBuf strings.Builder
	fmt.Fprintf(&previewBuf, "Call %s (%s)\nTransport: %s — Caller ID: %s\nVoice: Studio Assistant (%s)\nGoal: %s",
		plan.CalleeName, plan.DestinationE164, plan.Transport, caps.CallerIDLabel, voiceLabel, plan.Goal)
	if plan.Brief != nil {
		if len(plan.Brief.AllowedFacts) > 0 {
			fmt.Fprintf(&previewBuf, "\nDisclosable Facts: %s", strings.Join(plan.Brief.AllowedFacts, "; "))
		}
		if len(plan.Brief.Forbidden) > 0 {
			fmt.Fprintf(&previewBuf, "\nForbidden: %s", strings.Join(plan.Brief.Forbidden, "; "))
		}
		if plan.Brief.DecisionBounds != "" {
			fmt.Fprintf(&previewBuf, "\nDecision Bounds: %s", plan.Brief.DecisionBounds)
		}
	}
	fmt.Fprintf(&previewBuf, "\nLimits: max %dm | max $%.2f | Listen-In: %v | Expires: %s\nOpening disclosure (%s): %q",
		plan.MaxDurationSecs/60, plan.MaxCostUSD, plan.MonitorAudio, plan.NotAfter,
		plan.DisclosureMode, voice.MandatoryOpeningDisclosure(plan))
	preview := previewBuf.String()

	exe := extension.ResolveSelfHQExecutable()
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "voice_call",
		Summary:        fmt.Sprintf("Place voice call to %s (%s) via %s", plan.CalleeName, plan.DestinationE164, plan.Transport),
		CommandArgv:    []string{exe, "call", "start", "--plan-file={{payload_file}}"},
		ConversationID: plan.ConversationID,
		PayloadBytes:   append(planBytes, '\n'),
		Metadata: map[string]string{
			"callId":       plan.CallID,
			"destination":  plan.DestinationE164,
			"transport":    plan.Transport,
			"voiceMode":    string(plan.VoiceMode),
			"disclosure":   string(plan.DisclosureMode),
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
// reads the SHA-256-verified CallPlan from /dev/fd/3, mints a single-use worker launch token (B4),
// and spawns a detached Setsid worker returning in <500ms without leaking CombinedOutput pipes (VC-3).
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

	// B4: Mint single-use 0600 worker launch token so `hq call worker` cannot be invoked directly.
	workerAuth := store.RandomHex(32)
	wauthPath := voice.WorkerAuthPath(vaultDir, plan.CallID)
	dieIfErr("hq call start write worker auth", store.WriteAtomic(wauthPath, []byte(workerAuth+"\n"), 0o600))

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
	workerCmd.Env = append(approvals.SanitizedApprovalEnv(vaultDir), "HQ_VOICE_WORKER_AUTH="+workerAuth)
	workerCmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	if err := workerCmd.Start(); err != nil {
		_ = os.Remove(wauthPath)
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

	// B4: Verify & consume single-use worker launch auth token before reading fd 3.
	cid := strings.TrimSpace(*callID)
	if err := voice.ValidateCallID(cid); err != nil {
		fatalf("hq call worker denied (B4): valid --call id is required")
	}
	envTok := strings.TrimSpace(os.Getenv("HQ_VOICE_WORKER_AUTH"))
	wauthPath := voice.WorkerAuthPath(vaultDir, cid)
	diskTokRaw, rErr := os.ReadFile(wauthPath)
	_ = os.Remove(wauthPath)
	diskTok := strings.TrimSpace(string(diskTokRaw))
	if rErr != nil || envTok == "" || diskTok == "" || subtle.ConstantTimeCompare([]byte(envTok), []byte(diskTok)) != 1 {
		fatalf("hq call worker denied (B4): missing or invalid single-use worker launch token; stage via `hq call propose` and execute via `hq approve`")
	}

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
	if plan.CallID != cid {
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
	fmt.Printf("Call %s [%s] -> %s (%s)\n  Transport: %s | Listen-In: %v | Duration: %ds | Est Cost: $%.4f\n",
		rec.CallID, rec.State, rec.CalleeName, rec.DestinationE164, rec.Transport, rec.MonitorAudio, rec.DurationSecs, rec.EstimatedCostUSD)
	if rec.Outcome != nil {
		fmt.Printf("  Outcome: %s", rec.Outcome.Outcome)
		if rec.Outcome.AppointmentAt != "" {
			fmt.Printf(" | Appt: %s", rec.Outcome.AppointmentAt)
		}
		if rec.Outcome.PriceUSD > 0 {
			fmt.Printf(" | Price: $%.2f", rec.Outcome.PriceUSD)
		}
		if rec.Outcome.ConfirmationCode != "" {
			fmt.Printf(" | Conf: %s", rec.Outcome.ConfirmationCode)
		}
		if rec.Outcome.FollowUp {
			fmt.Printf(" | Follow-up: true")
		}
		fmt.Println()
	}
	if rec.PendingPrompt != nil {
		fmt.Printf("  Pending Question: %s (options: %s)\n", rec.PendingPrompt.Question, strings.Join(rec.PendingPrompt.Options, " | "))
	}
}

func runCallSummarizeCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call summarize", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID (defaults to most recent)")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	cfg, err := voice.LoadConfig(vaultDir)
	dieIfErr("hq call summarize load config", err)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	sum, err := voice.SummarizeCall(ctx, vaultDir, cfg, *callID)
	dieIfErr("hq call summarize", err)
	if *asJSON {
		printJSON(sum)
		return
	}
	fmt.Printf("Call %s -> %s (%s)\n", sum.CallID, sum.CalleeName, sum.DestinationE164)
	fmt.Printf("Outcome: %s | Duration: %ds | Est Cost: $%.4f | Declassified by: %s\n",
		sum.Outcome, sum.DurationSecs, sum.EstimatedCostUSD, sum.DeclassifiedBy)
	if sum.AppointmentAt != "" {
		fmt.Printf("Appointment: %s\n", sum.AppointmentAt)
	}
	if sum.PriceUSD > 0 {
		fmt.Printf("Quoted Price: $%.2f\n", sum.PriceUSD)
	}
	if sum.ConfirmationCode != "" {
		fmt.Printf("Confirmation: %s\n", sum.ConfirmationCode)
	}
	fmt.Printf("\nRecap: %s\n", sum.Recap)
	if len(sum.KeyPoints) > 0 {
		fmt.Println("\nKey Points:")
		for _, kp := range sum.KeyPoints {
			fmt.Printf("  - %s\n", kp)
		}
	}
	if len(sum.ActionItems) > 0 {
		fmt.Println("\nAction Items:")
		for _, ai := range sum.ActionItems {
			fmt.Printf("  - %s\n", ai)
		}
	}
}

func runCallTranscriptCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("call transcript", flag.ExitOnError)
	callID := fs.String("call", "", "Call ID")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	rec, err := voice.GetCallRecord(vaultDir, *callID)
	dieIfErr("hq call transcript lookup", err)

	// VC-5: Reading raw external counterparty speech transcripts taints the caller LLM session.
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
	say := fs.String("say", "", "Owner directive or option answer")
	_ = fs.Parse(args)

	// VC-5 / B5: Deny unprompted steering from [Auto], subagent, or tainted sessions.
	convID := vault.ResolveConversationID()
	if convID != "" {
		isFD := kernel.IsFrontDeskConversation(vaultDir, convID)
		pol := authz.Resolve(vaultDir, convID, authz.ResolveHints{
			IsFrontDesk:  isFD,
			IsSubagent:   !isFD && kernel.IsSubagentConversation(vaultDir, convID),
			IsAutoWorker: false,
		})
		if pol.Tainted || pol.IngressTrust != authz.IngressOwnerInteractive {
			fatalf("hq call steer denied (VC-5): only interactive untainted owner sessions may steer live calls (profile=%s)", pol.Profile)
		}
	} else if strings.TrimSpace(os.Getenv("ANTIGRAVITY_SOURCE_METADATA")) != "" {
		fatalf("hq call steer denied (VC-5): agent metadata present without resolvable conversation ID")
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
