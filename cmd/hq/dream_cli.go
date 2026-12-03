package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/hooks"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

const (
	exitCodeVerifyUnavailable = 3
	exitCodeDreamNotHolder    = 4
	exitCodeDreamStalePlan    = 5
)

// registerDreamKernelHooks wires in-process Dream Packet staging and health formatting
// into internal/kernel without creating a kernel -> vault import cycle.
func registerDreamKernelHooks(rootDir string) {
	kernel.RegisteredDreamHealthSummary = vault.FormatDreamRunHealth
	kernel.RegisteredDreamPrestage = func(vaultDir, eventID string, now time.Time) (string, error) {
		_, pktDir, err := vault.StageDreamPacket(vaultDir, vault.StageDreamPacketOptions{
			EventID: eventID,
			Now:     now,
			RunObsReconcile: func() (int, error) {
				return obs.ReconcileSubagentAttribution(vaultDir)
			},
			RunRSIMine: func() (int, int, error) {
				evs, stats, mErr := rsi.MineSinceWatermarkWithStats(rootDir, vaultDir)
				return len(evs), stats.UnreadableTranscripts, mErr
			},
		})
		return pktDir, err
	}
}

// requireAutoDreamHolder enforces RFC-0033 DC-1 on consolidation-mutating CLI verbs:
// unattended [Auto] callers (and their subagent descendants) must hold the active dream run.
// Interactive sessions and [HQ] Front Desk remain unrestricted.
func requireAutoDreamHolder(vaultDir, verb string) {
	callerConv := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID"))
	if callerConv == "" || !kernel.IsAutoAttempt(vaultDir, callerConv) {
		return
	}
	if _, ok := vault.IsDreamRunHolder(vaultDir, callerConv); !ok {
		fmt.Fprintf(os.Stderr, "hq %s denied (DREAM_NOT_HOLDER): unattended [Auto] worker %s does not hold the active dream run; call `hq memory dream begin --json` or stop cleanly\n", verb, callerConv)
		os.Exit(exitCodeDreamNotHolder)
	}
	_ = vault.TouchDreamRunHeartbeat(vaultDir, callerConv, time.Now().UTC())
}

func runMemoryDreamCLI(vaultDir string, args []string) {
	sub := "status"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	switch sub {
	case "begin":
		fs := flag.NewFlagSet("memory dream begin", flag.ExitOnError)
		convFlag := fs.String("conv", "", "Optional holder conversation ID (test fallback when ANTIGRAVITY_CONVERSATION_ID is unset)")
		sinceStr := fs.String("since", "", "Optional lookback duration (e.g. 24h, 72h) or RFC3339 timestamp")
		limit := fs.Int("limit", 15, "Maximum salient conversations to include")
		full := fs.Bool("full", false, "Include full filesModified lists in the returned plan")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		// Always trust ANTIGRAVITY_CONVERSATION_ID over --conv (RFC-0033 P0-1).
		holderConv, cErr := taint.ResolveCallerConvID(vaultDir, *convFlag)
		if cErr != nil || strings.TrimSpace(holderConv) == "" {
			fmt.Fprintln(os.Stderr, "hq memory dream begin failed: ANTIGRAVITY_CONVERSATION_ID is required")
			os.Exit(1)
		}
		if kernel.IsSubagentConversation(vaultDir, holderConv) {
			fmt.Fprintf(os.Stderr, "hq memory dream begin refused (DREAM_NOT_HOLDER): child subagent %s cannot claim a dream run\n", holderConv)
			os.Exit(exitCodeDreamNotHolder)
		}
		if kernel.IsAutoAttempt(vaultDir, holderConv) && !kernel.IsSleepConsolidateAutoAttempt(vaultDir, holderConv) {
			fmt.Fprintf(os.Stderr, "hq memory dream begin refused (DREAM_NOT_HOLDER): [Auto] worker %s is not a sleep-consolidate attempt\n", holderConv)
			os.Exit(exitCodeDreamNotHolder)
		}

		now := time.Now().UTC()
		since, sErr := parseSinceFlag(*sinceStr, now)
		if sErr != nil {
			fmt.Fprintf(os.Stderr, "%v\n", sErr)
			os.Exit(1)
		}

		var eventID, packetDir, packetStatus string
		attempts := 1
		if leased, err := events.ListLeasedByConversation(vaultDir, holderConv); err == nil && len(leased) > 0 {
			ev := leased[0]
			eventID = ev.ID
			attempts = ev.AttemptCount + 1
			if ev.Metadata != nil {
				packetStatus = strings.TrimSpace(ev.Metadata["packet_status"])
				packetDir = strings.TrimSpace(ev.Metadata["packet_dir"])
			}
		}

		var manifest *vault.DreamPacketManifest
		if packetStatus != "unavailable" {
			if packetDir != "" {
				if m, ok := vault.LoadDreamPacketManifest(vaultDir, packetDir); ok {
					manifest = m
				}
			}
			if manifest == nil && eventID != "" {
				if m, dir, ok := vault.FindDreamPacketByEventID(vaultDir, eventID); ok {
					manifest = m
					packetDir = dir
				}
			}
		}

		// Pin plan snapshot to manifest.StagedAt when a staged packet is bound so retries
		// see the exact immutable snapshot and never skip newer journals (RFC-0033 P1-3).
		// Reject stale manifests whose CursorAtStage/StagedAt was already superseded by a newer commit (P1-2).
		planNow := now
		var planUntil time.Time
		if manifest != nil {
			curCursor := vault.LoadDreamCursor(vaultDir)
			staleManifest := false
			if strings.TrimSpace(curCursor.LastCommittedAt) != "" &&
				strings.TrimSpace(manifest.CursorAtStage) != strings.TrimSpace(curCursor.LastCommittedAt) {
				staleManifest = true
			}
			stagedTS, sErr := time.Parse(time.RFC3339, strings.TrimSpace(manifest.StagedAt))
			if sErr == nil {
				if curTS, cErr := time.Parse(time.RFC3339, strings.TrimSpace(curCursor.LastCommittedAt)); cErr == nil && curTS.After(stagedTS) {
					staleManifest = true
				}
			}
			if staleManifest {
				if kernel.IsAutoAttempt(vaultDir, holderConv) {
					fmt.Fprintf(os.Stderr, "hq memory dream begin refused (DREAM_STALE_PLAN): staged packet (cursor=%q, stagedAt=%q) superseded by current cursor %q\n",
						manifest.CursorAtStage, manifest.StagedAt, curCursor.LastCommittedAt)
					os.Exit(exitCodeDreamStalePlan)
				}
				manifest = nil
				packetDir = ""
			} else if sErr == nil {
				planNow = stagedTS.UTC()
				planUntil = planNow
			}
		}
		plan, err := vault.BuildDreamPlan(vaultDir, vault.DreamPlanOptions{
			Since:   since,
			Until:   planUntil,
			Now:     planNow,
			Limit:   *limit,
			Compact: !*full,
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq memory dream begin failed: %v\n", err)
			os.Exit(1)
		}

		stagedCount := 0
		if manifest != nil {
			stagedCount = len(manifest.Digests)
		} else {
			packetDir = ""
		}

		run, err := vault.BeginDreamRun(vaultDir, vault.BeginDreamRunOptions{
			HolderConvID:       holderConv,
			EventID:            eventID,
			PlanGeneratedAt:    plan.GeneratedAt,
			PacketDir:          packetDir,
			Attempts:           attempts,
			SalientCount:       len(plan.SalientConversations),
			StagedDigestsCount: stagedCount,
			Now:                now,
		})
		if err != nil {
			if errors.Is(err, vault.ErrDreamRunActive) {
				fmt.Fprintf(os.Stderr, "hq memory dream begin refused: %v\n", err)
				os.Exit(exitCodeDreamNotHolder)
			}
			fmt.Fprintf(os.Stderr, "hq memory dream begin failed: %v\n", err)
			os.Exit(1)
		}

		if *asJSON {
			out := map[string]interface{}{
				"run":  run,
				"plan": plan,
			}
			if manifest != nil {
				out["packet"] = manifest
			}
			printJSONUnescaped(out)
			return
		}
		fmt.Printf("Dream Run %s active (epoch=%d, holder=%s, baseCursor=%q, planAt=%s, salient=%d, stagedDigests=%d)\n",
			run.RunID, run.Epoch, run.HolderConvID, run.BaseCursor, run.PlanGeneratedAt, len(plan.SalientConversations), stagedCount)

	case "status":
		fs := flag.NewFlagSet("memory dream status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		run, ok := vault.LoadDreamRun(vaultDir)
		cur := vault.LoadDreamCursor(vaultDir)
		if *asJSON {
			printJSONUnescaped(map[string]interface{}{"hasRun": ok, "run": run, "cursor": cur})
			return
		}
		if !ok {
			fmt.Printf("No dream run recorded (cursor=%q)\n", cur.LastCommittedAt)
			return
		}
		fmt.Printf("Dream Run %s: state=%s epoch=%d holder=%s verification=%s attempts=%d silentViolations=%d cursor=%q\n",
			run.RunID, run.State, run.Epoch, run.HolderConvID, run.Verification, run.Attempts, run.SilentViolations, cur.LastCommittedAt)

	default:
		fmt.Fprintf(os.Stderr, "unknown memory dream subcommand: %s (expected begin, status)\n", sub)
		os.Exit(1)
	}
}

func runMemoryCommitCLI(vaultDir string, rest []string) {
	fs := flag.NewFlagSet("memory commit", flag.ExitOnError)
	msg := fs.String("message", "", "Optional commit message for the private Vault git repository")
	msgShort := fs.String("m", "", "Alias for --message")
	verification := fs.String("verification", "", "Consolidation verification level (full, partial, skipped)")
	note := fs.String("note", "", "Optional structured run note surfaced in the Morning Brief health summary")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(rest)

	m := strings.TrimSpace(*msg)
	if m == "" {
		m = strings.TrimSpace(*msgShort)
	}

	callerConv := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID"))
	now := time.Now().UTC()
	_, isHolder := vault.IsDreamRunHolder(vaultDir, callerConv)
	isAuto := kernel.IsAutoAttempt(vaultDir, callerConv)

	var committed bool
	var dreamRun *vault.DreamRun
	var cursorAdvanced bool

	if isHolder {
		run, didCommit, err := vault.CommitDreamRunCAS(vaultDir, callerConv, m, *verification, *note, now)
		if err != nil {
			if errors.Is(err, vault.ErrDreamStalePlan) {
				fmt.Fprintf(os.Stderr, "hq memory commit refused: %v\n", err)
				os.Exit(exitCodeDreamStalePlan)
			}
			if errors.Is(err, vault.ErrDreamNotHolder) {
				fmt.Fprintf(os.Stderr, "hq memory commit refused: %v\n", err)
				os.Exit(exitCodeDreamNotHolder)
			}
			fmt.Fprintf(os.Stderr, "hq memory commit failed: %v\n", err)
			os.Exit(1)
		}
		committed = didCommit
		dreamRun = &run
		cursorAdvanced = true
	} else if isAuto {
		fmt.Fprintf(os.Stderr, "hq memory commit refused (DREAM_NOT_HOLDER): unattended [Auto] worker %s does not hold the active dream run\n", callerConv)
		os.Exit(exitCodeDreamNotHolder)
	} else {
		// Non-dream interactive commit (e.g., Morning Brief): NEVER advance dream_cursor.json (RFC-0033 DC-2).
		didCommit, err := vault.CommitVault(vaultDir, m)
		if err != nil {
			fmt.Fprintf(os.Stderr, "hq memory commit failed: %v\n", err)
			os.Exit(1)
		}
		committed = didCommit
	}

	sha := ""
	if out, sErr := vault.SanitizedGitCommand(vaultDir, "rev-parse", "--short=12", "HEAD").Output(); sErr == nil {
		sha = strings.TrimSpace(string(out))
	}
	if *asJSON {
		out := map[string]interface{}{
			"vaultDir":       vaultDir,
			"committed":      committed,
			"commit":         sha,
			"cursorAdvanced": cursorAdvanced,
		}
		if dreamRun != nil {
			out["dreamRun"] = dreamRun
		}
		printJSON(out)
		return
	}
	if committed {
		fmt.Printf("Committed private Vault changes (%s) in %s\n", sha, vaultDir)
	} else {
		fmt.Printf("Private Vault working tree clean (HEAD %s) in %s\n", sha, vaultDir)
	}
}

func runMemoryDreamStageCLI(rootDir, vaultDir string, rest []string) {
	if callerConv := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID")); callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv) {
		fmt.Fprintf(os.Stderr, "hq memory dream-stage denied: cannot be executed from an unattended [Auto] session\n")
		os.Exit(1)
	}
	fs := flag.NewFlagSet("memory dream-stage", flag.ExitOnError)
	eventID := fs.String("event", "", "Event ID to tag the staged packet (defaults to HQ_EVENT_ID)")
	sinceStr := fs.String("since", "", "Optional lookback duration (e.g. 24h) or RFC3339 timestamp")
	limit := fs.Int("limit", 15, "Maximum salient conversations to stage")
	skipAux := fs.Bool("skip-aux", false, "Skip host-wide obs reconcile and RSI mining during staging")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(rest)

	now := time.Now().UTC()
	since, sErr := parseSinceFlag(*sinceStr, now)
	if sErr != nil {
		fmt.Fprintf(os.Stderr, "%v\n", sErr)
		os.Exit(1)
	}
	evID := strings.TrimSpace(*eventID)
	if evID == "" {
		evID = strings.TrimSpace(os.Getenv("HQ_EVENT_ID"))
	}

	opts := vault.StageDreamPacketOptions{
		EventID: evID,
		Since:   since,
		Now:     now,
		Limit:   *limit,
	}
	if !*skipAux {
		opts.RunObsReconcile = func() (int, error) {
			return obs.ReconcileSubagentAttribution(vaultDir)
		}
		opts.RunRSIMine = func() (int, int, error) {
			evs, stats, mErr := rsi.MineSinceWatermarkWithStats(rootDir, vaultDir)
			return len(evs), stats.UnreadableTranscripts, mErr
		}
	}

	manifest, pktDir, err := vault.StageDreamPacket(vaultDir, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "hq memory dream-stage failed: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		printJSONUnescaped(map[string]interface{}{"packetDir": pktDir, "manifest": manifest})
		return
	}
	fmt.Printf("packet_dir=%s event=%s digests=%d/%d bytes=%d obsReconciled=%d rsiMined=%d\n",
		pktDir, manifest.EventID, len(manifest.Digests), manifest.SalientCount, manifest.TotalBytes, manifest.ObsReconciled, manifest.RSIMinedCount)
}

func runMemoryVerifyTranscriptCLI(vaultDir string, rest []string) {
	parsed, err := parseFlexibleArgs(rest, []string{"max-bytes"}, []string{"full", "help", "h"})
	if err != nil {
		fmt.Fprintf(os.Stderr, "hq memory verify-transcript: %v\n", err)
		os.Exit(1)
	}
	if parsed.bools["help"] || parsed.bools["h"] {
		fmt.Println("usage: hq memory verify-transcript <conv-id-or-path> [--max-bytes=8192] [--full]")
		return
	}
	if len(parsed.pos) == 0 || strings.TrimSpace(parsed.pos[0]) == "" {
		fmt.Fprintln(os.Stderr, "usage: hq memory verify-transcript <conv-id-or-path> [--max-bytes=8192] [--full]")
		os.Exit(1)
	}
	target := strings.TrimSpace(parsed.pos[0])
	maxBytes := vault.DefaultVerifyMaxBytes
	if rawMax := strings.TrimSpace(parsed.vals["max-bytes"]); rawMax != "" {
		n, pErr := strconv.Atoi(rawMax)
		if pErr != nil || n <= 0 {
			fmt.Fprintf(os.Stderr, "hq memory verify-transcript: invalid --max-bytes %q\n", rawMax)
			os.Exit(1)
		}
		maxBytes = n
	}
	fullMode := parsed.bools["full"]

	callerConv := strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID"))
	isAuto := callerConv != "" && kernel.IsAutoAttempt(vaultDir, callerConv)

	// Unattended [Auto] callers are strictly scoped: holder-only, conversation IDs only,
	// no --full, no tainted/ephemeral targets, and strictly from the active run's staged packet (RFC-0033 §5).
	if isAuto {
		if fullMode {
			fmt.Fprintln(os.Stderr, "hq memory verify-transcript denied: --full is not permitted in unattended [Auto] sessions")
			os.Exit(1)
		}
		if strings.ContainsAny(target, `/\`) || strings.HasSuffix(strings.ToLower(target), ".json") || strings.HasSuffix(strings.ToLower(target), ".jsonl") {
			fmt.Fprintln(os.Stderr, "hq memory verify-transcript denied: unattended [Auto] sessions must pass a conversation ID, not a file path")
			os.Exit(1)
		}
		run, isHolder := vault.IsDreamRunHolder(vaultDir, callerConv)
		if !isHolder {
			fmt.Fprintf(os.Stderr, "hq memory verify-transcript denied (DREAM_NOT_HOLDER): [Auto] worker %s does not hold the active dream run\n", callerConv)
			os.Exit(exitCodeDreamNotHolder)
		}
		_ = vault.TouchDreamRunHeartbeat(vaultDir, callerConv, time.Now().UTC())
		if excluded, reason := vault.IsConversationTaintedOrEphemeral(vaultDir, target); excluded {
			fmt.Fprintf(os.Stderr, "hq memory verify-transcript denied: conversation %s is excluded (%s)\n", target, reason)
			os.Exit(1)
		}
		if strings.TrimSpace(run.PacketDir) != "" {
			if staged, ok := vault.LoadStagedDigest(vaultDir, target, run.PacketDir); ok {
				vault.TrimDigestToMaxBytes(staged, maxBytes)
				printJSONUnescaped(staged)
				return
			}
		}
		fmt.Fprintln(os.Stderr, "VERIFY_UNAVAILABLE: transcript not readable from this session and no staged digest; do not retry with BypassSandbox; continue and commit with --verification=partial")
		os.Exit(exitCodeVerifyUnavailable)
	}

	// Interactive owner path: supports --full, file/journal paths (preserving StepStartIdx), live reads, and staged fallback.
	if fullMode {
		digest, vErr := hooks.VerifyTranscript(target, vaultDir)
		if vErr != nil {
			fmt.Fprintf(os.Stderr, "hq memory verify-transcript failed: %v\n", vErr)
			os.Exit(1)
		}
		printJSONUnescaped(digest)
		return
	}

	convID := target
	var explicitPath string
	var explicitMinStep int
	if info, stErr := os.Stat(target); stErr == nil && !info.IsDir() {
		realTarget := target
		if resolved, rErr := filepath.EvalSymlinks(target); rErr == nil {
			realTarget = resolved
		}
		if strings.HasSuffix(strings.ToLower(realTarget), ".json") {
			if raw, rErr := os.ReadFile(realTarget); rErr == nil {
				var je vault.JournalRecord
				if json.Unmarshal(raw, &je) == nil && (je.ConversationID != "" || je.TranscriptPath != "") {
					if je.ConversationID != "" {
						convID = je.ConversationID
					}
					explicitPath = je.TranscriptPath
					explicitMinStep = je.StepStartIdx
				}
			}
		} else {
			explicitPath = realTarget
		}
	}

	var transcriptPath string
	var minStep int
	if explicitPath != "" {
		transcriptPath = explicitPath
		minStep = explicitMinStep
	} else {
		cur := vault.LoadDreamCursor(vaultDir)
		var since time.Time
		if ts, pErr := time.Parse(time.RFC3339, strings.TrimSpace(cur.LastCommittedAt)); pErr == nil {
			since = ts
		}
		transcriptPath, minStep = vault.ResolveConversationTranscriptAndStepStart(vaultDir, convID, since)
		if explicitMinStep > 0 {
			minStep = explicitMinStep
		}
	}

	if transcriptPath != "" {
		if digest, dErr := vault.BuildTranscriptDigest(vaultDir, convID, transcriptPath, minStep, maxBytes, false); dErr == nil {
			printJSONUnescaped(digest)
			return
		}
	}

	preferredPkt := ""
	if run, ok := vault.IsDreamRunHolder(vaultDir, callerConv); ok && run.PacketDir != "" {
		preferredPkt = run.PacketDir
	}
	if staged, ok := vault.LoadStagedDigest(vaultDir, convID, preferredPkt); ok {
		vault.TrimDigestToMaxBytes(staged, maxBytes)
		printJSONUnescaped(staged)
		return
	}

	fmt.Fprintln(os.Stderr, "VERIFY_UNAVAILABLE: transcript not readable from this session and no staged digest; do not retry with BypassSandbox; continue and commit with --verification=partial")
	os.Exit(exitCodeVerifyUnavailable)
}
