package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/redact"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/transcript"
)

const (
	DreamPacketSchemaVersion = 1

	MaxDreamDigestBytes             = 16 * 1024
	DefaultVerifyMaxBytes           = 8 * 1024
	MaxDreamPacketBytes             = 128 * 1024
	DefaultDreamPacketRetentionDays = 7

	maxDigestUserInputs = 30
	maxDigestErrors     = 40
	maxDigestCommands   = 60
	maxDigestFiles      = 60
)

// DreamDigestStepError records one tool/command failure inside a transcript digest.
type DreamDigestStepError struct {
	StepIndex int    `json:"stepIndex"`
	Type      string `json:"type"`
	Summary   string `json:"summary"`
}

// DreamStagedDigest is the unified ground-truth transcript digest produced by
// in-process dream staging, bounded `verify-transcript`, and `--full` verification (RFC-0033 §3.4).
type DreamStagedDigest struct {
	ConversationID      string                 `json:"conversationId,omitempty"`
	TranscriptPath      string                 `json:"transcriptPath,omitempty"`
	Source              string                 `json:"source,omitempty"` // "live" | "staged"
	StagedAt            string                 `json:"stagedAt,omitempty"`
	EventID             string                 `json:"eventId,omitempty"`
	SinceStepIdx        int                    `json:"sinceStepIdx,omitempty"`
	TotalSteps          int                    `json:"totalSteps"`
	DeltaSteps          int                    `json:"deltaSteps,omitempty"`
	ToolsUsed           []string               `json:"toolsUsed,omitempty"`
	FilesModified       []string               `json:"filesModified,omitempty"`
	UserInputs          []string               `json:"userInputs,omitempty"`
	CommandsExecuted    []string               `json:"commandsExecuted,omitempty"`
	ToolErrorCount      int                    `json:"toolErrorCount"`
	Errors              []DreamDigestStepError `json:"errors,omitempty"`
	FinalResponse       string                 `json:"finalResponse,omitempty"`
	DiscrepancyWarnings []string               `json:"discrepancyWarnings,omitempty"`
	Truncated           map[string]int         `json:"truncated,omitempty"`
}

// DreamPacketDigestEntry indexes one staged digest file in manifest.json.
type DreamPacketDigestEntry struct {
	ConversationID string `json:"conversationId"`
	DigestFile     string `json:"digestFile"`
	Bytes          int    `json:"bytes"`
	ToolErrorCount int    `json:"toolErrorCount"`
	DeltaSteps     int    `json:"deltaSteps"`
	SinceStepIdx   int    `json:"sinceStepIdx,omitempty"`
}

// DreamPacketManifest describes an immutable per-event staged consolidation packet
// at <vault>/memory/dream/packets/<eventId>/manifest.json (RFC-0033 §3.4.2).
type DreamPacketManifest struct {
	SchemaVersion   int                      `json:"schemaVersion"`
	EventID         string                   `json:"eventId"`
	StagedAt        string                   `json:"stagedAt"`
	Since           string                   `json:"since"`
	CursorAtStage   string                   `json:"cursorAtStage,omitempty"`
	SalientCount    int                      `json:"salientCount"`
	Digests         []DreamPacketDigestEntry `json:"digests,omitempty"`
	SkippedReasons  map[string]string        `json:"skippedReasons,omitempty"`
	TotalBytes      int                      `json:"totalBytes"`
	ObsReconciled   int                      `json:"obsReconciled"`
	ObsReconcileRun bool                     `json:"obsReconcileRun"`
	RSIMinedCount   int                      `json:"rsiMinedCount"`
	RSIMineRun      bool                     `json:"rsiMineRun"`
	RSIMineDegraded int                      `json:"rsiMineDegraded,omitempty"`
}

// StageDreamPacketOptions configures StageDreamPacket.
type StageDreamPacketOptions struct {
	EventID         string
	Since           time.Time
	Now             time.Time
	Limit           int
	RunObsReconcile func() (int, error)
	RunRSIMine      func() (mined int, unreadable int, err error)
}

// DreamPacketsRoot returns <vault>/memory/dream/packets.
func DreamPacketsRoot(vaultDir string) string {
	return filepath.Join(DreamDir(vaultDir), "packets")
}

func sanitizePacketToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
		if b.Len() >= 64 {
			break
		}
	}
	clean := b.String()
	if clean != trimmed {
		sum := sha256.Sum256([]byte(trimmed))
		suffix := hex.EncodeToString(sum[:4])
		if clean == "" {
			return suffix
		}
		return clean + "-" + suffix
	}
	return clean
}

func scrubDigestText(vaultDir, raw string) string {
	s := redact.StripInvisibleUnicode(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	return redact.ScrubForUntrustedOutput(vaultDir, s)
}

func isRegularNonSymlinkDir(p string) bool {
	info, err := os.Lstat(p)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}

func isPathStrictlyUnder(target, baseDir string) bool {
	cleanBase := filepath.Clean(baseDir)
	cleanTarget := filepath.Clean(target)
	rel, err := filepath.Rel(cleanBase, cleanTarget)
	if err != nil {
		return false
	}
	return rel != "" && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// transcriptPathPointsToForeignConv detects a forged journal whose TranscriptPath points
// inside another conversation's `<convID>/.system_generated/` directory (RFC-0033 P0-4).
func transcriptPathPointsToForeignConv(tPath, expectedConvID string) bool {
	expectedConvID = strings.TrimSpace(expectedConvID)
	if expectedConvID == "" || strings.TrimSpace(tPath) == "" {
		return false
	}
	checkOne := func(p string) bool {
		parts := strings.Split(filepath.ToSlash(filepath.Clean(p)), "/")
		for i := 1; i < len(parts); i++ {
			if parts[i] == ".system_generated" {
				ownerDir := strings.TrimSpace(parts[i-1])
				if ownerDir != "" && !strings.EqualFold(ownerDir, expectedConvID) {
					return true
				}
				return false
			}
		}
		return false
	}
	if checkOne(tPath) {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(tPath); err == nil && resolved != tPath && checkOne(resolved) {
		return true
	}
	return false
}

// IsConversationTaintedOrEphemeral reports whether convID must be excluded from
// consolidation plans, staged digests, and [Auto] verify-transcript access.
// Checks canonical taint records (case-insensitively), hot+cold ephemeral tasks,
// and hot+archived journal taintedSession markers.
func IsConversationTaintedOrEphemeral(vaultDir, convID string) (bool, string) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return false, ""
	}
	if _, tainted := taint.Check(vaultDir, convID); tainted {
		return true, "tainted_session"
	}
	if task, _, _, found := kernel.FindTaskAttemptAnywhere(vaultDir, convID); found && task.Ephemeral {
		return true, "ephemeral_task"
	}
	taintedInJournal := false
	_ = WalkJournals(vaultDir, time.Time{}, true, func(_ string, rec JournalRecord) bool {
		if strings.EqualFold(strings.TrimSpace(rec.ConversationID), convID) && rec.TaintedSession {
			taintedInJournal = true
			return false
		}
		return true
	})
	if taintedInJournal {
		return true, "tainted_journal"
	}
	return false, ""
}

// ResolveConversationTranscriptAndStepStart resolves transcriptPath and the earliest
// post-cursor stepStartIdx for convID from hot/cold journals and standard brain paths.
func ResolveConversationTranscriptAndStepStart(vaultDir, convID string, since time.Time) (transcriptPath string, minStepIdx int) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return "", 0
	}
	hasStep := false
	_ = WalkJournals(vaultDir, since, false, func(_ string, rec JournalRecord) bool {
		if !strings.EqualFold(strings.TrimSpace(rec.ConversationID), convID) {
			return true
		}
		if rec.TranscriptPath != "" {
			transcriptPath = rec.TranscriptPath
		}
		if !hasStep || rec.StepStartIdx < minStepIdx {
			minStepIdx = rec.StepStartIdx
			hasStep = true
		}
		return true
	})
	if transcriptPath == "" && !since.IsZero() {
		_ = WalkJournals(vaultDir, time.Time{}, false, func(_ string, rec JournalRecord) bool {
			if strings.EqualFold(strings.TrimSpace(rec.ConversationID), convID) && rec.TranscriptPath != "" {
				transcriptPath = rec.TranscriptPath
				return false
			}
			return true
		})
	}
	if transcriptPath == "" {
		transcriptPath = FindArchivedTranscriptPath(vaultDir, convID)
	}
	if transcriptPath == "" {
		if artDir := ResolveArtifactDir(convID); artDir != "" {
			for _, rel := range []string{
				filepath.Join(".system_generated", "logs", "transcript_full.jsonl"),
				filepath.Join(".system_generated", "logs", "transcript.jsonl"),
				"transcript.jsonl",
			} {
				cand := filepath.Join(artDir, rel)
				if _, err := os.Stat(cand); err == nil {
					transcriptPath = cand
					break
				}
			}
			if transcriptPath == "" {
				transcriptPath = filepath.Join(artDir, ".system_generated", "logs", "transcript.jsonl")
			}
		}
	}
	return transcriptPath, minStepIdx
}

// BuildTranscriptDigest parses transcriptPath into a ground-truth DreamStagedDigest.
// When unbounded is true (--full / legacy hooks.VerifyTranscript), no step/count/byte caps or
// redaction are applied. When unbounded is false, output is delta-bounded by minStepIdx,
// scrubbed via internal/redact, and strictly capped to <= maxBytes compact JSON.
func BuildTranscriptDigest(vaultDir, convID, transcriptPath string, minStepIdx int, maxBytes int, unbounded bool) (*DreamStagedDigest, error) {
	if strings.TrimSpace(transcriptPath) == "" {
		return nil, fmt.Errorf("transcript path is empty for %q", convID)
	}
	if !unbounded && !isRegularNonSymlinkFile(transcriptPath) {
		return nil, fmt.Errorf("transcript path %s is missing or not a regular non-symlink file", transcriptPath)
	}
	if !unbounded && maxBytes <= 0 {
		maxBytes = MaxDreamDigestBytes
	}

	digest := &DreamStagedDigest{
		ConversationID: convID,
		Source:         "live",
		SinceStepIdx:   minStepIdx,
	}
	if unbounded {
		digest.TranscriptPath = transcriptPath
	}

	var toolOrder []string
	toolSeen := make(map[string]bool)
	var fileOrder []string
	fileSeen := make(map[string]bool)
	var rawFiles []string
	var allInputs []string
	var allErrors []DreamDigestStepError
	var allCmds []string

	lastPlannerHadTools := false
	lastPlannerHadRunCommand := false
	hasQuarantinedCmd := false

	if err := transcript.ScanRawSteps(transcriptPath, 4*1024*1024, func(_ int, step transcript.RawStep) bool {
		digest.TotalSteps++

		// Track planner tool-call flags across skipped steps so pairing at the boundary is accurate,
		// but NEVER copy pre-cursor FinalResponse into a delta digest (RFC-0033 P2-5).
		if step.Type == "PLANNER_RESPONSE" {
			lastPlannerHadTools = len(step.ToolCalls) > 0
			lastPlannerHadRunCommand = false
			for _, tc := range step.ToolCalls {
				if tc.Name == "run_command" {
					lastPlannerHadRunCommand = true
					if !unbounded {
						if cmdLine, ok := tc.Args["CommandLine"].(string); ok && transcript.IsQuarantinedReadCmd(cmdLine) {
							hasQuarantinedCmd = true
							return false
						}
					}
				}
			}
		}

		if !unbounded && minStepIdx > 0 && step.StepIndex < minStepIdx {
			return true
		}
		digest.DeltaSteps++

		if step.Type == "PLANNER_RESPONSE" {
			if resp := strings.TrimSpace(step.Content); resp != "" {
				if !unbounded {
					resp = scrubDigestText(vaultDir, resp)
				}
				digest.FinalResponse = store.TruncateRunesWithSuffix(resp, 603, "...")
			}
		}

		if step.Type == "USER_INPUT" && strings.TrimSpace(step.Content) != "" {
			cleaned := transcript.CleanUserPrompt(step.Content)
			if !unbounded {
				cleaned = scrubDigestText(vaultDir, cleaned)
			}
			if cleaned != "" {
				allInputs = append(allInputs, store.TruncateRunesWithSuffix(cleaned, 303, "..."))
			}
		}

		if transcript.IsStepError(step.Status, step.Content, lastPlannerHadTools, lastPlannerHadRunCommand) {
			digest.ToolErrorCount++
			errSummary := strings.TrimSpace(step.Content)
			if idx := strings.Index(errSummary, "Command exited with code "); idx >= 0 {
				errSummary = strings.TrimSpace(errSummary[idx:])
			}
			errSummary = strings.ReplaceAll(errSummary, "\n", " ")
			if !unbounded {
				errSummary = scrubDigestText(vaultDir, errSummary)
			}
			errSummary = store.TruncateRunesWithSuffix(errSummary, 243, "...")
			allErrors = append(allErrors, DreamDigestStepError{
				StepIndex: step.StepIndex,
				Type:      step.Type,
				Summary:   errSummary,
			})
		}

		for _, tc := range step.ToolCalls {
			if tc.Name != "" && !toolSeen[tc.Name] {
				toolSeen[tc.Name] = true
				toolOrder = append(toolOrder, tc.Name)
			}
			if tc.Name == "write_file" || tc.Name == "edit_file" {
				if p, ok := tc.Args["Path"].(string); ok && strings.TrimSpace(p) != "" && !fileSeen[p] {
					fileSeen[p] = true
					rawFiles = append(rawFiles, p)
					if unbounded {
						fileOrder = append(fileOrder, p)
					} else {
						fileOrder = append(fileOrder, scrubDigestText(vaultDir, p))
					}
				}
			}
			if tc.Name == "run_command" {
				if cmdStr, ok := tc.Args["CommandLine"].(string); ok && strings.TrimSpace(cmdStr) != "" {
					c := strings.TrimSpace(cmdStr)
					if !unbounded {
						c = scrubDigestText(vaultDir, c)
					}
					allCmds = append(allCmds, store.TruncateRunesWithSuffix(c, 163, "..."))
				}
			}
		}
		return true
	}); err != nil {
		return nil, fmt.Errorf("open transcript %s: %w", transcriptPath, err)
	}
	if hasQuarantinedCmd {
		return nil, fmt.Errorf("transcript %q contains quarantined read commands and is excluded from bounded digests", convID)
	}

	if !unbounded {
		trunc := make(map[string]int)
		if len(allInputs) > maxDigestUserInputs {
			trunc["userInputs"] = len(allInputs) - maxDigestUserInputs
			allInputs = allInputs[len(allInputs)-maxDigestUserInputs:]
		}
		if len(allErrors) > maxDigestErrors {
			trunc["errors"] = len(allErrors) - maxDigestErrors
			allErrors = allErrors[len(allErrors)-maxDigestErrors:]
		}
		if len(allCmds) > maxDigestCommands {
			trunc["commandsExecuted"] = len(allCmds) - maxDigestCommands
			allCmds = allCmds[len(allCmds)-maxDigestCommands:]
		}
		if len(fileOrder) > maxDigestFiles {
			trunc["filesModified"] = len(fileOrder) - maxDigestFiles
			fileOrder = fileOrder[:maxDigestFiles]
		}
		if len(trunc) > 0 {
			digest.Truncated = trunc
		}
	}

	digest.ToolsUsed = toolOrder
	digest.FilesModified = fileOrder
	digest.UserInputs = allInputs
	digest.CommandsExecuted = allCmds
	digest.Errors = allErrors

	if digest.ToolErrorCount > 0 {
		digest.DiscrepancyWarnings = append(digest.DiscrepancyWarnings,
			fmt.Sprintf("Ground-truth transcript recorded %d tool/command error step(s); verify that the final claim resolved these errors.", digest.ToolErrorCount))
	}
	missingWarned := 0
	for _, fp := range rawFiles {
		if !unbounded && missingWarned >= 10 {
			break
		}
		if !isDigestModifiedFilePresentOnDisk(fp, vaultDir) {
			disp := fp
			if !unbounded {
				disp = scrubDigestText(vaultDir, fp)
			}
			digest.DiscrepancyWarnings = append(digest.DiscrepancyWarnings,
				fmt.Sprintf("File %s was written/edited during the session but no longer exists on disk.", disp))
			missingWarned++
		}
	}

	if !unbounded {
		TrimDigestToMaxBytes(digest, maxBytes)
	}
	return digest, nil
}

func isDigestModifiedFilePresentOnDisk(fp, vaultDir string) bool {
	if _, err := os.Stat(fp); err == nil {
		return true
	}
	slashPath := filepath.ToSlash(filepath.Clean(fp))
	const marker = "/worktrees/"
	if idx := strings.Index(slashPath, marker); idx >= 0 {
		after := slashPath[idx+len(marker):]
		if slashIdx := strings.IndexByte(after, '/'); slashIdx > 0 && slashIdx+1 < len(after) {
			relPath := filepath.FromSlash(after[slashIdx+1:])
			candidates := []string{filepath.Join(filepath.Dir(filepath.Clean(vaultDir)), relPath)}
			if rootDir, err := ResolveRoot(); err == nil && rootDir != "" {
				candidates = append(candidates, filepath.Join(rootDir, relPath))
			}
			for _, c := range candidates {
				if _, err := os.Stat(c); err == nil {
					return true
				}
			}
		}
	}
	return false
}

func marshalDigestJSON(d *DreamStagedDigest) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(d); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// TrimDigestToMaxBytes trims variable-length fields until pretty JSON serialization
// (matching CLI printJSONUnescaped byte-for-byte) fits strictly within maxBytes.
func TrimDigestToMaxBytes(d *DreamStagedDigest, maxBytes int) {
	if d == nil || maxBytes <= 0 {
		return
	}
	addTrunc := func(key string, n int) {
		if n <= 0 {
			return
		}
		if d.Truncated == nil {
			d.Truncated = make(map[string]int)
		}
		d.Truncated[key] += n
	}
	for iter := 0; iter < 64; iter++ {
		raw, err := marshalDigestJSON(d)
		if err != nil || len(raw) <= maxBytes {
			return
		}
		switch {
		case len(d.CommandsExecuted) > 0:
			drop := (len(d.CommandsExecuted) + 1) / 2
			addTrunc("commandsExecuted", drop)
			d.CommandsExecuted = d.CommandsExecuted[drop:]
		case len(d.FilesModified) > 0:
			drop := (len(d.FilesModified) + 1) / 2
			addTrunc("filesModified", drop)
			d.FilesModified = d.FilesModified[:len(d.FilesModified)-drop]
		case len(d.Errors) > 0:
			drop := (len(d.Errors) + 1) / 2
			addTrunc("errors", drop)
			d.Errors = d.Errors[drop:]
		case len(d.UserInputs) > 0:
			drop := (len(d.UserInputs) + 1) / 2
			addTrunc("userInputs", drop)
			d.UserInputs = d.UserInputs[drop:]
		case len(d.FinalResponse) > 120:
			d.FinalResponse = store.TruncateRunesWithSuffix(d.FinalResponse, len([]rune(d.FinalResponse))/2, "...")
			addTrunc("finalResponse", 1)
		case len(d.DiscrepancyWarnings) > 1:
			dropped := len(d.DiscrepancyWarnings) - 1
			d.DiscrepancyWarnings = d.DiscrepancyWarnings[:1]
			addTrunc("discrepancyWarnings", dropped)
		case len(d.ToolsUsed) > 4:
			dropped := len(d.ToolsUsed) - 4
			d.ToolsUsed = d.ToolsUsed[:4]
			addTrunc("toolsUsed", dropped)
		default:
			return
		}
	}
}

// StageDreamPacket stages bounded, scrubbed per-conversation delta digests into
// <vault>/memory/dream/packets/<eventId>/ and runs optional host-wide obs reconcile & RSI mining.
func StageDreamPacket(vaultDir string, opts StageDreamPacketOptions) (*DreamPacketManifest, string, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	eventID := sanitizePacketToken(opts.EventID)
	if eventID == "" {
		eventID = fmt.Sprintf("manual-%s-%s", now.UTC().Format("20060102-150405"), store.RandomHex(3))
	}

	plan, err := BuildDreamPlan(vaultDir, DreamPlanOptions{
		Since: opts.Since,
		Now:   now,
		Limit: opts.Limit,
	})
	if err != nil {
		return nil, "", err
	}

	packetsRoot := DreamPacketsRoot(vaultDir)
	if _, lErr := os.Lstat(packetsRoot); lErr == nil && !isRegularNonSymlinkDir(packetsRoot) {
		return nil, "", fmt.Errorf("dream packets root %s is not a regular directory", packetsRoot)
	}
	pktDir := filepath.Join(packetsRoot, eventID)
	if !isPathStrictlyUnder(pktDir, packetsRoot) {
		return nil, "", fmt.Errorf("invalid packet event token %q", opts.EventID)
	}
	if _, lErr := os.Lstat(pktDir); lErr == nil && !isRegularNonSymlinkDir(pktDir) {
		return nil, "", fmt.Errorf("dream packet path %s is not a regular directory", pktDir)
	}
	digestsDir := filepath.Join(pktDir, "digests")
	if _, lErr := os.Lstat(digestsDir); lErr == nil && !isRegularNonSymlinkDir(digestsDir) {
		return nil, "", fmt.Errorf("dream digests path %s is not a regular directory", digestsDir)
	}
	if err := os.MkdirAll(digestsDir, 0o700); err != nil {
		return nil, "", err
	}

	nowStr := now.UTC().Format(time.RFC3339)
	manifest := &DreamPacketManifest{
		SchemaVersion:  DreamPacketSchemaVersion,
		EventID:        eventID,
		StagedAt:       nowStr,
		Since:          plan.Since,
		CursorAtStage:  plan.CursorLastCommitted,
		SalientCount:   len(plan.SalientConversations),
		SkippedReasons: make(map[string]string),
	}

	if opts.RunObsReconcile != nil {
		if n, rErr := opts.RunObsReconcile(); rErr == nil {
			manifest.ObsReconciled = n
			manifest.ObsReconcileRun = true
		}
	}
	if opts.RunRSIMine != nil {
		if mined, unreadable, mErr := opts.RunRSIMine(); mErr == nil {
			manifest.RSIMinedCount = mined
			manifest.RSIMineDegraded = unreadable
			manifest.RSIMineRun = true
		}
	}

	for _, sc := range plan.SalientConversations {
		cid := strings.TrimSpace(sc.ConversationID)
		if cid == "" {
			continue
		}
		tPath := strings.TrimSpace(sc.TranscriptPath)
		if tPath == "" {
			tPath, _ = ResolveConversationTranscriptAndStepStart(vaultDir, cid, opts.Since)
		}
		if tPath == "" {
			manifest.SkippedReasons[cid] = "no_transcript_path"
			continue
		}
		if transcriptPathPointsToForeignConv(tPath, cid) {
			manifest.SkippedReasons[cid] = "transcript_conv_mismatch"
			continue
		}
		d, dErr := BuildTranscriptDigest(vaultDir, cid, tPath, sc.FirstStepIdx, MaxDreamDigestBytes, false)
		if dErr != nil {
			manifest.SkippedReasons[cid] = "unreadable_transcript"
			continue
		}
		d.Source = "staged"
		d.StagedAt = nowStr
		d.EventID = eventID
		TrimDigestToMaxBytes(d, MaxDreamDigestBytes)
		rawBytes, mErr := marshalDigestJSON(d)
		if mErr != nil {
			manifest.SkippedReasons[cid] = "marshal_error"
			continue
		}
		if manifest.TotalBytes+len(rawBytes) > MaxDreamPacketBytes {
			manifest.SkippedReasons[cid] = "packet_budget_exceeded"
			continue
		}
		relFile := filepath.Join("digests", sanitizePacketToken(cid)+".json")
		absFile := filepath.Join(pktDir, relFile)
		if !isPathStrictlyUnder(absFile, digestsDir) {
			manifest.SkippedReasons[cid] = "invalid_digest_path"
			continue
		}
		if wErr := store.WriteAtomic(absFile, rawBytes, 0o600); wErr != nil {
			manifest.SkippedReasons[cid] = "write_error"
			continue
		}
		manifest.TotalBytes += len(rawBytes)
		manifest.Digests = append(manifest.Digests, DreamPacketDigestEntry{
			ConversationID: cid,
			DigestFile:     filepath.ToSlash(relFile),
			Bytes:          len(rawBytes),
			ToolErrorCount: d.ToolErrorCount,
			DeltaSteps:     d.DeltaSteps,
			SinceStepIdx:   d.SinceStepIdx,
		})
	}

	if len(manifest.SkippedReasons) == 0 {
		manifest.SkippedReasons = nil
	}
	if err := store.WriteJSONAtomic(filepath.Join(pktDir, "manifest.json"), manifest, 0o600); err != nil {
		return nil, "", err
	}
	return manifest, pktDir, nil
}

// LoadDreamPacketManifest reads <packetDir>/manifest.json strictly inside DreamPacketsRoot.
func LoadDreamPacketManifest(vaultDir, packetDir string) (*DreamPacketManifest, bool) {
	packetDir = strings.TrimSpace(packetDir)
	if packetDir == "" || !isPathStrictlyUnder(packetDir, DreamPacketsRoot(vaultDir)) || !isRegularNonSymlinkDir(packetDir) {
		return nil, false
	}
	mp := filepath.Join(packetDir, "manifest.json")
	if !isRegularNonSymlinkFile(mp) {
		return nil, false
	}
	b, err := os.ReadFile(mp)
	if err != nil {
		return nil, false
	}
	var m DreamPacketManifest
	if json.Unmarshal(b, &m) != nil || m.SchemaVersion <= 0 {
		return nil, false
	}
	return &m, true
}

// FindDreamPacketByEventID loads the staged packet for eventID if present.
func FindDreamPacketByEventID(vaultDir, eventID string) (*DreamPacketManifest, string, bool) {
	tok := sanitizePacketToken(eventID)
	if tok == "" {
		return nil, "", false
	}
	pktDir := filepath.Join(DreamPacketsRoot(vaultDir), tok)
	m, ok := LoadDreamPacketManifest(vaultDir, pktDir)
	if !ok {
		return nil, "", false
	}
	return m, pktDir, true
}

// LoadStagedDigest resolves a staged digest for convID.
// When preferredPacketDir is non-empty, lookup is strictly scoped to that packet (fail-closed,
// never falling back to unrelated older packets). When preferredPacketDir is empty (interactive
// manual lookup), scans packets newest-first.
func LoadStagedDigest(vaultDir, convID, preferredPacketDir string) (*DreamStagedDigest, bool) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return nil, false
	}
	tryDir := func(dir string) (*DreamStagedDigest, bool) {
		m, ok := LoadDreamPacketManifest(vaultDir, dir)
		if !ok {
			return nil, false
		}
		digestsDir := filepath.Join(dir, "digests")
		if !isRegularNonSymlinkDir(digestsDir) {
			return nil, false
		}
		realDigestsDir, rErr := filepath.EvalSymlinks(digestsDir)
		if rErr != nil {
			return nil, false
		}
		for _, entry := range m.Digests {
			if !strings.EqualFold(strings.TrimSpace(entry.ConversationID), convID) {
				continue
			}
			absFile := filepath.Join(dir, filepath.FromSlash(entry.DigestFile))
			if !isPathStrictlyUnder(absFile, digestsDir) || !isRegularNonSymlinkFile(absFile) {
				return nil, false
			}
			realFile, rfErr := filepath.EvalSymlinks(absFile)
			if rfErr != nil || !isPathStrictlyUnder(realFile, realDigestsDir) {
				return nil, false
			}
			raw, err := os.ReadFile(absFile)
			if err != nil {
				return nil, false
			}
			var d DreamStagedDigest
			if json.Unmarshal(raw, &d) != nil {
				return nil, false
			}
			d.Source = "staged"
			if d.StagedAt == "" {
				d.StagedAt = m.StagedAt
			}
			if d.EventID == "" {
				d.EventID = m.EventID
			}
			return &d, true
		}
		return nil, false
	}

	if strings.TrimSpace(preferredPacketDir) != "" {
		return tryDir(preferredPacketDir)
	}

	root := DreamPacketsRoot(vaultDir)
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, false
	}
	type cand struct {
		dir string
		ts  time.Time
	}
	var cands []cand
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if m, ok := LoadDreamPacketManifest(vaultDir, dir); ok {
			ts, _ := parseAnyTimestamp(m.StagedAt)
			cands = append(cands, cand{dir: dir, ts: ts})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		return cands[i].ts.After(cands[j].ts)
	})
	for _, c := range cands {
		if d, ok := tryDir(c.dir); ok {
			return d, true
		}
	}
	return nil, false
}

// PruneOldDreamPackets removes staged dream packets older than maxAge (default 7 days).
func PruneOldDreamPackets(vaultDir string, maxAge time.Duration, now time.Time) int {
	if maxAge <= 0 {
		maxAge = DefaultDreamPacketRetentionDays * 24 * time.Hour
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	root := DreamPacketsRoot(vaultDir)
	entries, err := os.ReadDir(root)
	if err != nil {
		return 0
	}
	cutoff := now.Add(-maxAge)
	removed := 0
	for _, e := range entries {
		if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
			continue
		}
		dir := filepath.Join(root, e.Name())
		var ts time.Time
		if m, ok := LoadDreamPacketManifest(vaultDir, dir); ok {
			ts, _ = parseAnyTimestamp(m.StagedAt)
		}
		if ts.IsZero() {
			if info, sErr := e.Info(); sErr == nil {
				ts = info.ModTime()
			}
		}
		if !ts.IsZero() && ts.Before(cutoff) {
			if os.RemoveAll(dir) == nil {
				removed++
			}
		}
	}
	return removed
}
