package vault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/redact"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	DreamRunStateActive    = "active"
	DreamRunStateCommitted = "committed"

	// DefaultDreamRunStaleTTL is the heartbeat inactivity threshold after which a new
	// consolidation attempt may take over an abandoned active dream run (RFC-0033 §3.2).
	DefaultDreamRunStaleTTL = 20 * time.Minute
)

var (
	// ErrDreamRunActive is returned by BeginDreamRun when another unfenced holder is actively running.
	ErrDreamRunActive = errors.New("DREAM_NOT_HOLDER: active dream run held by another conversation")
	// ErrDreamNotHolder is returned when a caller tries to mutate or commit without holding the active dream run.
	ErrDreamNotHolder = errors.New("DREAM_NOT_HOLDER: caller does not hold the active dream run")
	// ErrDreamStalePlan is returned by CommitDreamRunCAS when dream_cursor.json moved since dream begin.
	ErrDreamStalePlan = errors.New("DREAM_STALE_PLAN: dream cursor advanced since this run began")
)

// DreamRun records the single active or most recently committed consolidation run
// at <vault>/memory/dream/run.json under store.RankMemory (RFC-0033 §3.2).
type DreamRun struct {
	RunID              string `json:"runId"`
	Epoch              int    `json:"epoch"`
	HolderConvID       string `json:"holderConvId"`
	EventID            string `json:"eventId,omitempty"`
	PlanGeneratedAt    string `json:"planGeneratedAt"`
	BaseCursor         string `json:"baseCursor"`
	PacketDir          string `json:"packetDir,omitempty"`
	State              string `json:"state"` // active | committed | abandoned
	StartedAt          string `json:"startedAt,omitempty"`
	CommittedAt        string `json:"committedAt,omitempty"`
	HeartbeatAt        string `json:"heartbeatAt"`
	Verification       string `json:"verification,omitempty"` // full | partial | skipped
	Note               string `json:"note,omitempty"`
	Attempts           int    `json:"attempts,omitempty"`
	SalientCount       int    `json:"salientCount,omitempty"`
	StagedDigestsCount int    `json:"stagedDigestsCount,omitempty"`
	SilentViolations   int    `json:"silentViolations,omitempty"`
}

// BeginDreamRunOptions configures BeginDreamRun.
type BeginDreamRunOptions struct {
	HolderConvID       string
	EventID            string
	PlanGeneratedAt    string
	PacketDir          string
	Attempts           int
	SalientCount       int
	StagedDigestsCount int
	Now                time.Time
}

// DreamDir returns <vault>/memory/dream.
func DreamDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "dream")
}

// DreamRunPath returns <vault>/memory/dream/run.json.
func DreamRunPath(vaultDir string) string {
	return filepath.Join(DreamDir(vaultDir), "run.json")
}

// LoadDreamRun reads <vault>/memory/dream/run.json lock-free.
func LoadDreamRun(vaultDir string) (DreamRun, bool) {
	p := DreamRunPath(vaultDir)
	if !isRegularNonSymlinkFile(p) {
		return DreamRun{}, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return DreamRun{}, false
	}
	var run DreamRun
	if json.Unmarshal(b, &run) != nil || strings.TrimSpace(run.RunID) == "" {
		return DreamRun{}, false
	}
	return run, true
}

func isDreamHolderStaleOrFenced(vaultDir string, run DreamRun, now time.Time) bool {
	if strings.TrimSpace(run.HolderConvID) == "" {
		return true
	}
	if _, fenced := kernel.IsConversationFenced(vaultDir, run.HolderConvID); fenced {
		return true
	}
	hb, ok := parseAnyTimestamp(run.HeartbeatAt)
	if !ok {
		return true
	}
	return now.Sub(hb) >= DefaultDreamRunStaleTTL
}

// BeginDreamRun atomically starts (or idempotently refreshes) a single-committer consolidation
// run under store.RankMemory. Refuses while another unfenced holder has a fresh heartbeat
// (< 20m); takes over fenced or stale holders with Epoch++.
func BeginDreamRun(vaultDir string, opts BeginDreamRunOptions) (DreamRun, error) {
	holder := strings.TrimSpace(opts.HolderConvID)
	if holder == "" {
		return DreamRun{}, fmt.Errorf("dream begin requires a holder conversation ID")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)
	planGen := strings.TrimSpace(opts.PlanGeneratedAt)
	if planGen == "" {
		planGen = nowStr
	}

	var result DreamRun
	err := withMemoryLock(vaultDir, func() error {
		dreamDir := DreamDir(vaultDir)
		if _, lErr := os.Lstat(dreamDir); lErr == nil && !isRegularNonSymlinkDir(dreamDir) {
			return fmt.Errorf("dream directory %s is not a regular non-symlink directory", dreamDir)
		}
		if err := os.MkdirAll(dreamDir, 0o700); err != nil {
			return err
		}
		existing, hasExisting := LoadDreamRun(vaultDir)
		if hasExisting && existing.State == DreamRunStateActive {
			if strings.EqualFold(existing.HolderConvID, holder) {
				existing.HeartbeatAt = nowStr
				if existing.PacketDir == "" && strings.TrimSpace(opts.PacketDir) != "" {
					existing.PacketDir = strings.TrimSpace(opts.PacketDir)
				}
				if existing.EventID == "" && strings.TrimSpace(opts.EventID) != "" {
					existing.EventID = strings.TrimSpace(opts.EventID)
				}
				if opts.SalientCount > 0 && existing.SalientCount == 0 {
					existing.SalientCount = opts.SalientCount
				}
				if opts.StagedDigestsCount > 0 && existing.StagedDigestsCount == 0 {
					existing.StagedDigestsCount = opts.StagedDigestsCount
				}
				if err := store.WriteJSONAtomic(DreamRunPath(vaultDir), existing, 0o600); err != nil {
					return err
				}
				result = existing
				return nil
			}
			if !isDreamHolderStaleOrFenced(vaultDir, existing, now) {
				return fmt.Errorf("%w (run=%s, holder=%s, epoch=%d, heartbeat=%s)",
					ErrDreamRunActive, existing.RunID, existing.HolderConvID, existing.Epoch, existing.HeartbeatAt)
			}
		}

		cur := LoadDreamCursor(vaultDir)
		nextEpoch := 1
		if hasExisting && existing.Epoch >= 1 {
			nextEpoch = existing.Epoch + 1
		}
		attempts := opts.Attempts
		if attempts <= 0 {
			attempts = 1
		}
		run := DreamRun{
			RunID:              fmt.Sprintf("dream-%s-%s", now.UTC().Format("20060102-150405"), store.RandomHex(3)),
			Epoch:              nextEpoch,
			HolderConvID:       holder,
			EventID:            strings.TrimSpace(opts.EventID),
			PlanGeneratedAt:    planGen,
			BaseCursor:         strings.TrimSpace(cur.LastCommittedAt),
			PacketDir:          strings.TrimSpace(opts.PacketDir),
			State:              DreamRunStateActive,
			StartedAt:          nowStr,
			HeartbeatAt:        nowStr,
			Attempts:           attempts,
			SalientCount:       opts.SalientCount,
			StagedDigestsCount: opts.StagedDigestsCount,
		}
		if err := store.WriteJSONAtomic(DreamRunPath(vaultDir), run, 0o600); err != nil {
			return err
		}
		result = run
		return nil
	})
	return result, err
}

// IsDreamRunHolder reports whether convID holds the currently active dream run.
func IsDreamRunHolder(vaultDir, convID string) (DreamRun, bool) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return DreamRun{}, false
	}
	run, ok := LoadDreamRun(vaultDir)
	if !ok || run.State != DreamRunStateActive {
		return DreamRun{}, false
	}
	if !strings.EqualFold(strings.TrimSpace(run.HolderConvID), convID) {
		return DreamRun{}, false
	}
	return run, true
}

// TouchDreamRunHeartbeat refreshes HeartbeatAt on the active dream run if held by convID.
func TouchDreamRunHeartbeat(vaultDir, convID string, now time.Time) error {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return withMemoryLock(vaultDir, func() error {
		run, ok := LoadDreamRun(vaultDir)
		if !ok || run.State != DreamRunStateActive || !strings.EqualFold(run.HolderConvID, convID) {
			return nil
		}
		run.HeartbeatAt = now.UTC().Format(time.RFC3339)
		return store.WriteJSONAtomic(DreamRunPath(vaultDir), run, 0o600)
	})
}

// NormalizeDreamVerification normalizes a --verification value to full|partial|skipped.
func NormalizeDreamVerification(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "full":
		return "full"
	case "partial":
		return "partial"
	case "skipped":
		return "skipped"
	default:
		return ""
	}
}

// CommitDreamRunCAS enforces RFC-0033 DC-1 and DC-2:
//   - Refuses with ErrDreamNotHolder unless convID holds the active dream run.
//   - Compare-and-sets against run.BaseCursor: refuses with ErrDreamStalePlan (zero git
//     commit, zero cursor move) if dream_cursor.json changed since dream begin.
//   - Advances dream_cursor.json strictly to run.PlanGeneratedAt (never wall-clock now).
//   - Rolls back cursor and run state if CommitVault fails.
func CommitDreamRunCAS(vaultDir, convID, commitMsg, verification, note string, now time.Time) (DreamRun, bool, error) {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return DreamRun{}, false, ErrDreamNotHolder
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	nowStr := now.UTC().Format(time.RFC3339)

	var prevRun DreamRun
	var prevCur DreamCursor
	var nextCur DreamCursor
	var hadPrevCur bool
	var nextRun DreamRun

	err := withMemoryLock(vaultDir, func() error {
		if _, fenced := kernel.IsConversationFenced(vaultDir, convID); fenced {
			return ErrDreamNotHolder
		}
		run, ok := LoadDreamRun(vaultDir)
		if !ok || run.State != DreamRunStateActive || !strings.EqualFold(run.HolderConvID, convID) {
			return ErrDreamNotHolder
		}
		cur := LoadDreamCursor(vaultDir)
		hadPrevCur = isRegularNonSymlinkFile(dreamCursorPath(vaultDir))
		prevCur = cur
		prevRun = run

		if strings.TrimSpace(cur.LastCommittedAt) != strings.TrimSpace(run.BaseCursor) {
			return fmt.Errorf("%w (base=%q, current=%q)", ErrDreamStalePlan, run.BaseCursor, cur.LastCommittedAt)
		}

		nextCurTS := strings.TrimSpace(run.PlanGeneratedAt)
		if nextCurTS == "" {
			nextCurTS = nowStr
		}
		// Enforce dream_cursor.json monotonicity: never rewind backwards (RFC-0033 P1-2).
		if prevTS, okPrev := parseAnyTimestamp(prevCur.LastCommittedAt); okPrev {
			if nextTS, okNext := parseAnyTimestamp(nextCurTS); okNext && nextTS.Before(prevTS) {
				return fmt.Errorf("%w (plan=%q precedes current cursor=%q)", ErrDreamStalePlan, nextCurTS, prevCur.LastCommittedAt)
			}
		}
		nextCur = DreamCursor{
			LastCommittedAt: nextCurTS,
			LastRunConvID:   convID,
		}
		if err := store.WriteJSONAtomic(dreamCursorPath(vaultDir), nextCur, 0o600); err != nil {
			return err
		}

		run.State = DreamRunStateCommitted
		run.CommittedAt = nowStr
		run.HeartbeatAt = nowStr
		if v := NormalizeDreamVerification(verification); v != "" {
			run.Verification = v
		}
		if n := strings.TrimSpace(note); n != "" {
			cleanNote := strings.Join(strings.Fields(redact.StripInvisibleUnicode(n)), " ")
			run.Note = store.TruncateRunesWithSuffix(cleanNote, 240, "...")
		}
		if err := store.WriteJSONAtomic(DreamRunPath(vaultDir), run, 0o600); err != nil {
			if hadPrevCur {
				_ = store.WriteJSONAtomic(dreamCursorPath(vaultDir), prevCur, 0o600)
			} else {
				_ = os.Remove(dreamCursorPath(vaultDir))
			}
			return err
		}
		nextRun = run
		return nil
	})
	if err != nil {
		return DreamRun{}, false, err
	}

	committed, gitErr := CommitVault(vaultDir, commitMsg)
	if gitErr != nil {
		// Conditionally roll back cursor and dream run state only if no newer epoch/cursor superseded us.
		_ = withMemoryLock(vaultDir, func() error {
			curRun, ok := LoadDreamRun(vaultDir)
			if !ok || curRun.RunID != nextRun.RunID || curRun.Epoch != nextRun.Epoch {
				return nil
			}
			if cur := LoadDreamCursor(vaultDir); strings.TrimSpace(cur.LastCommittedAt) == strings.TrimSpace(nextCur.LastCommittedAt) {
				if hadPrevCur {
					_ = store.WriteJSONAtomic(dreamCursorPath(vaultDir), prevCur, 0o600)
				} else {
					_ = os.Remove(dreamCursorPath(vaultDir))
				}
			}
			return store.WriteJSONAtomic(DreamRunPath(vaultDir), prevRun, 0o600)
		})
		return prevRun, false, gitErr
	}
	return nextRun, committed, nil
}

// RecordDreamSilentViolation increments SilentViolations on the latest dream run owned by convID
// when a silent-delivery [Auto] worker emits non-empty chat output at Stop (RFC-0033 §3.5).
func RecordDreamSilentViolation(vaultDir, convID string) error {
	convID = strings.TrimSpace(convID)
	if convID == "" {
		return nil
	}
	return withMemoryLock(vaultDir, func() error {
		run, ok := LoadDreamRun(vaultDir)
		if !ok || !strings.EqualFold(strings.TrimSpace(run.HolderConvID), convID) {
			return nil
		}
		run.SilentViolations++
		return store.WriteJSONAtomic(DreamRunPath(vaultDir), run, 0o600)
	})
}

// FormatDreamRunHealth renders the single-line nightly consolidation health summary directly from
// DreamRun (single source of truth shared by Morning Brief, hq status, and CONSOLE.md).
func FormatDreamRunHealth(vaultDir string, now time.Time) string {
	run, ok := LoadDreamRun(vaultDir)
	if !ok || strings.TrimSpace(run.State) == "" {
		return ""
	}
	if now.IsZero() {
		now = time.Now()
	}
	loc := now.Location()
	fmtClock := func(raw string) string {
		if ts, ok := parseAnyTimestamp(raw); ok {
			return ts.In(loc).Format("15:04")
		}
		return "never"
	}
	var parts []string
	switch run.State {
	case DreamRunStateCommitted:
		ts := run.CommittedAt
		if ts == "" {
			ts = run.HeartbeatAt
		}
		parts = append(parts, "committed "+fmtClock(ts))
	case DreamRunStateActive:
		ts := run.StartedAt
		if ts == "" {
			ts = run.HeartbeatAt
		}
		parts = append(parts, "active since "+fmtClock(ts))
	default:
		parts = append(parts, run.State+" "+fmtClock(run.HeartbeatAt))
	}
	if run.StagedDigestsCount > 0 && run.SalientCount > 0 {
		if run.Verification == "" || run.Verification == "full" {
			parts = append(parts, fmt.Sprintf("verification %d/%d staged", run.StagedDigestsCount, run.SalientCount))
		} else {
			parts = append(parts, fmt.Sprintf("verification %s (%d/%d staged)", run.Verification, run.StagedDigestsCount, run.SalientCount))
		}
	} else if run.Verification != "" {
		parts = append(parts, "verification "+run.Verification)
	}
	att := run.Attempts
	if att <= 0 {
		att = 1
	}
	parts = append(parts, fmt.Sprintf("attempts %d", att))
	if run.SilentViolations > 0 {
		parts = append(parts, fmt.Sprintf("silentViolations %d", run.SilentViolations))
	}
	if note := strings.Join(strings.Fields(redact.StripInvisibleUnicode(run.Note)), " "); note != "" {
		parts = append(parts, "note: "+store.TruncateRunesWithSuffix(note, 80, "..."))
	}
	return "Nightly consolidation: " + strings.Join(parts, " · ")
}
