package monitors

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

var reValidMonitorID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

// AllowTestLoopbackForVerification is a test-only toggle allowing Phase B ReverifyLive to hit httptest loopback URLs.
var AllowTestLoopbackForVerification bool

func init() {
	outbox.RegisteredMonitorReverifier = func(ctx context.Context, vaultDir string, item outbox.OutboxItem, now time.Time) outbox.VerificationResult {
		if item.Corroboration == nil || strings.TrimSpace(item.Corroboration.MonitorID) == "" {
			return outbox.VerificationResult{Verdict: outbox.VerifyDeliver}
		}
		return ReverifyLive(ctx, vaultDir, strings.TrimSpace(item.Corroboration.MonitorID), AllowTestLoopbackForVerification, now)
	}
	outbox.RegisteredMonitorBaselineCommitter = func(vaultDir string, monitorID string, deliveredSnapshot []byte, now time.Time) error {
		return CommitDeliveredBaseline(vaultDir, monitorID, deliveredSnapshot, now)
	}
}

func statePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "monitors", "state.json")
}

func stateLockPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "monitors", ".monitors.lock")
}

func withMonitorsLock(vaultDir string, fn func() error) error {
	return store.With(context.Background(), store.RankMonitors, stateLockPath(vaultDir), func(_ context.Context) error {
		return fn()
	})
}

func loadStateUnlocked(vaultDir string) (State, error) {
	raw, err := os.ReadFile(statePath(vaultDir))
	if err != nil {
		if os.IsNotExist(err) {
			return State{SchemaVersion: StateSchemaVersion, Monitors: []Monitor{}}, nil
		}
		return State{}, err
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return State{SchemaVersion: StateSchemaVersion, Monitors: []Monitor{}}, nil
	}
	var st State
	if err := json.Unmarshal(raw, &st); err != nil {
		return State{}, fmt.Errorf("monitors: corrupt state.json: %w", err)
	}
	if st.Monitors == nil {
		st.Monitors = []Monitor{}
	}
	st.SchemaVersion = StateSchemaVersion
	return st, nil
}

func saveStateUnlocked(vaultDir string, st State) error {
	st.SchemaVersion = StateSchemaVersion
	if st.Monitors == nil {
		st.Monitors = []Monitor{}
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return store.WriteAtomic(statePath(vaultDir), append(b, '\n'), 0o600)
}

// LoadState returns a snapshot of <vault>/memory/monitors/state.json under RankMonitors = 31.
func LoadState(vaultDir string) (State, error) {
	var st State
	err := withMonitorsLock(vaultDir, func() error {
		var lErr error
		st, lErr = loadStateUnlocked(vaultDir)
		return lErr
	})
	return st, err
}

// AddOptions specifies authorization context when creating a Monitor.
type AddOptions struct {
	IsUnattendedAuto  bool
	AllowTestLoopback bool
	Now               time.Time
}

// Add validates and persists a new (or updated) Monitor under RankMonitors = 31.
func Add(vaultDir string, mon Monitor, opts AddOptions) (Monitor, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	mon.ID = strings.ToLower(strings.TrimSpace(mon.ID))
	if !reValidMonitorID.MatchString(mon.ID) {
		return Monitor{}, fmt.Errorf("invalid monitor id %q (expected 2-64 lowercase alphanumeric, '-' or '_')", mon.ID)
	}
	mon.Title = strings.TrimSpace(mon.Title)
	if mon.Title == "" {
		mon.Title = mon.ID
	}
	mon.Kind = strings.ToLower(strings.TrimSpace(mon.Kind))
	switch mon.Kind {
	case KindHTTPJSON, KindHTTPText, KindICSFeed, KindPackProvider:
	default:
		return Monitor{}, fmt.Errorf("unsupported monitor kind %q (expected http_json, http_text, ics_feed, or pack_provider)", mon.Kind)
	}
	if len(mon.Sources) == 0 || len(mon.Sources) > 3 {
		return Monitor{}, fmt.Errorf("monitor requires between 1 and 3 sources (got %d)", len(mon.Sources))
	}
	cfg := LoadConfig(vaultDir)
	for i := range mon.Sources {
		if strings.TrimSpace(mon.Sources[i].ID) == "" {
			mon.Sources[i].ID = fmt.Sprintf("source-%d", i+1)
		}
		if mon.Kind == KindPackProvider {
			if strings.TrimSpace(mon.Sources[i].Provider) == "" {
				return Monitor{}, fmt.Errorf("pack_provider source %q requires provider (<pack>/<id>)", mon.Sources[i].ID)
			}
		} else {
			if err := CheckHostPolicy(cfg, mon.Sources[i].URL, opts.IsUnattendedAuto, opts.AllowTestLoopback); err != nil {
				return Monitor{}, err
			}
		}
	}
	if mon.IntervalSeconds <= 0 {
		mon.IntervalSeconds = DefaultIntervalSeconds
	}
	if mon.IntervalSeconds < MinIntervalSeconds {
		mon.IntervalSeconds = MinIntervalSeconds
	}
	if strings.TrimSpace(mon.ExpiresAt) == "" {
		mon.ExpiresAt = now.Add(DefaultTTL).UTC().Format(time.RFC3339)
	} else {
		exp, err := time.Parse(time.RFC3339, strings.TrimSpace(mon.ExpiresAt))
		if err != nil {
			return Monitor{}, fmt.Errorf("invalid expiresAt %q (expected RFC3339): %w", mon.ExpiresAt, err)
		}
		if exp.Sub(now) > MaxTTL {
			mon.ExpiresAt = now.Add(MaxTTL).UTC().Format(time.RFC3339)
		}
	}
	if mon.Status == "" {
		mon.Status = StatusActive
	}
	nowStr := now.UTC().Format(time.RFC3339)
	mon.UpdatedAt = nowStr
	if mon.CreatedAt == "" {
		mon.CreatedAt = nowStr
	}

	var saved Monitor
	err := withMonitorsLock(vaultDir, func() error {
		st, lErr := loadStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		activeCount := 0
		existingIdx := -1
		for i, m := range st.Monitors {
			if m.ID == mon.ID {
				existingIdx = i
			} else if m.Status == StatusActive {
				activeCount++
			}
		}
		if existingIdx < 0 && mon.Status == StatusActive && activeCount >= MaxActiveMonitors {
			return fmt.Errorf("active monitor cap reached (%d/%d); remove or pause an existing monitor first", activeCount, MaxActiveMonitors)
		}
		if existingIdx >= 0 {
			// Preserve existing baseline on update unless caller explicitly supplied one.
			if mon.Baseline == nil {
				mon.Baseline = st.Monitors[existingIdx].Baseline
			}
			mon.CreatedAt = st.Monitors[existingIdx].CreatedAt
			st.Monitors[existingIdx] = mon
		} else {
			st.Monitors = append(st.Monitors, mon)
		}
		saved = mon
		return saveStateUnlocked(vaultDir, st)
	})
	return saved, err
}

// List returns monitors (active-only unless includeAll is true).
func List(vaultDir string, includeAll bool) ([]Monitor, error) {
	st, err := LoadState(vaultDir)
	if err != nil {
		return nil, err
	}
	var out []Monitor
	for _, m := range st.Monitors {
		if !includeAll && m.Status != StatusActive && m.Status != StatusPaused {
			continue
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Get fetches a single Monitor by ID.
func Get(vaultDir, id string) (Monitor, bool, error) {
	st, err := LoadState(vaultDir)
	if err != nil {
		return Monitor{}, false, err
	}
	target := strings.ToLower(strings.TrimSpace(id))
	for _, m := range st.Monitors {
		if m.ID == target {
			return m, true, nil
		}
	}
	return Monitor{}, false, nil
}

// SetStatus transitions a monitor to paused or active.
func SetStatus(vaultDir, id, status string, now time.Time) (Monitor, error) {
	if now.IsZero() {
		now = time.Now()
	}
	target := strings.ToLower(strings.TrimSpace(id))
	var out Monitor
	err := withMonitorsLock(vaultDir, func() error {
		st, lErr := loadStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range st.Monitors {
			if st.Monitors[i].ID != target {
				continue
			}
			st.Monitors[i].Status = status
			if status == StatusActive {
				st.Monitors[i].ConsecutiveErrors = 0
				st.Monitors[i].LastError = ""
				st.Monitors[i].NextPollAt = ""
			}
			st.Monitors[i].UpdatedAt = now.UTC().Format(time.RFC3339)
			out = st.Monitors[i]
			return saveStateUnlocked(vaultDir, st)
		}
		return fmt.Errorf("monitor %q not found", id)
	})
	return out, err
}

// Remove deletes a monitor by ID.
func Remove(vaultDir, id string) error {
	target := strings.ToLower(strings.TrimSpace(id))
	return withMonitorsLock(vaultDir, func() error {
		st, lErr := loadStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		next := make([]Monitor, 0, len(st.Monitors))
		found := false
		for _, m := range st.Monitors {
			if m.ID == target {
				found = true
				continue
			}
			next = append(next, m)
		}
		if !found {
			return fmt.Errorf("monitor %q not found", id)
		}
		st.Monitors = next
		return saveStateUnlocked(vaultDir, st)
	})
}

// CommitDeliveredBaseline advances Monitor.Baseline atomically ONLY after interrupt delivery succeeds (RFC-0031 §4.1).
func CommitDeliveredBaseline(vaultDir, monitorID string, deliveredSnapshot []byte, now time.Time) error {
	if now.IsZero() {
		now = time.Now()
	}
	target := strings.ToLower(strings.TrimSpace(monitorID))
	if target == "" {
		return nil
	}
	var parsedSnap *Snapshot
	if len(deliveredSnapshot) > 0 {
		var s Snapshot
		if json.Unmarshal(deliveredSnapshot, &s) == nil {
			parsedSnap = &s
		}
	}
	return withMonitorsLock(vaultDir, func() error {
		st, lErr := loadStateUnlocked(vaultDir)
		if lErr != nil {
			return lErr
		}
		for i := range st.Monitors {
			if st.Monitors[i].ID != target {
				continue
			}
			if parsedSnap != nil {
				st.Monitors[i].Baseline = parsedSnap
				st.Monitors[i].LastObserved = parsedSnap
			} else if st.Monitors[i].LastObserved != nil {
				cp := *st.Monitors[i].LastObserved
				st.Monitors[i].Baseline = &cp
			}
			st.Monitors[i].PendingOutboxID = ""
			if st.Monitors[i].Baseline != nil && IsTerminalStatus(st.Monitors[i], *st.Monitors[i].Baseline) {
				st.Monitors[i].Status = StatusCompleted
			}
			st.Monitors[i].UpdatedAt = now.UTC().Format(time.RFC3339)
			return saveStateUnlocked(vaultDir, st)
		}
		return nil
	})
}

// ReverifyLive executes Mode A Phase B pre-dispatch re-verification right before waking the user (RFC-0031 §5.2).
// Runs unlocked so it never blocks outbox writers; fails open on transient network errors with a transparent caveat.
func ReverifyLive(ctx context.Context, vaultDir, monitorID string, allowTestLoopback bool, now time.Time) outbox.VerificationResult {
	if now.IsZero() {
		now = time.Now()
	}
	mon, ok, err := Get(vaultDir, monitorID)
	if err != nil || !ok {
		return outbox.VerificationResult{Verdict: outbox.VerifyDeliver}
	}
	live, err := FetchMonitorLive(ctx, vaultDir, mon, allowTestLoopback, now)
	if err != nil {
		// Fail open on transient network failure; pass LastObserved as DeliveredSnapshot so baseline can commit.
		var fallbackBytes []byte
		if mon.LastObserved != nil {
			fallbackBytes, _ = json.Marshal(mon.LastObserved)
		}
		return outbox.VerificationResult{
			Verdict:           outbox.VerifyDeliver,
			ProvenanceNote:    fmt.Sprintf("Live re-verify unavailable; showing %s snapshot", now.UTC().Format("15:04 UTC")),
			DeliveredSnapshot: fallbackBytes,
		}
	}
	changed, reason, _ := EvaluateDelta(mon, live, now)
	if !changed {
		// Transient blip self-cleared back to baseline — suppress wakeup cleanly!
		_ = withMonitorsLock(vaultDir, func() error {
			st, lErr := loadStateUnlocked(vaultDir)
			if lErr != nil {
				return lErr
			}
			for i := range st.Monitors {
				if st.Monitors[i].ID == mon.ID {
					cp := live
					st.Monitors[i].LastObserved = &cp
					st.Monitors[i].PendingOutboxID = ""
					st.Monitors[i].UpdatedAt = now.UTC().Format(time.RFC3339)
					return saveStateUnlocked(vaultDir, st)
				}
			}
			return nil
		})
		return outbox.VerificationResult{
			Verdict:        outbox.VerifyDowngrade,
			DowngradeTier:  outbox.TierSilentLedger,
			DowngradedBy:   "corroboration_cleared",
			ProvenanceNote: fmt.Sprintf("Self-cleared on live re-verify at %s", now.UTC().Format("15:04 UTC")),
		}
	}
	snapBytes, _ := json.Marshal(live)
	prov := live.SupersededNote
	if prov == "" {
		prov = fmt.Sprintf("Live re-verified at %s (%s)", now.UTC().Format("15:04 UTC"), live.SourceID)
	}
	return outbox.VerificationResult{
		Verdict:           outbox.VerifyDeliver,
		UpdatedTitle:      fmt.Sprintf("%s: %s", mon.Title, reason),
		UpdatedSummary:    FormatMonitorSummary(mon, live, reason),
		ProvenanceNote:    prov,
		DeliveredSnapshot: snapBytes,
	}
}

// RunDue sweeps all due active monitors using snapshot-then-commit lock discipline under RankMonitors = 31.
func RunDue(ctx context.Context, vaultDir string, opts RunOptions) (RunReport, error) {
	return runMonitorsCore(ctx, vaultDir, "", opts, false)
}

// CheckOne immediately evaluates a single monitor by ID (bypassing NextPollAt interval).
func CheckOne(ctx context.Context, vaultDir, monitorID string, opts RunOptions) (CheckResult, error) {
	rep, err := runMonitorsCore(ctx, vaultDir, strings.ToLower(strings.TrimSpace(monitorID)), opts, true)
	if err != nil {
		return CheckResult{}, err
	}
	if len(rep.Results) == 0 {
		return CheckResult{}, fmt.Errorf("monitor %q not found", monitorID)
	}
	return rep.Results[0], nil
}

func runMonitorsCore(ctx context.Context, vaultDir, onlyID string, opts RunOptions, forceCheck bool) (RunReport, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	rep := RunReport{
		CheckedAt:     now.UTC().Format(time.RFC3339),
		ZeroTokenSave: true,
	}

	// Phase 1: Snapshot under RankMonitors = 31 and release lock immediately.
	st, err := LoadState(vaultDir)
	if err != nil {
		return rep, err
	}
	if len(st.Monitors) == 0 {
		return rep, nil
	}

	type monitorUpdate struct {
		id              string
		newStatus       string
		seedBaseline    *Snapshot
		lastObserved    *Snapshot
		pendingOutboxID string
		errMsg          string
		nextPollAt      string
	}
	var updates []monitorUpdate

	// Phase 2: Unlocked evaluation & bounded live fetches.
	for _, mon := range st.Monitors {
		if onlyID != "" && mon.ID != onlyID {
			continue
		}
		if mon.Status != StatusActive {
			if onlyID != "" {
				rep.Results = append(rep.Results, CheckResult{
					MonitorID:     mon.ID,
					Status:        mon.Status,
					ZeroTokenSave: true,
				})
			}
			continue
		}
		// Auto-expire past ExpiresAt.
		if expAt, pErr := time.Parse(time.RFC3339, mon.ExpiresAt); pErr == nil && !now.Before(expAt) {
			rep.Expired++
			rep.Results = append(rep.Results, CheckResult{MonitorID: mon.ID, Status: StatusExpired, ZeroTokenSave: true})
			updates = append(updates, monitorUpdate{id: mon.ID, newStatus: StatusExpired})
			continue
		}
		// Respect ActiveFrom window unless forced.
		if !forceCheck && strings.TrimSpace(mon.ActiveFrom) != "" {
			if actAt, pErr := time.Parse(time.RFC3339, mon.ActiveFrom); pErr == nil && now.Before(actAt) {
				continue
			}
		}
		// Respect NextPollAt interval unless forced.
		if !forceCheck && strings.TrimSpace(mon.NextPollAt) != "" {
			if nextAt, pErr := time.Parse(time.RFC3339, mon.NextPollAt); pErr == nil && now.Before(nextAt) {
				continue
			}
		}

		rep.Evaluated++
		nextPoll := now.Add(time.Duration(mon.IntervalSeconds) * time.Second).UTC().Format(time.RFC3339)

		live, fetchErr := FetchMonitorLive(ctx, vaultDir, mon, opts.AllowTestLoopback, now)
		if fetchErr != nil {
			rep.Errors++
			rep.Results = append(rep.Results, CheckResult{
				MonitorID:     mon.ID,
				Status:        "error",
				Error:         fetchErr.Error(),
				ZeroTokenSave: true,
			})
			updates = append(updates, monitorUpdate{
				id:         mon.ID,
				errMsg:     fetchErr.Error(),
				nextPollAt: nextPoll,
			})
			continue
		}

		cpLive := live
		changed, reason, isCritical := EvaluateDelta(mon, live, now)

		// Initial silent baseline seed (normal status on first poll).
		if mon.Baseline == nil && !changed {
			newStatus := StatusActive
			if IsTerminalStatus(mon, live) {
				newStatus = StatusCompleted
				rep.Completed++
			}
			rep.Results = append(rep.Results, CheckResult{
				MonitorID:     mon.ID,
				Status:        "seeded",
				Snapshot:      &cpLive,
				ZeroTokenSave: true,
			})
			updates = append(updates, monitorUpdate{
				id:           mon.ID,
				newStatus:    newStatus,
				seedBaseline: &cpLive,
				lastObserved: &cpLive,
				nextPollAt:   nextPoll,
			})
			continue
		}

		if !changed {
			newStatus := StatusActive
			resStatus := "unchanged"
			if IsTerminalStatus(mon, live) {
				newStatus = StatusCompleted
				resStatus = StatusCompleted
				rep.Completed++
			}
			rep.Results = append(rep.Results, CheckResult{
				MonitorID:     mon.ID,
				Status:        resStatus,
				Snapshot:      &cpLive,
				ZeroTokenSave: true,
			})
			updates = append(updates, monitorUpdate{
				id:           mon.ID,
				newStatus:    newStatus,
				lastObserved: &cpLive,
				nextPollAt:   nextPoll,
			})
			continue
		}

		// Material delta detected! Emit OutboxItem WITHOUT advancing Monitor.Baseline (baseline commits ONLY after delivery!).
		obID := ""
		if !opts.DryRun {
			scope := mon.Scope
			if scope == "" {
				scope = "monitor"
			}
			item := outbox.OutboxItem{
				SourceSkill:    "monitor",
				Scope:          scope,
				Tier:           outbox.TierInterrupt,
				Title:          fmt.Sprintf("%s: %s", mon.Title, reason),
				Summary:        FormatMonitorSummary(mon, live, reason),
				IncidentKey:    "monitor:" + mon.ID,
				EntityKey:      "monitor:" + mon.ID,
				State:          fmt.Sprintf("%s|%s|%s", live.Status, live.ETA, live.Location),
				SuggestedSlug:  mon.GoalSlug,
				ProvenanceNote: live.SupersededNote,
				Critical:       isCritical,
				Tainted:        !isCritical, // Invariant M5: owner-configured CriticalStatuses can pierce quiet hours safely
				Corroboration: &outbox.CorroborationSpec{
					Mode:      outbox.VerifyModeMonitorRefetch,
					MonitorID: mon.ID,
				},
			}
			added, _, addErr := outbox.Add(vaultDir, item, now)
			if addErr == nil {
				obID = added.ID
			}
		}
		rep.Alerted++
		rep.Results = append(rep.Results, CheckResult{
			MonitorID:     mon.ID,
			Status:        "alerted",
			DeltaReason:   reason,
			OutboxID:      obID,
			Snapshot:      &cpLive,
			ZeroTokenSave: true,
		})
		updates = append(updates, monitorUpdate{
			id:              mon.ID,
			lastObserved:    &cpLive,
			pendingOutboxID: obID,
			nextPollAt:      nextPoll,
		})
	}

	// Phase 3: Commit state updates under RankMonitors = 31 (skipped on dryRun).
	if !opts.DryRun && len(updates) > 0 {
		nowStr := now.UTC().Format(time.RFC3339)
		_ = withMonitorsLock(vaultDir, func() error {
			curSt, lErr := loadStateUnlocked(vaultDir)
			if lErr != nil {
				return lErr
			}
			idxByID := make(map[string]int, len(curSt.Monitors))
			for i, m := range curSt.Monitors {
				idxByID[m.ID] = i
			}
			for _, u := range updates {
				idx, ok := idxByID[u.id]
				if !ok {
					continue
				}
				m := &curSt.Monitors[idx]
				m.LastCheckedAt = nowStr
				m.UpdatedAt = nowStr
				if u.nextPollAt != "" {
					m.NextPollAt = u.nextPollAt
				}
				if u.errMsg != "" {
					m.ConsecutiveErrors++
					m.LastError = u.errMsg
					if m.ConsecutiveErrors >= MaxConsecutivePermErrs {
						m.Status = StatusPaused
					}
				} else {
					m.ConsecutiveErrors = 0
					m.LastError = ""
					if u.seedBaseline != nil {
						m.Baseline = u.seedBaseline
					}
					if u.lastObserved != nil {
						m.LastObserved = u.lastObserved
					}
					if u.pendingOutboxID != "" {
						m.PendingOutboxID = u.pendingOutboxID
					}
					if u.newStatus != "" {
						m.Status = u.newStatus
					}
				}
			}
			return saveStateUnlocked(vaultDir, curSt)
		})
	}
	return rep, nil
}
