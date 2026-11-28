package kernel

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/store"
)

func init() {
	outbox.RegisteredActiveTimezoneResolver = func(vaultDir, homeTZ string, now time.Time) *time.Location {
		at := ResolveActiveTimezone(vaultDir, homeTZ, now)
		if at.Timezone != "" {
			if loc, err := time.LoadLocation(at.Timezone); err == nil {
				return loc
			}
		}
		return nil
	}
}

// ActiveTimezone captures the resolved IANA timezone and its provenance (RFC-0031 §3).
type ActiveTimezone struct {
	Timezone     string `json:"timezone"`
	Source       string `json:"source"` // "override" | "goal:<slug>" | "config_home" | "fallback"
	Until        string `json:"until,omitempty"`
	HomeTimezone string `json:"homeTimezone,omitempty"`
	Shifted      bool   `json:"shifted,omitempty"`
}

// TimezoneOverride persists a transient owner override (`hq tz set`) in <vault>/memory/tz_override.json.
type TimezoneOverride struct {
	Timezone  string `json:"timezone"`
	Until     string `json:"until,omitempty"` // optional RFC3339 expiry
	SetAt     string `json:"setAt"`
	SetByNote string `json:"note,omitempty"`
}

func tzOverridePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "tz_override.json")
}

func tzOverrideLockPath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", ".tz_override.lock")
}

// LoadActiveTimezoneOverride reads <vault>/memory/tz_override.json under RankTriggerCur.
func LoadActiveTimezoneOverride(vaultDir string) (TimezoneOverride, bool, error) {
	if strings.TrimSpace(vaultDir) == "" {
		return TimezoneOverride{}, false, nil
	}
	var ov TimezoneOverride
	var found bool
	err := store.With(context.Background(), store.RankTriggerCur, tzOverrideLockPath(vaultDir), func(_ context.Context) error {
		raw, rErr := os.ReadFile(tzOverridePath(vaultDir))
		if rErr != nil {
			if os.IsNotExist(rErr) {
				return nil
			}
			return rErr
		}
		if len(strings.TrimSpace(string(raw))) == 0 {
			return nil
		}
		if uErr := json.Unmarshal(raw, &ov); uErr != nil {
			return uErr
		}
		if strings.TrimSpace(ov.Timezone) != "" {
			found = true
		}
		return nil
	})
	return ov, found, err
}

// SetActiveTimezoneOverride validates an IANA timezone (and optional until timestamp) and persists it atomically.
func SetActiveTimezoneOverride(vaultDir, tz, until, note string, now time.Time) (TimezoneOverride, error) {
	if now.IsZero() {
		now = time.Now()
	}
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return TimezoneOverride{}, fmt.Errorf("timezone is required (e.g. Europe/London, America/New_York)")
	}
	if _, err := time.LoadLocation(tz); err != nil {
		return TimezoneOverride{}, fmt.Errorf("invalid IANA timezone %q: %w", tz, err)
	}
	untilCanonical := ""
	if strings.TrimSpace(until) != "" {
		t, ok := ParseFlexibleEndTime(until, tz)
		if !ok {
			return TimezoneOverride{}, fmt.Errorf("invalid --until timestamp %q (expected RFC3339 or YYYY-MM-DD)", until)
		}
		untilCanonical = t.UTC().Format(time.RFC3339)
	}
	ov := TimezoneOverride{
		Timezone:  tz,
		Until:     untilCanonical,
		SetAt:     now.UTC().Format(time.RFC3339),
		SetByNote: strings.TrimSpace(note),
	}
	err := store.With(context.Background(), store.RankTriggerCur, tzOverrideLockPath(vaultDir), func(_ context.Context) error {
		b, mErr := json.MarshalIndent(ov, "", "  ")
		if mErr != nil {
			return mErr
		}
		return store.WriteAtomic(tzOverridePath(vaultDir), append(b, '\n'), 0o600)
	})
	return ov, err
}

// ClearActiveTimezoneOverride removes any active timezone override file under RankTriggerCur.
func ClearActiveTimezoneOverride(vaultDir string) error {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	return store.With(context.Background(), store.RankTriggerCur, tzOverrideLockPath(vaultDir), func(_ context.Context) error {
		if err := os.Remove(tzOverridePath(vaultDir)); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	})
}

// ResolveActiveTimezone deterministically computes the user's active IANA timezone (RFC-0031 §3.1):
// 1) Non-expired tz_override.json (`hq tz set`)
// 2) Active non-parked Goal covering `now` with valid Timezone & FollowTimezone (default true when BlocksAvailability)
// 3) Configured home timezone (`attention.quiet_hours.tz`)
// 4) Fallback timezone or `now.Location()`.
func ResolveActiveTimezone(vaultDir, fallbackTZ string, now time.Time) ActiveTimezone {
	if now.IsZero() {
		now = time.Now()
	}
	homeTZ := ""
	if strings.TrimSpace(vaultDir) != "" {
		attCfg := outbox.LoadAttentionConfig(vaultDir)
		if t := strings.TrimSpace(attCfg.QuietHours.Timezone); t != "" {
			if _, err := time.LoadLocation(t); err == nil {
				homeTZ = t
			}
		}
	}
	if homeTZ == "" && strings.TrimSpace(fallbackTZ) != "" {
		if _, err := time.LoadLocation(strings.TrimSpace(fallbackTZ)); err == nil {
			homeTZ = strings.TrimSpace(fallbackTZ)
		}
	}
	if homeTZ == "" {
		homeTZ = now.Location().String()
	}

	// 1. Explicit transient override (`hq tz set`)
	if ov, ok, err := LoadActiveTimezoneOverride(vaultDir); err == nil && ok {
		expired := false
		if strings.TrimSpace(ov.Until) != "" {
			if expAt, pErr := time.Parse(time.RFC3339, ov.Until); pErr == nil && !now.Before(expAt) {
				expired = true
			}
		}
		if !expired {
			if _, lErr := time.LoadLocation(ov.Timezone); lErr == nil {
				return ActiveTimezone{
					Timezone:     ov.Timezone,
					Source:       "override",
					Until:        ov.Until,
					HomeTimezone: homeTZ,
					Shifted:      !strings.EqualFold(ov.Timezone, homeTZ),
				}
			}
		}
	}

	// 2. Active non-parked Goal with covering window and valid Timezone
	if strings.TrimSpace(vaultDir) != "" {
		if goals, err := ListGoals(vaultDir); err == nil && len(goals) > 0 {
			type matchedGoal struct {
				slug     string
				tz       string
				until    string
				duration time.Duration
			}
			var best *matchedGoal
			for _, g := range goals {
				if g.Status != "active" || g.IsParked(goals, now) || !g.ShouldFollowTimezone() {
					continue
				}
				tz := strings.TrimSpace(g.Timezone)
				if tz == "" {
					continue
				}
				if _, lErr := time.LoadLocation(tz); lErr != nil {
					continue
				}
				start, okS := ParseFlexibleTime(g.WindowStartAt, tz)
				end, okE := ParseFlexibleEndTime(g.WindowEndAt, tz)
				if !okS || !okE {
					continue
				}
				if now.Before(start) || now.After(end) {
					continue
				}
				dur := end.Sub(start)
				cand := &matchedGoal{
					slug:     g.Slug,
					tz:       tz,
					until:    end.UTC().Format(time.RFC3339),
					duration: dur,
				}
				if best == nil || cand.duration < best.duration || (cand.duration == best.duration && cand.slug < best.slug) {
					best = cand
				}
			}
			if best != nil {
				return ActiveTimezone{
					Timezone:     best.tz,
					Source:       "goal:" + best.slug,
					Until:        best.until,
					HomeTimezone: homeTZ,
					Shifted:      !strings.EqualFold(best.tz, homeTZ),
				}
			}
		}
	}

	// 3. Vault home timezone or fallback
	source := "config_home"
	if strings.TrimSpace(vaultDir) == "" {
		source = "fallback"
	}
	return ActiveTimezone{
		Timezone:     homeTZ,
		Source:       source,
		HomeTimezone: homeTZ,
		Shifted:      false,
	}
}

// ScheduleUsesActiveTZ reports whether a schedule follows the resolved Active Timezone
// (either via `tz_mode: active` or inline `CRON_TZ=ACTIVE`).
func ScheduleUsesActiveTZ(s ScheduleTrigger) bool {
	if strings.EqualFold(strings.TrimSpace(s.TZMode), "active") {
		return true
	}
	fields := strings.Fields(strings.TrimSpace(s.Cron))
	if len(fields) > 0 && strings.EqualFold(fields[0], "CRON_TZ=ACTIVE") {
		return true
	}
	return false
}

// CronFallbackTZ returns any static IANA timezone declared via `CRON_TZ=<IANA>` (empty for `CRON_TZ=ACTIVE` or absent).
func CronFallbackTZ(cronExpr string) string {
	fields := strings.Fields(strings.TrimSpace(cronExpr))
	if len(fields) > 0 && strings.HasPrefix(strings.ToUpper(fields[0]), "CRON_TZ=") {
		tz := strings.TrimSpace(fields[0][len("CRON_TZ="):])
		if !strings.EqualFold(tz, "ACTIVE") {
			return tz
		}
	}
	return ""
}

// MatchesCronInLocation evaluates a 5-field cron expression (stripping any leading CRON_TZ= token)
// against an explicit target *time.Location, returning whether `now` matches and the minute-granularity slot key.
func MatchesCronInLocation(cronExpr string, loc *time.Location, now time.Time) (bool, string) {
	fields := strings.Fields(strings.TrimSpace(cronExpr))
	if loc == nil {
		loc = now.Location()
	}
	if len(fields) > 0 && strings.HasPrefix(strings.ToUpper(fields[0]), "CRON_TZ=") {
		tzName := strings.TrimSpace(fields[0][len("CRON_TZ="):])
		if !strings.EqualFold(tzName, "ACTIVE") && loc == nil {
			if l, err := time.LoadLocation(tzName); err == nil {
				loc = l
			}
		}
		fields = fields[1:]
	}
	if len(fields) != 5 {
		return false, ""
	}
	t := now.In(loc)
	if !matchCronField(fields[0], t.Minute(), 0, 59, false) {
		return false, ""
	}
	if !matchCronField(fields[1], t.Hour(), 0, 23, false) {
		return false, ""
	}
	if !matchCronField(fields[2], t.Day(), 1, 31, false) {
		return false, ""
	}
	if !matchCronField(fields[3], int(t.Month()), 1, 12, false) {
		return false, ""
	}
	if !matchCronField(fields[4], int(t.Weekday()), 0, 6, true) {
		return false, ""
	}
	return true, t.Format("2006-01-02T15:04-07:00")
}

// IsDailyFixedCron reports whether cronExpr fires at a single fixed daily clock time
// (numeric minute + numeric hour without *, /, -, or ,), used by the TZ-shift anti-double-fire guard.
func IsDailyFixedCron(cronExpr string) bool {
	fields := strings.Fields(strings.TrimSpace(cronExpr))
	if len(fields) > 0 && strings.HasPrefix(strings.ToUpper(fields[0]), "CRON_TZ=") {
		fields = fields[1:]
	}
	if len(fields) != 5 {
		return false
	}
	isSingleInt := func(f string) bool {
		if f == "" {
			return false
		}
		for _, r := range f {
			if r < '0' || r > '9' {
				return false
			}
		}
		return true
	}
	return isSingleInt(fields[0]) && isSingleInt(fields[1])
}

// MatchScheduleCron evaluates a ScheduleTrigger against `now`, resolving the Active Timezone
// when `tz_mode: active` or `CRON_TZ=ACTIVE` is set. Returns matched, slotKey, and localDate (YYYY-MM-DD).
func MatchScheduleCron(vaultDir string, s ScheduleTrigger, now time.Time) (matched bool, slotKey string, localDate string) {
	if ScheduleUsesActiveTZ(s) {
		at := ResolveActiveTimezone(vaultDir, CronFallbackTZ(s.Cron), now)
		loc := now.Location()
		if l, err := time.LoadLocation(at.Timezone); err == nil {
			loc = l
		}
		ok, sk := MatchesCronInLocation(s.Cron, loc, now)
		return ok, sk, now.In(loc).Format("2006-01-02")
	}
	ok, sk := MatchesCron(s.Cron, now)
	loc := now.Location()
	if tz := CronFallbackTZ(s.Cron); tz != "" {
		if l, err := time.LoadLocation(tz); err == nil {
			loc = l
		}
	}
	return ok, sk, now.In(loc).Format("2006-01-02")
}

// shouldSkipDailyTZShift prevents daily schedules (e.g. morning-brief, sleep-consolidate) from
// double-firing on the same local calendar day or within 12h during an eastward TZ shift.
func shouldSkipDailyTZShift(cur TriggerCursor, localDate string, now time.Time) bool {
	if strings.TrimSpace(cur.LastTriggeredAt) == "" {
		return false
	}
	if localDate != "" && cur.LastLocalDate != "" && cur.LastLocalDate == localDate {
		return true
	}
	if lastAt, err := time.Parse(time.RFC3339, cur.LastTriggeredAt); err == nil {
		delta := now.Sub(lastAt)
		if delta >= 0 && delta < 12*time.Hour {
			return true
		}
	}
	return false
}
