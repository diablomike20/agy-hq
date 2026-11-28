package kernel

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestResolveActiveTimezonePriorityAndShift(t *testing.T) {
	vaultDir := t.TempDir()
	cfgYAML := `attention:
  mode: balanced
  quiet_hours:
    start: "22:00"
    end: "07:00"
    tz: "America/Los_Angeles"
    allow_critical_breach: true
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 14:35 GMT == 06:35 PST (in home PST quiet hours, but mid-afternoon in Europe/London).
	now := time.Date(2026, 11, 27, 14, 35, 0, 0, time.UTC)

	// 1. No Goal or override -> home TZ (America/Los_Angeles), in quiet hours at 06:35 PST.
	atHome := ResolveActiveTimezone(vaultDir, "", now)
	if atHome.Timezone != "America/Los_Angeles" || atHome.Shifted {
		t.Fatalf("expected home TZ America/Los_Angeles unshifted, got %+v", atHome)
	}
	attCfg := outbox.LoadAttentionConfig(vaultDir)
	if !outbox.InQuietHoursForVault(vaultDir, attCfg, now) {
		t.Fatalf("expected 06:35 PST to be in home quiet hours")
	}

	// 2. Add active travel Goal covering now with Timezone=Europe/London & BlocksAvailability=true.
	_, err := AddGoalWithOptions(vaultDir, AddGoalOptions{
		Slug:               "london-trip",
		Title:              "London Trip",
		Scope:              "personal",
		WindowStartAt:      "2026-11-22",
		WindowEndAt:        "2026-12-01",
		Timezone:           "Europe/London",
		BlocksAvailability: true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	atGoal := ResolveActiveTimezone(vaultDir, "", now)
	if atGoal.Timezone != "Europe/London" || atGoal.Source != "goal:london-trip" || !atGoal.Shifted {
		t.Fatalf("expected active TZ Europe/London from goal:london-trip, got %+v", atGoal)
	}
	// At 14:35 GMT in London, quiet hours (22:00-07:00) must be FALSE!
	if outbox.InQuietHoursForVault(vaultDir, attCfg, now) {
		t.Fatalf("expected 14:35 GMT NOT to be in quiet hours when active TZ shifted to Europe/London")
	}
	// At 23:30 GMT in London, quiet hours must be TRUE (even though it's 15:30 PST at home)!
	londonNight := time.Date(2026, 11, 27, 23, 30, 0, 0, time.UTC)
	if !outbox.InQuietHoursForVault(vaultDir, attCfg, londonNight) {
		t.Fatalf("expected 23:30 GMT to be in quiet hours when active TZ is Europe/London")
	}

	// 3. Active schedule (`tz_mode: active`) wakes up at 14:30 GMT (06:30 PST, outside 7-22 PST)!
	watchSched := ScheduleTrigger{
		ID:     "gmail-inbox-watch",
		Cron:   "CRON_TZ=America/Los_Angeles */15 7-22 * * *",
		TZMode: "active",
	}
	matched, slot, localDate := MatchScheduleCron(vaultDir, watchSched, time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC))
	if !matched || localDate != "2026-11-27" || slot == "" {
		t.Fatalf("expected active-TZ gmail-inbox-watch to match at 14:30 GMT, got matched=%v slot=%q date=%q", matched, slot, localDate)
	}
	// Fixed schedule (`tz_mode: fixed`) remains pinned to PST and stays asleep at 06:30 PST.
	fixedSched := ScheduleTrigger{
		ID:     "fixed-watch",
		Cron:   "CRON_TZ=America/Los_Angeles */15 7-22 * * *",
		TZMode: "fixed",
	}
	if ok, _, _ := MatchScheduleCron(vaultDir, fixedSched, time.Date(2026, 11, 27, 14, 30, 0, 0, time.UTC)); ok {
		t.Fatalf("expected fixed-TZ schedule NOT to match at 06:30 PST")
	}

	// 4. Explicit override (`hq tz set`) beats active Goal until expiry.
	_, err = SetActiveTimezoneOverride(vaultDir, "Asia/Tokyo", "2026-11-28T00:00:00Z", "layover", now)
	if err != nil {
		t.Fatal(err)
	}
	atOv := ResolveActiveTimezone(vaultDir, "", now)
	if atOv.Timezone != "Asia/Tokyo" || atOv.Source != "override" {
		t.Fatalf("expected override Asia/Tokyo to beat Goal, got %+v", atOv)
	}
	// After override expires, falls back cleanly to active Goal.
	afterExp := time.Date(2026, 11, 28, 1, 0, 0, 0, time.UTC)
	atAfter := ResolveActiveTimezone(vaultDir, "", afterExp)
	if atAfter.Timezone != "Europe/London" || atAfter.Source != "goal:london-trip" {
		t.Fatalf("expected expired override to fall back to goal:london-trip, got %+v", atAfter)
	}

	// 5. Daily TZ-shift anti-double-fire guard prevents double morning-brief on same local day or <12h.
	if !IsDailyFixedCron("CRON_TZ=ACTIVE 30 7 * * *") {
		t.Fatalf("expected 30 7 * * * to be classified as daily fixed cron")
	}
	if IsDailyFixedCron("CRON_TZ=ACTIVE */15 7-22 * * *") {
		t.Fatalf("expected */15 7-22 * * * NOT to be classified as daily fixed cron")
	}
	cur := TriggerCursor{
		ID:              "morning-brief",
		LastLocalDate:   "2026-11-27",
		LastTriggeredAt: time.Date(2026, 11, 27, 7, 30, 0, 0, time.UTC).Format(time.RFC3339),
	}
	if !shouldSkipDailyTZShift(cur, "2026-11-27", time.Date(2026, 11, 27, 15, 30, 0, 0, time.UTC)) {
		t.Fatalf("expected daily TZ-shift guard to block second fire on same local date / <12h")
	}
	if shouldSkipDailyTZShift(cur, "2026-11-28", time.Date(2026, 11, 28, 7, 30, 0, 0, time.UTC)) {
		t.Fatalf("expected next day 24h later to be permitted")
	}
}
