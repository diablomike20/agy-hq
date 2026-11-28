package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/living"
	"github.com/zjshen14/agy-hq/internal/monitors"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/taint"
)

// CUJ-50: Active Timezone Resolution, Travel-Aware Watchers/Quiet Hours & Living Space Goal Linkage (RFC-0031).
func TestCUJ50_ActiveTimezoneResolutionAndQuietHours(t *testing.T) {
	env := setupHQEnv(t)
	_ = os.MkdirAll(env.vaultDir, 0o700)
	cfgYAML := `attention:
  mode: balanced
  quiet_hours:
    start: "22:00"
    end: "07:00"
    tz: "America/Los_Angeles"
    allow_critical_breach: true
  coalesce_window: "3m"
`
	if err := os.WriteFile(filepath.Join(env.vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Living Space created with --window-start/--window-end/--tz auto-scaffolds a timezone-bearing Goal.
	today := time.Now().UTC().Format("2006-01-02")
	nextWeek := time.Now().Add(7 * 24 * time.Hour).UTC().Format("2006-01-02")
	outCreate := mustRunV3(t, env, "space", "create", "--slug=eu-summit", "--title=EU Summit Trip",
		"--tz=Europe/London", "--window-start="+today, "--window-end="+nextWeek, "--json")
	if !strings.Contains(outCreate, `"goalSlug": "eu-summit"`) {
		t.Fatalf("expected auto-linked goalSlug eu-summit in space create output:\n%s", outCreate)
	}

	// 2. `hq tz status --json` resolves Europe/London automatically from active Goal!
	tzOut := mustRunV3(t, env, "tz", "status", "--json")
	var at kernel.ActiveTimezone
	if err := json.Unmarshal([]byte(tzOut), &at); err != nil {
		t.Fatalf("unmarshal tz status: %v\n%s", err, tzOut)
	}
	if at.Timezone != "Europe/London" || at.Source != "goal:eu-summit" || !at.Shifted {
		t.Fatalf("expected Active TZ Europe/London from goal:eu-summit, got %+v", at)
	}

	// 3. Explicit `hq tz set` overrides Goal, and `hq tz clear` restores Goal resolution.
	mustRunV3(t, env, "tz", "set", "Asia/Tokyo", "--until="+nextWeek)
	tzOvOut := mustRunV3(t, env, "tz", "status", "--json")
	if !strings.Contains(tzOvOut, `"timezone": "Asia/Tokyo"`) || !strings.Contains(tzOvOut, `"source": "override"`) {
		t.Fatalf("expected override Asia/Tokyo, got:\n%s", tzOvOut)
	}
	mustRunV3(t, env, "tz", "clear")
	tzBack := mustRunV3(t, env, "tz", "status", "--json")
	if !strings.Contains(tzBack, `"timezone": "Europe/London"`) {
		t.Fatalf("expected clear to restore goal Europe/London, got:\n%s", tzBack)
	}

	// 4. At 14:30 GMT (06:30 PST), active-TZ gmail-inbox-watch matches & quiet hours are OPEN!
	ukAfternoon := time.Date(time.Now().UTC().Year(), time.Now().UTC().Month(), time.Now().UTC().Day(), 14, 30, 0, 0, time.UTC)
	attCfg := outbox.LoadAttentionConfig(env.vaultDir)
	if outbox.InQuietHoursForVault(env.vaultDir, attCfg, ukAfternoon) {
		t.Fatalf("expected 14:30 GMT to be outside quiet hours when active TZ is Europe/London")
	}
	activeWatch := kernel.ScheduleTrigger{
		ID:     "gmail-inbox-watch",
		Cron:   "CRON_TZ=America/Los_Angeles */15 7-22 * * *",
		TZMode: "active",
	}
	if matched, _, _ := kernel.MatchScheduleCron(env.vaultDir, activeWatch, ukAfternoon); !matched {
		t.Fatalf("expected active-TZ gmail-inbox-watch to fire at 14:30 GMT (06:30 PST)")
	}
}

// CUJ-51: Ephemeral Goal-Bound Live Monitors, Multi-Source Freshness, SSRF/Taint Guards & Baseline-After-Delivery (RFC-0031).
func TestCUJ51_EphemeralGoalBoundLiveMonitors(t *testing.T) {
	env := setupHQEnv(t)
	now := time.Date(2026, 11, 27, 19, 45, 0, 0, time.UTC)

	// 1. SSRF rejection via CLI (`hq monitor add` blocks loopback/metadata/http://).
	outSSRF, err := env.run("", "monitor", "add", "--id=bad-ssrf", "--title=Metadata", "--url=http://169.254.169.254/latest/meta-data/")
	if err == nil || !strings.Contains(outSSRF, "SSRF blocked") {
		t.Fatalf("expected SSRF block on metadata URL, got err=%v out=%s", err, outSSRF)
	}

	// 2. Tainted-session lockdown (Invariant M1): tainted caller cannot arm monitors!
	taintedConv := "conv-tainted-mon-51"
	if err := taint.MarkSession(env.vaultDir, taintedConv, "watch_read"); err != nil {
		t.Fatal(err)
	}
	outTainted, err := env.runWithEnv("", []string{"ANTIGRAVITY_CONVERSATION_ID=" + taintedConv}, "monitor", "add", "--id=tainted-mon", "--title=Blocked", "--url=https://status.example.com/api.json")
	if err == nil || !strings.Contains(outTainted, "tainted sessions cannot create") {
		t.Fatalf("expected tainted monitor add denial, got err=%v out=%s", err, outTainted)
	}

	// 3. Multi-source freshness_wins (19:44 current-station board beats stale 19:30 destination board) + commit-baseline-after-delivery.
	var phase atomic.Int32
	phase.Store(1)
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if phase.Load() == 1 {
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "on_time", "eta": "21:02", "platform": "Platform 2", "source_updated_at": "19:00"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "delayed", "eta": "21:24", "platform": "Platform 2", "source_updated_at": "19:30"})
	}))
	defer destSrv.Close()

	midSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch phase.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "on_time", "eta": "21:02", "platform": "Platform 2", "source_updated_at": "19:00"})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "delayed", "eta": "21:52", "platform": "Platform 3", "source_updated_at": "19:44"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "arrived", "eta": "21:55", "platform": "Platform 3", "source_updated_at": "21:55"})
		}
	}))
	defer midSrv.Close()

	prevLoop := monitors.AllowTestLoopbackForVerification
	monitors.AllowTestLoopbackForVerification = true
	defer func() { monitors.AllowTestLoopbackForVerification = prevLoop }()

	_, err = monitors.Add(env.vaultDir, monitors.Monitor{
		ID:               "express-1a23",
		Title:            "Express Service 1A23",
		Scope:            "travel",
		Kind:             monitors.KindHTTPJSON,
		IntervalSeconds:  60,
		ExpiresAt:        now.Add(6 * time.Hour).UTC().Format(time.RFC3339),
		TerminalStatuses: []string{"arrived"},
		Sources: []monitors.SourceSpec{
			{ID: "dest_board", URL: destSrv.URL},
			{ID: "mid_board", URL: midSrv.URL},
		},
		Delta: monitors.DeltaPolicy{MinETADeltaMinutes: 10},
	}, monitors.AddOptions{AllowTestLoopback: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}

	// Poll 1: seeds baseline silently.
	rep1, _ := monitors.RunDue(context.Background(), env.vaultDir, monitors.RunOptions{Now: now, AllowTestLoopback: true})
	if rep1.Alerted != 0 {
		t.Fatalf("expected silent baseline seed, got %+v", rep1)
	}
	// Poll 2: disruption -> mid_board 19:44 supersedes dest_board 19:30.
	phase.Store(2)
	rep2, _ := monitors.RunDue(context.Background(), env.vaultDir, monitors.RunOptions{Now: now.Add(2 * time.Minute), AllowTestLoopback: true})
	if rep2.Alerted != 1 || rep2.Results[0].Snapshot.ETA != "21:52" {
		t.Fatalf("expected freshness_wins ETA 21:52 alert, got %+v", rep2)
	}

	// Deliver interrupt -> commits baseline to 21:52!
	del, err := outbox.DispatchPendingInterrupts(env.vaultDir, now.Add(3*time.Minute), func(it outbox.OutboxItem, card string) error {
		if !strings.Contains(card, "21:52") || !strings.Contains(card, "supersedes dest_board (19:30)") {
			t.Fatalf("expected freshness provenance in delivered card, got:\n%s", card)
		}
		return nil
	})
	if err != nil || len(del) != 1 {
		t.Fatalf("expected 1 delivered alert, got len=%d err=%v", len(del), err)
	}

	// 4. Living Space hq_builtin "monitors" refreshes live rows in 0 LLM tokens!
	spaceDoc := living.SpaceDoc{
		Slug:  "trip-live-board",
		Title: living.Text("Live Trip Board"),
		DataSources: []living.DataSourceSpec{
			{ID: "ds-mon", Kind: "hq_builtin", Target: "monitors"},
		},
		Blocks: []living.BlockSpec{
			{ID: "blk-mon", Type: living.BlockComparisonTable, Title: living.Text("Live Monitors"), DataSourceID: "ds-mon"},
		},
	}
	if _, err := living.Save(env.vaultDir, spaceDoc, now); err != nil {
		t.Fatal(err)
	}
	refreshed, err := living.RefreshDataSources(context.Background(), env.vaultDir, "trip-live-board", now.Add(4*time.Minute))
	if err != nil || len(refreshed.Blocks[0].Rows) != 1 {
		t.Fatalf("expected Living Space monitors builtin to refresh 1 row, got err=%v rows=%+v", err, refreshed.Blocks[0].Rows)
	}
	if refreshed.Blocks[0].Rows[0].Cells[2].Resolve("en", "") != "21:52" {
		t.Fatalf("expected live ETA 21:52 in Living Space table, got %+v", refreshed.Blocks[0].Rows[0])
	}
}

// CUJ-52: Mode B Verify-Before-Interrupt Connector Corroboration & Late-Arrival Auto-Reconciliation (RFC-0031).
func TestCUJ52_VerifyBeforeInterruptCorroborationAndLateReconcile(t *testing.T) {
	env := setupHQEnv(t)
	now := time.Date(2026, 11, 26, 15, 1, 0, 0, time.UTC)

	// 1. Fresh rideshare payment-failure alert auto-infers Mode B CorroborationSpec + 3m hold.
	added, _, err := outbox.Add(env.vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        outbox.TierInterrupt,
		Connector:   "gmail",
		Account:     "primary",
		ThreadKey:   "th-fail-52",
		Title:       "RideShare payment failed (USD 12.53 via Apple Pay) — action required",
		Summary:     "Unfinished payment USD 12.53 at 11:10.",
		Tainted:     true,
	}, now)
	if err != nil || added.Corroboration == nil || added.Corroboration.Mode != outbox.VerifyModeConnectorCorroborate {
		t.Fatalf("expected auto-inferred Mode B corroboration, got err=%v item=%+v", err, added)
	}

	// Mock connector search finding a settled USD 12.53 receipt after the failure -> downgrades to silent_ledger (0 wakeups!).
	prevSearcher := outbox.RegisteredConnectorCorroborationSearcher
	defer func() { outbox.RegisteredConnectorCorroborationSearcher = prevSearcher }()
	outbox.RegisteredConnectorCorroborationSearcher = func(_ context.Context, _, _, _, _ string, _ int) ([]outbox.CorroborationSearchCandidate, error) {
		return []outbox.CorroborationSearchCandidate{
			{
				ItemID:    "msg-paid-52",
				ThreadKey: "th-paid-52",
				Sender:    "receipts@example.com",
				Subject:   "RideShare receipt USD 12.53 paid",
				Timestamp: now.Add(2 * time.Minute),
			},
		}, nil
	}

	delivered, err := outbox.DispatchPendingInterrupts(env.vaultDir, now.Add(4*time.Minute), func(it outbox.OutboxItem, _ string) error {
		t.Fatalf("resolved payment failure should NOT wake user!")
		return nil
	})
	if err != nil || len(delivered) != 0 {
		t.Fatalf("expected 0 delivered after receipt corroboration, got len=%d err=%v", len(delivered), err)
	}

	// 2. Unresolved failure delivers cleanly, and a late-arriving receipt 20m later auto-reconciles it!
	outbox.RegisteredConnectorCorroborationSearcher = func(_ context.Context, _, _, _, _ string, _ int) ([]outbox.CorroborationSearchCandidate, error) {
		return nil, nil
	}
	fail2, _, err := outbox.Add(env.vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        outbox.TierInterrupt,
		Connector:   "gmail",
		Account:     "primary",
		ThreadKey:   "th-fail-52b",
		Title:       "CI pipeline failed on build-42",
		Summary:     "Build #42 failed unit checks.",
		EntityKey:   "repo:build-42",
		State:       "failing",
		Tainted:     true,
		Corroboration: &outbox.CorroborationSpec{
			Mode:           outbox.VerifyModeConnectorCorroborate,
			Connector:      "gmail",
			Account:        "primary",
			EntityTokens:   []string{"build-42"},
			AfterTimestamp: now.Add(-10 * time.Minute).UTC().Format(time.RFC3339),
			HoldWindow:     "3m",
		},
	}, now.Add(10*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	del2, err := outbox.DispatchPendingInterrupts(env.vaultDir, now.Add(10*time.Minute), func(it outbox.OutboxItem, _ string) error {
		return nil
	})
	if err != nil || len(del2) != 1 {
		t.Fatalf("expected unresolved CI failure to deliver, got len=%d err=%v", len(del2), err)
	}

	// Late green build arrives -> auto-reconciles delivered CI failure!
	_, _, err = outbox.Add(env.vaultDir, outbox.OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        outbox.TierSilentLedger,
		Connector:   "gmail",
		Account:     "primary",
		ThreadKey:   "th-pass-52b",
		Title:       "CI pipeline passed on build-42",
		Summary:     "Build #42 passed cleanly.",
		EntityKey:   "repo:build-42",
		State:       "passing",
		Tainted:     true,
	}, now.Add(25*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	all, _ := outbox.LoadAll(env.vaultDir)
	var foundFail2 *outbox.OutboxItem
	for i := range all {
		if all[i].ID == fail2.ID {
			foundFail2 = &all[i]
			break
		}
	}
	if foundFail2 == nil || foundFail2.Status != outbox.StatusActedHandled || foundFail2.DismissReason != "auto_resolved_by_followup" {
		t.Fatalf("expected late green build to auto-reconcile %s, got %+v", fail2.ID, foundFail2)
	}
}

// CUJ-53: Zero-Infra Family Intake (`hq goals update-leg`, `hq space note`), ICS Monitor & RSI v2 Synergy (RFC-0031).
func TestCUJ53_ZeroInfraFamilyIntakeICSAndRSISynergy(t *testing.T) {
	env := setupHQEnv(t)
	now := time.Now().UTC()

	// 1. Create trip Goal + checklist leg + linked Living Space, then update leg & append note via 1-step owner-forward CLIs.
	mustRunV3(t, env, "goals", "add", "--slug=family-trip", "--title=Family Trip", "--scope=personal",
		"--window-start=2026-11-22", "--window-end=2026-12-01", "--tz=Europe/London", "--blocks-availability")
	mustRunV3(t, env, "goals", "checklist", "add", "--goal=family-trip", "--id=leg-rail", "--title=Return Express Rail", "--status=open")
	mustRunV3(t, env, "space", "create", "--slug=family-trip", "--title=Family Trip Guide", "--goal=family-trip")

	outLeg := mustRunV3(t, env, "goals", "update-leg", "family-trip", "leg-rail",
		"--status=confirmed", "--window-start=2026-11-27T16:30:00Z", "--external-ref=1A23", "--note=Switched to 16:30 service")
	if !strings.Contains(outLeg, "status=confirmed") || !strings.Contains(outLeg, "Switched to 16:30 service") {
		t.Fatalf("unexpected update-leg output:\n%s", outLeg)
	}
	outNote := mustRunV3(t, env, "space", "note", "family-trip", "--title=Partner Rebooking", "--tone=warn", "--text=Boarded 16:30 1A23 Coach B")
	if !strings.Contains(outNote, "Appended note to Living Space") {
		t.Fatalf("unexpected space note output:\n%s", outNote)
	}
	doc, err := living.Load(env.vaultDir, "family-trip")
	if err != nil {
		t.Fatal(err)
	}
	foundNote := false
	for _, b := range doc.Blocks {
		if b.ID == "owner-notes" && len(b.Notes) > 0 && strings.Contains(b.Notes[0].Body.Resolve("en", ""), "Coach B") {
			foundNote = true
		}
	}
	if !foundNote {
		t.Fatalf("expected owner-notes block containing forwarded partner update, got %+v", doc.Blocks)
	}

	// 2. RSI v2 Synergy: ListAdvisories emits proactive_tuning for noisy monitor/inbox-triage AND hq monitor hint for repetitive status checks!
	obsDir := filepath.Join(env.vaultDir, "memory", "rsi")
	_ = os.MkdirAll(obsDir, 0o700)
	obsLines := []rsi.FrictionEvent{
		{
			ID:              "obs-noisy-mon",
			Fingerprint:     "abcdef123456",
			Category:        rsi.FrictionProactiveNoise,
			SkillOrPkg:      "monitor",
			ErrorExcerpt:    "interrupt_noisy: monitor alerts dismissed 60%",
			OccurrenceCount: 5,
			ConversationIDs: []string{"c1", "c2", "c3"},
			ImpactScore:     500,
			Status:          "open",
			FirstSeenAt:     now.Format(time.RFC3339),
			LastSeenAt:      now.Format(time.RFC3339),
		},
		{
			ID:              "obs-poll-loop",
			Fingerprint:     "fedcba654321",
			Category:        rsi.FrictionWorkflowBloat,
			SkillOrPkg:      "travel-check",
			TargetSubstrate: "compile_script_or_route",
			CommandPattern:  "poll live rail board status",
			ErrorExcerpt:    "repetitive manual status check across 3 convs",
			OccurrenceCount: 3,
			ConversationIDs: []string{"c1", "c2", "c3"},
			ImpactScore:     800,
			Status:          "open",
			FirstSeenAt:     now.Format(time.RFC3339),
			LastSeenAt:      now.Format(time.RFC3339),
		},
	}
	var raw strings.Builder
	for _, ob := range obsLines {
		b, _ := json.Marshal(ob)
		raw.Write(b)
		raw.WriteByte('\n')
	}
	if err := os.WriteFile(filepath.Join(obsDir, "observations.jsonl"), []byte(raw.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	advs := rsi.ListAdvisories("", env.vaultDir)
	gotTune, gotMonitorHint := false, false
	for _, a := range advs {
		if a.Kind == "proactive_tuning" && a.SkillOrPkg == "monitor" {
			gotTune = true
		}
		if a.Kind == "compile_script_or_route" && strings.Contains(a.SpawnPrompt, "hq monitor add") {
			gotMonitorHint = true
		}
	}
	if !gotTune || !gotMonitorHint {
		t.Fatalf("expected both proactive_tuning and hq monitor compile hint advisories, got %+v", advs)
	}
}
