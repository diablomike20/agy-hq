package monitors

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/outbox"
)

func TestSSRFAndAsymmetricHostPolicy(t *testing.T) {
	// Blocked private / loopback / metadata IPs.
	for _, rawIP := range []string{"127.0.0.1", "169.254.169.254", "10.0.0.1", "172.16.0.1", "192.168.1.5", "::1", "fc00::1", "fe80::1"} {
		ip := net.ParseIP(rawIP)
		if !IsDisallowedIP(ip) {
			t.Fatalf("expected %s to be blocked by IsDisallowedIP", rawIP)
		}
	}
	if IsDisallowedIP(net.ParseIP("93.184.216.34")) {
		t.Fatalf("expected public IP 93.184.216.34 to be allowed")
	}

	// URL-level SSRF checks.
	for _, bad := range []string{
		"http://status.example.com/api",
		"https://127.0.0.1:4242/api/state",
		"https://169.254.169.254/latest/meta-data/",
		"https://user:pass@example.com/api",
		"https://localhost/secret",
	} {
		if _, err := ValidatePublicHTTPSURL(bad, false); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected ErrSSRFBlocked for %q, got %v", bad, err)
		}
	}

	// Q3 Asymmetric Host Allowlist:
	// - Empty allowlist: untainted owner-interactive allowed; unattended_auto fail-closed.
	emptyCfg := Config{}
	if err := CheckHostPolicy(emptyCfg, "https://api.github.com/repos/a/b", false, false); err != nil {
		t.Fatalf("expected owner-interactive public HTTPS allowed when allowlist empty, got %v", err)
	}
	if err := CheckHostPolicy(emptyCfg, "https://api.github.com/repos/a/b", true, false); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("expected unattended_auto fail-closed when allowlist empty, got %v", err)
	}
	// - Populated allowlist: enforced strictly for all callers with wildcard support.
	strictCfg := Config{AllowedHosts: []string{"*.statuspage.io", "api.github.com"}}
	if err := CheckHostPolicy(strictCfg, "https://cloud.statuspage.io/api/v2/summary.json", false, false); err != nil {
		t.Fatalf("expected wildcard *.statuspage.io match, got %v", err)
	}
	if err := CheckHostPolicy(strictCfg, "https://evil.example.com/feed.json", false, false); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("expected non-matching host rejected, got %v", err)
	}
}

func TestMultiSourceFreshnessWinsAndCommitBaselineAfterDelivery(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 27, 19, 45, 0, 0, time.UTC)

	// Simulate destination board stuck at stale 19:30 snapshot (ETA 21:24) vs
	// intermediate station board at fresher 19:44 snapshot (ETA 21:52, Platform 3).
	var step atomic.Int32
	step.Store(1)

	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch step.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "on_time", "eta": "21:02", "platform": "Platform 2", "source_updated_at": "19:00",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "delayed", "eta": "21:24", "platform": "Platform 2", "source_updated_at": "19:30",
			})
		}
	}))
	defer destSrv.Close()

	midSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch step.Load() {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "on_time", "eta": "21:02", "platform": "Platform 2", "source_updated_at": "19:00",
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "delayed", "eta": "21:52", "platform": "Platform 3", "source_updated_at": "19:44",
			})
		case 3:
			// Sub-threshold 3m ETA jitter (21:52 -> 21:55): must stay 100% silent!
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "delayed", "eta": "21:55", "platform": "Platform 3", "source_updated_at": "19:50",
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status": "arrived", "eta": "21:59", "platform": "Platform 3", "source_updated_at": "21:59",
			})
		}
	}))
	defer midSrv.Close()

	prevLoopback := AllowTestLoopbackForVerification
	AllowTestLoopbackForVerification = true
	defer func() { AllowTestLoopbackForVerification = prevLoopback }()

	_, err := Add(vaultDir, Monitor{
		ID:               "rail-1a23",
		Title:            "Express Rail 1A23",
		Scope:            "travel",
		Kind:             KindHTTPJSON,
		IntervalSeconds:  60,
		ExpiresAt:        now.Add(6 * time.Hour).UTC().Format(time.RFC3339),
		TerminalStatuses: []string{"arrived"},
		Sources: []SourceSpec{
			{ID: "dest_board", URL: destSrv.URL},
			{ID: "mid_station_board", URL: midSrv.URL},
		},
		Delta: DeltaPolicy{MinETADeltaMinutes: 10},
	}, AddOptions{AllowTestLoopback: true, Now: now})
	if err != nil {
		t.Fatalf("Add monitor failed: %v", err)
	}

	// Poll 1: Normal status seeds baseline silently (0 alerts).
	rep1, err := RunDue(context.Background(), vaultDir, RunOptions{Now: now, AllowTestLoopback: true})
	if err != nil || rep1.Alerted != 0 || len(rep1.Results) != 1 || rep1.Results[0].Status != "seeded" {
		t.Fatalf("expected silent baseline seed, got rep=%+v err=%v", rep1, err)
	}

	// Poll 2: Disruption occurs; mid_station_board (19:44, ETA 21:52) MUST supersede stale dest_board (19:30, ETA 21:24)!
	step.Store(2)
	rep2, err := RunDue(context.Background(), vaultDir, RunOptions{Now: now.Add(2 * time.Minute), AllowTestLoopback: true})
	if err != nil || rep2.Alerted != 1 {
		t.Fatalf("expected 1 alert on material delta, got rep=%+v err=%v", rep2, err)
	}
	if rep2.Results[0].Snapshot.ETA != "21:52" || rep2.Results[0].Snapshot.SourceID != "mid_station_board" {
		t.Fatalf("expected freshness_wins to pick mid_station_board (21:52), got %+v", rep2.Results[0].Snapshot)
	}
	if rep2.Results[0].Snapshot.SupersededNote == "" {
		t.Fatalf("expected SupersededNote on multi-source conflict")
	}

	// Verify baseline has NOT advanced yet before delivery!
	monBeforeDeliver, _, _ := Get(vaultDir, "rail-1a23")
	if monBeforeDeliver.Baseline == nil || monBeforeDeliver.Baseline.ETA != "21:02" {
		t.Fatalf("expected baseline to remain 21:02 until delivery succeeds, got %+v", monBeforeDeliver.Baseline)
	}

	// Phase B deliver -> Mode A live re-verify + post-delivery baseline commit!
	var deliveredCards []string
	delivered, err := outbox.DispatchPendingInterrupts(vaultDir, now.Add(3*time.Minute), func(it outbox.OutboxItem, card string) error {
		deliveredCards = append(deliveredCards, card)
		return nil
	})
	if err != nil || len(delivered) != 1 {
		t.Fatalf("expected 1 delivered interrupt, got len=%d err=%v", len(delivered), err)
	}

	// Baseline MUST now be 21:52!
	monAfterDeliver, _, _ := Get(vaultDir, "rail-1a23")
	if monAfterDeliver.Baseline == nil || monAfterDeliver.Baseline.ETA != "21:52" {
		t.Fatalf("expected baseline committed to 21:52 after delivery, got %+v", monAfterDeliver.Baseline)
	}

	// Poll 3: 3m sub-threshold jitter (21:52 -> 21:55 < 10m) MUST stay 100% silent!
	step.Store(3)
	rep3, err := RunDue(context.Background(), vaultDir, RunOptions{Now: now.Add(5 * time.Minute), AllowTestLoopback: true})
	if err != nil || rep3.Alerted != 0 || rep3.Results[0].Status != "unchanged" {
		t.Fatalf("expected sub-threshold 3m jitter to be unchanged/silent, got rep=%+v err=%v", rep3, err)
	}
}

func TestHTTPTextAndICSFeedAndTransientSelfClear(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 27, 15, 0, 0, 0, time.UTC)

	// 1. Test http_text (HTML stripping + RE2 capture) + Mode A transient blip self-clear!
	var htmlState atomic.Int32
	htmlState.Store(1)
	htmlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if htmlState.Load() == 2 {
			_, _ = w.Write([]byte(`<html><script>evil()</script><body><h1>Service 1A24</h1><p>Status: Delayed · ETA: 21:40 · Platform 4 · Updated 15:05</p></body></html>`))
		} else {
			_, _ = w.Write([]byte(`<html><body><h1>Service 1A24</h1><p>Status: OnTime · ETA: 21:11 · Platform 2 · Updated 15:00</p></body></html>`))
		}
	}))
	defer htmlSrv.Close()

	prevLoopback := AllowTestLoopbackForVerification
	AllowTestLoopbackForVerification = true
	defer func() { AllowTestLoopbackForVerification = prevLoopback }()

	_, err := Add(vaultDir, Monitor{
		ID:              "html-board",
		Title:           "HTML Departure Board",
		Kind:            KindHTTPText,
		IntervalSeconds: 60,
		ExpiresAt:       now.Add(4 * time.Hour).UTC().Format(time.RFC3339),
		Sources: []SourceSpec{{
			ID:            "board",
			URL:           htmlSrv.URL,
			StatusRegex:   `Status:\s*([A-Za-z]+)`,
			ETARegex:      `ETA:\s*([0-9]{2}:[0-9]{2})`,
			LocationRegex: `(Platform\s+[0-9]+)`,
			UpdatedRegex:  `Updated\s+([0-9]{2}:[0-9]{2})`,
		}},
	}, AddOptions{AllowTestLoopback: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}

	// Seed baseline (OnTime).
	_, _ = RunDue(context.Background(), vaultDir, RunOptions{Now: now, AllowTestLoopback: true})
	// Transient blip -> emits pending interrupt.
	htmlState.Store(2)
	repBlip, _ := RunDue(context.Background(), vaultDir, RunOptions{Now: now.Add(2 * time.Minute), AllowTestLoopback: true})
	if repBlip.Alerted != 1 {
		t.Fatalf("expected 1 alert on blip, got %+v", repBlip)
	}
	// Before dispatch runs, source self-clears back to OnTime!
	htmlState.Store(1)
	delivered, err := outbox.DispatchPendingInterrupts(vaultDir, now.Add(3*time.Minute), func(it outbox.OutboxItem, card string) error {
		t.Fatalf("should NOT deliver self-cleared transient blip!")
		return nil
	})
	if err != nil || len(delivered) != 0 {
		t.Fatalf("expected 0 delivered after self-clear, got len=%d err=%v", len(delivered), err)
	}
	items, _ := outbox.LoadAll(vaultDir)
	if len(items) != 1 || items[0].DowngradedBy != "corroboration_cleared" || items[0].Tier != outbox.TierSilentLedger {
		t.Fatalf("expected self-cleared item downgraded to silent_ledger/corroboration_cleared, got %+v", items)
	}

	// 2. Test ics_feed pure-Go VEVENT extraction.
	icsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nSUMMARY:Family Dinner\r\nDTSTART:20261128T183000Z\r\nLOCATION:Soho Bistro\r\nSTATUS:CONFIRMED\r\nLAST-MODIFIED:20261127T150000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"))
	}))
	defer icsSrv.Close()

	snap, err := FetchICSFeed(context.Background(), NewSafeHTTPClient(5*time.Second, true), SourceSpec{
		ID: "family-ics", URL: icsSrv.URL, EventMatch: "Dinner",
	}, true, now)
	if err != nil {
		t.Fatalf("FetchICSFeed failed: %v", err)
	}
	if snap.Status != "confirmed" || snap.Location != "Soho Bistro" || snap.ETA != "2026-11-28T18:30:00Z" {
		t.Fatalf("unexpected ICS snapshot: %+v", snap)
	}
}
