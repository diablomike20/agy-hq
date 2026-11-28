package outbox

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestModeBCorroborationAutoInferAndDowngradeResolved(t *testing.T) {
	vaultDir := t.TempDir()
	// Legacy migrated config with coalesce_window: "0s" — Mode B smart HoldWindow must still protect fresh failures!
	cfgYAML := `attention:
  mode: balanced
  coalesce_window: "0s"
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 11, 26, 15, 1, 0, 0, time.UTC)

	// 1. Fresh payment-failure interrupt -> Go auto-infers CorroborationSpec AND applies 3m smart HoldWindow.
	added, _, err := Add(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        TierInterrupt,
		Connector:   "gmail",
		Account:     "primary",
		ThreadKey:   "th-fail-1",
		Title:       "Uber payment failed (USD 12.53 via Apple Pay) — action required",
		Summary:     "Your trip (USD 12.53) had an unfinished payment.",
		IncidentKey: "uber-payment-failed-1",
		Tainted:     true,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if added.Corroboration == nil || added.Corroboration.Mode != VerifyModeConnectorCorroborate {
		t.Fatalf("expected Go auto-inferred Mode B CorroborationSpec, got %+v", added.Corroboration)
	}
	if added.AvailableForDispatchAt == "" {
		t.Fatalf("expected smart 3m HoldWindow even when coalesce_window=0s")
	}

	// Mock connector searcher returning a settled receipt for USD 12.53 after the failure!
	prevSearcher := RegisteredConnectorCorroborationSearcher
	defer func() { RegisteredConnectorCorroborationSearcher = prevSearcher }()
	RegisteredConnectorCorroborationSearcher = func(_ context.Context, _, _, _, _ string, _ int) ([]CorroborationSearchCandidate, error) {
		return []CorroborationSearchCandidate{
			{
				ItemID:    "msg-receipt-2",
				ThreadKey: "th-receipt-2",
				Sender:    "receipts@example.com",
				Subject:   "Your Thursday trip with Uber — receipt USD 12.53 paid",
				Timestamp: now.Add(2 * time.Minute),
			},
		}, nil
	}

	// Dispatch before 3m hold expires -> held cleanly.
	early, err := DispatchPendingInterrupts(vaultDir, now.Add(1*time.Minute), func(it OutboxItem, _ string) error {
		t.Fatalf("should be held inside 3m corroboration hold window")
		return nil
	})
	if err != nil || len(early) != 0 {
		t.Fatalf("expected 0 delivered inside hold window, got len=%d err=%v", len(early), err)
	}

	// Dispatch after 3m hold expires -> Mode B corroboration finds receipt and downgrades to silent_ledger (0 wakeups!).
	after, err := DispatchPendingInterrupts(vaultDir, now.Add(4*time.Minute), func(it OutboxItem, _ string) error {
		t.Fatalf("expected resolved false alarm to be downgraded, NOT delivered!")
		return nil
	})
	if err != nil || len(after) != 0 {
		t.Fatalf("expected 0 delivered after corroboration found receipt, got len=%d err=%v", len(after), err)
	}
	all, _ := LoadAll(vaultDir)
	if len(all) != 1 || all[0].Tier != TierSilentLedger || all[0].DowngradedBy != "corroborated_resolved" {
		t.Fatalf("expected downgraded silent_ledger/corroborated_resolved, got %+v", all)
	}
}

func TestModeBFailOpenAndLateArrivalAutoReconcile(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 26, 15, 1, 0, 0, time.UTC)

	// Stale failure (4 hours old) -> 0s extra hold, corroborates immediately; connector errors -> fails OPEN with caveat!
	staleAfter := now.Add(-4 * time.Hour).UTC().Format(time.RFC3339)
	added, _, err := Add(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        TierInterrupt,
		Connector:   "gmail",
		Account:     "primary",
		ThreadKey:   "th-fail-stale",
		Title:       "Uber payment failed (USD 12.53)",
		Summary:     "Unfinished payment at 11:10.",
		Tainted:     true,
		Corroboration: &CorroborationSpec{
			Mode:           VerifyModeConnectorCorroborate,
			Connector:      "gmail",
			Account:        "primary",
			EntityTokens:   []string{"uber", "12.53"},
			AfterTimestamp: staleAfter,
			HoldWindow:     "3m",
		},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if added.AvailableForDispatchAt != "" {
		t.Fatalf("expected stale 4h-old alert to have 0 extra hold delay, got %q", added.AvailableForDispatchAt)
	}

	prevSearcher := RegisteredConnectorCorroborationSearcher
	defer func() { RegisteredConnectorCorroborationSearcher = prevSearcher }()
	RegisteredConnectorCorroborationSearcher = func(_ context.Context, _, _, _, _ string, _ int) ([]CorroborationSearchCandidate, error) {
		return nil, errors.New("offline")
	}

	var gotCard string
	del, err := DispatchPendingInterrupts(vaultDir, now, func(it OutboxItem, card string) error {
		gotCard = card
		return nil
	})
	if err != nil || len(del) != 1 {
		t.Fatalf("expected fail-open delivery when connector errors, got len=%d err=%v", len(del), err)
	}
	if !strings.Contains(gotCard, "Corroboration skipped") {
		t.Fatalf("expected provenance caveat in fail-open card, got:\n%s", gotCard)
	}

	// 21 minutes later, the settled receipt arrives as silent_ledger -> MUST auto-reconcile the delivered interrupt!
	_, _, err = Add(vaultDir, OutboxItem{
		SourceSkill: "inbox-triage",
		Scope:       "general",
		Tier:        TierSilentLedger,
		Connector:   "gmail",
		Account:     "primary",
		ThreadKey:   "th-receipt-late",
		Title:       "Uber ride receipt (USD 12.53)",
		Summary:     "Paid receipt for Thursday trip (USD 12.53).",
		Tainted:     true,
	}, now.Add(21*time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	all, _ := LoadAll(vaultDir)
	if len(all) != 2 {
		t.Fatalf("expected 2 outbox items, got %d", len(all))
	}
	if all[0].Status != StatusActedHandled || all[0].DismissReason != "auto_resolved_by_followup" || all[0].ReconciledByID != all[1].ID {
		t.Fatalf("expected prior delivered interrupt auto-reconciled by late receipt, got %+v", all[0])
	}
}
