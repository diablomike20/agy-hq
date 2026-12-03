package outbox

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSilentDeliveryCeilingAndPerRunCoalescing(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	now := time.Date(2026, 12, 3, 7, 30, 0, 0, time.UTC)

	// 1. Non-critical interrupt from silent_ledger worker -> clamped to silent_ledger.
	nonCrit := OutboxItem{
		SourceSkill: "sleep-consolidate",
		Scope:       "memory",
		Tier:        TierInterrupt,
		Title:       "Nightly summary",
		Summary:     "Consolidated 4 sessions",
	}
	if clamped := ApplySilentDeliveryCeiling(&nonCrit, TierSilentLedger, "evt-dream-1"); !clamped {
		t.Fatalf("expected non-critical interrupt to be clamped")
	}
	stored, _, err := Add(vaultDir, nonCrit, now)
	if err != nil {
		t.Fatalf("Add nonCrit: %v", err)
	}
	if stored.Tier != TierSilentLedger || stored.DowngradedBy != SilentDeliveryCeilingReason || stored.IncidentKey != "evt-dream-1" {
		t.Fatalf("unexpected nonCrit stored item: %+v", stored)
	}

	// 2. Critical interrupt from silent_ledger worker -> clamped to brief_rollup (never interrupt).
	crit1 := OutboxItem{
		SourceSkill: "sleep-consolidate",
		Scope:       "memory",
		Tier:        TierInterrupt,
		Critical:    true,
		Title:       "Pre-stage failed",
		Summary:     "packet unavailable",
	}
	if clamped := ApplySilentDeliveryCeiling(&crit1, TierSilentLedger, "evt-dream-2"); !clamped {
		t.Fatalf("expected critical interrupt to be clamped to brief_rollup")
	}
	storedCrit1, _, err := Add(vaultDir, crit1, now)
	if err != nil {
		t.Fatalf("Add crit1: %v", err)
	}
	if storedCrit1.Tier != TierBriefRollup || storedCrit1.DowngradedBy != SilentDeliveryCeilingReason || storedCrit1.IncidentKey != "evt-dream-2" {
		t.Fatalf("unexpected storedCrit1: %+v", storedCrit1)
	}

	// 3. Second critical note from same run (same eventID -> same IncidentKey) coalesces into storedCrit1.
	crit2 := OutboxItem{
		SourceSkill: "sleep-consolidate",
		Scope:       "memory",
		Tier:        TierInterrupt,
		Critical:    true,
		Title:       "Verification skipped",
		Summary:     "ran journal-only mode",
	}
	ApplySilentDeliveryCeiling(&crit2, TierSilentLedger, "evt-dream-2")
	storedCrit2, cooled, err := Add(vaultDir, crit2, now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("Add crit2: %v", err)
	}
	if !cooled || storedCrit2.ID != storedCrit1.ID || storedCrit2.CoalescedCount != 1 {
		t.Fatalf("expected second brief_rollup from same event to coalesce into %s, got cooled=%v item=%+v", storedCrit1.ID, cooled, storedCrit2)
	}

	// Verify only 1 pending brief_rollup item exists for evt-dream-2.
	pendingBrief, err := List(vaultDir, TierBriefRollup, StatusPending, now.Add(3*time.Minute))
	if err != nil || len(pendingBrief) != 1 {
		t.Fatalf("expected 1 coalesced brief_rollup item, err=%v len=%d", err, len(pendingBrief))
	}
}
