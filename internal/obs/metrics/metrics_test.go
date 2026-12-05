package metrics

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSpanCounterGaugeFlushAndAggregate(t *testing.T) {
	vaultDir := t.TempDir()

	// Emit timers with sub-phases and non-PII attributes (plus verify PII-like attrs are stripped).
	for i, ms := range []float64{10, 20, 30, 40, 100} {
		sp := Begin(vaultDir, "hook.stop",
			Attr("role", "task"),
			Attr("email_leak", "user@example.com"),
			Attr("path_leak", "/tmp/secret/file"),
		)
		sp.Mark("handler_ms", ms*0.3)
		sp.Mark("console_sync_ms", ms*0.7)
		sp.End(nil)
		// Also emit direct Observe for deterministic percentile test.
		Observe(vaultDir, "cli.status", ms, i < 4, Attr("cmd", "status"))
	}
	Count(vaultDir, "obs.summary_cache", 8, Attr("result", "hit"))
	Count(vaultDir, "obs.summary_cache", 2, Attr("result", "miss"))
	Gauge(vaultDir, "obs.index.bytes", 4200000, "bytes")

	FlushVault(vaultDir)

	now := time.Now().UTC()
	dayFile := DailyFilePath(vaultDir, now)
	if _, err := os.Stat(dayFile); err != nil {
		t.Fatalf("expected daily metrics file %s: %v", dayFile, err)
	}

	recs := ReadRecords(vaultDir, now.Add(-1*time.Hour), now)
	if len(recs) != 13 {
		t.Fatalf("expected 13 records, got %d", len(recs))
	}
	for _, r := range recs {
		if _, bad := r.Attrs["email_leak"]; bad {
			t.Fatalf("expected email-like attribute to be stripped: %+v", r.Attrs)
		}
		if _, bad := r.Attrs["path_leak"]; bad {
			t.Fatalf("expected path-like attribute to be stripped: %+v", r.Attrs)
		}
	}

	rep := Aggregate(recs, QueryOptions{
		Since:        now.Add(-1 * time.Hour),
		SlowestLimit: 3,
		SLORules:     DefaultSLORules(),
	})
	if rep.TotalRecords != 13 {
		t.Fatalf("expected TotalRecords=13, got %d", rep.TotalRecords)
	}

	var statusSum *MetricSummary
	var cacheSum *MetricSummary
	for i := range rep.Metrics {
		switch rep.Metrics[i].Name {
		case "cli.status":
			statusSum = &rep.Metrics[i]
		case "obs.summary_cache":
			cacheSum = &rep.Metrics[i]
		}
	}
	if statusSum == nil {
		t.Fatalf("missing cli.status summary")
	}
	if statusSum.P50 != 30 || statusSum.Max != 100 || statusSum.OKCount != 4 || statusSum.ErrorCount != 1 {
		t.Fatalf("unexpected cli.status stats: %+v", *statusSum)
	}
	if cacheSum == nil || cacheSum.Sum != 10 || cacheSum.ByAttr["result=hit"] != 8 {
		t.Fatalf("unexpected cache summary: %+v", cacheSum)
	}

	sloByID := make(map[string]SLOResult)
	for _, s := range rep.SLOs {
		sloByID[s.ID] = s
	}
	if sloByID["cli-status-p95"].Status != "WARN" {
		t.Fatalf("expected cli-status-p95 WARN (p95=88 > 50), got %+v", sloByID["cli-status-p95"])
	}
	// obs.summary_cache has 2 counter records (< MinSamples 5), so NO_DATA; test with explicit MinSamples=2:
	customSLOs := EvaluateSLOs(rep.Metrics, []SLORule{
		{ID: "cache-hit", Label: "Cache Hit", Metric: "obs.summary_cache", Kind: KindCounter, Stat: "ratio_min", Threshold: 80, Unit: "%", AttrKey: "result", AttrValue: "hit", MinSamples: 2},
	})
	if len(customSLOs) != 1 || customSLOs[0].Status != "PASS" || customSLOs[0].Observed != 80 {
		t.Fatalf("expected cache-hit PASS at 80%%, got %+v", customSLOs)
	}
}

func TestPruneOldFilesAndDaemonRing(t *testing.T) {
	vaultDir := t.TempDir()
	dir := MetricsDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	oldFile := filepath.Join(dir, "2026-11-10.jsonl")
	recentFile := filepath.Join(dir, "2026-12-04.jsonl")
	_ = os.WriteFile(oldFile, []byte("{}\n"), 0o600)
	_ = os.WriteFile(recentFile, []byte("{}\n"), 0o600)

	removed := PruneOldFiles(vaultDir, 14, now)
	if removed != 1 {
		t.Fatalf("expected 1 pruned file, got %d", removed)
	}
	if _, err := os.Stat(oldFile); !os.IsNotExist(err) {
		t.Fatalf("expected old file removed")
	}
	if _, err := os.Stat(recentFile); err != nil {
		t.Fatalf("expected recent file kept: %v", err)
	}

	stop := EnableDaemonMode(vaultDir, 50*time.Millisecond)
	defer stop()
	Observe(vaultDir, "daemon.fast_tick", 12.5, true)
	ringRecs, ok := ReadDaemonRing(vaultDir, time.Now().UTC().Add(-1*time.Minute))
	if !ok || len(ringRecs) != 1 || ringRecs[0].Name != "daemon.fast_tick" {
		t.Fatalf("expected daemon ring snapshot with 1 record, got ok=%v recs=%+v", ok, ringRecs)
	}
}

func TestDisabledViaEnv(t *testing.T) {
	t.Setenv("HQ_TELEMETRY", "0")
	vaultDir := t.TempDir()
	Observe(vaultDir, "cli.status", 5.0, true)
	FlushVault(vaultDir)
	if recs := ReadRecords(vaultDir, time.Time{}, time.Now()); len(recs) != 0 {
		t.Fatalf("expected 0 records when disabled, got %d", len(recs))
	}
}
