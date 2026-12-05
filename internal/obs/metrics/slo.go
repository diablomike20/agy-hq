package metrics

import "fmt"

// SLORule declares a generic metric threshold (latency p95 budget or counter ratio minimum).
type SLORule struct {
	ID         string  `json:"id"`
	Label      string  `json:"label"`
	Metric     string  `json:"metric"`
	Kind       Kind    `json:"kind"`
	Stat       string  `json:"stat"` // "p95_max" | "ratio_min"
	Threshold  float64 `json:"threshold"`
	Unit       string  `json:"unit"`
	AttrKey    string  `json:"attrKey,omitempty"`
	AttrValue  string  `json:"attrValue,omitempty"`
	MinSamples int     `json:"minSamples,omitempty"`
}

// SLOResult captures the evaluated status of one SLORule.
type SLOResult struct {
	ID        string  `json:"id"`
	Label     string  `json:"label"`
	Metric    string  `json:"metric"`
	Status    string  `json:"status"` // "PASS" | "WARN" | "NO_DATA"
	Observed  float64 `json:"observed"`
	Threshold float64 `json:"threshold"`
	Unit      string  `json:"unit"`
	Samples   int     `json:"samples"`
	Detail    string  `json:"detail"`
}

// DefaultSLORules returns the baseline harness latency & cache-efficiency SLOs from RFC-0033.
func DefaultSLORules() []SLORule {
	return []SLORule{
		{ID: "hook-pre-tool-p95", Label: "PreToolUse p95", Metric: "hook.pre_tool", Kind: KindTimer, Stat: "p95_max", Threshold: 50, Unit: "ms", MinSamples: 5},
		{ID: "hook-session-start-p95", Label: "SessionStart p95", Metric: "hook.session_start", Kind: KindTimer, Stat: "p95_max", Threshold: 150, Unit: "ms", MinSamples: 5},
		{ID: "hook-stop-p95", Label: "Stop Hook p95", Metric: "hook.stop", Kind: KindTimer, Stat: "p95_max", Threshold: 150, Unit: "ms", MinSamples: 5},
		{ID: "console-sync-p95", Label: "Console Sync p95", Metric: "console.sync", Kind: KindTimer, Stat: "p95_max", Threshold: 100, Unit: "ms", MinSamples: 5},
		{ID: "cli-status-p95", Label: "hq status p95", Metric: "cli.status", Kind: KindTimer, Stat: "p95_max", Threshold: 50, Unit: "ms", MinSamples: 5},
		{ID: "daemon-fast-tick-p95", Label: "Daemon Fast Tick p95", Metric: "daemon.fast_tick", Kind: KindTimer, Stat: "p95_max", Threshold: 500, Unit: "ms", MinSamples: 5},
		{ID: "obs-cache-hit-rate", Label: "Obs Summary Cache Hit %", Metric: "obs.summary_cache", Kind: KindCounter, Stat: "ratio_min", Threshold: 80, Unit: "%", AttrKey: "result", AttrValue: "hit", MinSamples: 5},
	}
}

// EvaluateSLOs evaluates rules against aggregated MetricSummary rows.
func EvaluateSLOs(summaries []MetricSummary, rules []SLORule) []SLOResult {
	byKey := make(map[string]MetricSummary, len(summaries))
	for _, s := range summaries {
		byKey[string(s.Kind)+"|"+s.Name] = s
	}
	out := make([]SLOResult, 0, len(rules))
	for _, r := range rules {
		res := SLOResult{
			ID:        r.ID,
			Label:     r.Label,
			Metric:    r.Metric,
			Status:    "NO_DATA",
			Threshold: r.Threshold,
			Unit:      r.Unit,
		}
		ms, ok := byKey[string(r.Kind)+"|"+r.Metric]
		minN := r.MinSamples
		if minN <= 0 {
			minN = 1
		}
		if !ok || ms.Count < minN {
			res.Samples = ms.Count
			res.Detail = fmt.Sprintf("insufficient samples (%d < %d)", ms.Count, minN)
			out = append(out, res)
			continue
		}
		res.Samples = ms.Count
		switch r.Stat {
		case "p95_max":
			res.Observed = ms.P95
			if ms.P95 <= r.Threshold {
				res.Status = "PASS"
			} else {
				res.Status = "WARN"
			}
			res.Detail = fmt.Sprintf("p95 %.1f%s (budget <= %.0f%s, p50 %.1f%s, n=%d)", ms.P95, r.Unit, r.Threshold, r.Unit, ms.P50, r.Unit, ms.Count)
		case "ratio_min":
			hitVal := ms.ByAttr[r.AttrKey+"="+r.AttrValue]
			pct := 0.0
			if ms.Sum > 0 {
				pct = round2((hitVal / ms.Sum) * 100.0)
			}
			res.Observed = pct
			if pct >= r.Threshold {
				res.Status = "PASS"
			} else {
				res.Status = "WARN"
			}
			res.Detail = fmt.Sprintf("%.1f%% (target >= %.0f%%, n=%d)", pct, r.Threshold, ms.Count)
		default:
			res.Status = "NO_DATA"
			res.Detail = "unsupported stat " + r.Stat
		}
		out = append(out, res)
	}
	return out
}
