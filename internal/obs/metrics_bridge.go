package obs

import (
	"math"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/transcript"
)

// RuntimeMetricsSummary is the compact 24h runtime observability & SLO digest embedded in
// obs.DashboardSummary (powering `hq doctor`, `hq_console.md`, and Console Ops tab in 0 extra scans).
type RuntimeMetricsSummary struct {
	Window       string                  `json:"window"`
	TotalRecords int                     `json:"totalRecords"`
	CacheHitPct  float64                 `json:"cacheHitPct,omitempty"`
	CacheSamples int                     `json:"cacheSamples,omitempty"`
	WarnCount    int                     `json:"warnCount,omitempty"`
	SLOs         []metrics.SLOResult     `json:"slos,omitempty"`
	KeyTimers    []metrics.MetricSummary `json:"keyTimers,omitempty"`
	Counters     []metrics.MetricSummary `json:"counters,omitempty"`
	Slowest      []metrics.SlowSample    `json:"slowest,omitempty"`
}

// TurnLatencyRow summarizes per-turn LLM vs. Tool vs. Active latency percentiles.
type TurnLatencyRow struct {
	Key         string  `json:"key"`
	Count       int     `json:"count"`
	ActiveP50Ms float64 `json:"activeP50Ms"`
	ActiveP95Ms float64 `json:"activeP95Ms"`
	ActiveMaxMs float64 `json:"activeMaxMs"`
	LLMP50Ms    float64 `json:"llmP50Ms"`
	LLMP95Ms    float64 `json:"llmP95Ms"`
	ToolP50Ms   float64 `json:"toolP50Ms"`
	ToolP95Ms   float64 `json:"toolP95Ms"`
}

// LatencyReport is returned by `hq obs latency`, joining harness timer metrics with transcript turn latencies.
type LatencyReport struct {
	GeneratedAt  string              `json:"generatedAt"`
	Since        string              `json:"since"`
	Category     string              `json:"category,omitempty"`
	Harness      metrics.QueryReport `json:"harness"`
	TurnSummary  *TurnLatencyRow     `json:"turnSummary,omitempty"`
	TurnsByModel []TurnLatencyRow    `json:"turnsByModel,omitempty"`
}

type runtimeMetricsMemo struct {
	stamp   string
	builtAt time.Time
	summary *RuntimeMetricsSummary
}

var (
	runtimeMetricsMu  sync.Mutex
	runtimeMetricsByV = make(map[string]runtimeMetricsMemo)
	runtimeMetricsTTL = 30 * time.Second
)

func loadRecentMetricRecords(vaultDir string, since, now time.Time) []metrics.Record {
	return metrics.ReadRecords(vaultDir, since, now)
}

func cloneRuntimeMetricsSummary(src *RuntimeMetricsSummary) *RuntimeMetricsSummary {
	if src == nil {
		return nil
	}
	cp := *src
	return &cp
}

// BuildRuntimeMetricsSummary aggregates the last 24h of pushed harness metrics & SLOs
// for DashboardSummary, `hq doctor`, and the Console Ops tab.
func BuildRuntimeMetricsSummary(vaultDir string, now time.Time) *RuntimeMetricsSummary {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cleanV := filepath.Clean(vaultDir)
	stamp := metrics.DailyFilesStamp(cleanV, now)

	runtimeMetricsMu.Lock()
	if memo, ok := runtimeMetricsByV[cleanV]; ok && memo.summary != nil && memo.stamp == stamp {
		age := now.Sub(memo.builtAt)
		if age >= 0 && age <= runtimeMetricsTTL {
			out := cloneRuntimeMetricsSummary(memo.summary)
			runtimeMetricsMu.Unlock()
			return out
		}
	}
	runtimeMetricsMu.Unlock()

	since := now.Add(-24 * time.Hour)
	recs := loadRecentMetricRecords(cleanV, since, now)
	rep := metrics.Aggregate(recs, metrics.QueryOptions{
		Since:        since,
		SlowestLimit: 5,
		SLORules:     metrics.DefaultSLORules(),
	})

	out := &RuntimeMetricsSummary{
		Window:       "24h",
		TotalRecords: rep.TotalRecords,
		SLOs:         rep.SLOs,
		Slowest:      rep.Slowest,
	}
	for _, s := range rep.SLOs {
		if s.Status == "WARN" {
			out.WarnCount++
		}
	}

	keyTimerOrder := map[string]int{
		"hook.pre_tool":      1,
		"hook.session_start": 2,
		"hook.stop":          3,
		"console.sync":       4,
		"cli.status":         5,
		"obs.index_load":     6,
		"memory.search":      7,
		"spawn.task":         8,
		"spawn.subagent":     9,
		"daemon.fast_tick":   10,
		"daemon.cron_tick":   11,
		"webui.http":         12,
	}
	for _, m := range rep.Metrics {
		switch m.Kind {
		case metrics.KindTimer:
			if _, ok := keyTimerOrder[m.Name]; ok {
				out.KeyTimers = append(out.KeyTimers, m)
			}
		case metrics.KindCounter:
			out.Counters = append(out.Counters, m)
			if m.Name == "obs.summary_cache" && m.Sum > 0 {
				hits := m.ByAttr["result=hit"]
				out.CacheHitPct = math.Round((hits/m.Sum)*1000) / 10
				out.CacheSamples = int(m.Sum)
			}
		}
	}
	sort.Slice(out.KeyTimers, func(i, j int) bool {
		return keyTimerOrder[out.KeyTimers[i].Name] < keyTimerOrder[out.KeyTimers[j].Name]
	})

	runtimeMetricsMu.Lock()
	runtimeMetricsByV[cleanV] = runtimeMetricsMemo{
		stamp:   stamp,
		builtAt: now,
		summary: cloneRuntimeMetricsSummary(out),
	}
	runtimeMetricsMu.Unlock()
	return out
}

// ProjectIndexMetrics projects transcript-indexed turns from ObsIndex into canonical metrics.Record
// values so tokens, cost, context size, and LLM/tool turn latencies share the exact same aggregation
// engine as pushed harness metrics without duplicating storage on disk.
func ProjectIndexMetrics(idx *ObsIndex, since time.Time) []metrics.Record {
	if idx == nil {
		return nil
	}
	hasSince := !since.IsZero()
	sinceUTC := since.UTC()
	var out []metrics.Record
	okTrue := true

	for _, cm := range idx.Conversations {
		convKind := cm.Kind
		if convKind == "" {
			convKind = "task"
		}
		for _, t := range cm.Turns {
			ts := t.EndedAt
			if ts == "" {
				ts = t.StartedAt
			}
			pt := transcript.ParseStepTime(ts)
			if hasSince && (pt.IsZero() || pt.UTC().Before(sinceUTC)) {
				continue
			}
			if !pt.IsZero() {
				ts = pt.UTC().Format(time.RFC3339Nano)
			}
			tModel := t.Model
			if tModel == "" {
				tModel = cm.Model
			}
			tTier := t.ModelTier
			if tTier == "" {
				tTier = cm.Tier
			}
			attrs := map[string]string{
				"model":     tModel,
				"tier":      tTier,
				"conv_kind": convKind,
			}
			if t.UncachedTokens > 0 {
				out = append(out, metrics.Record{
					Timestamp: ts,
					Kind:      metrics.KindCounter,
					Name:      "agent.turn.uncached_tokens",
					Value:     float64(t.UncachedTokens),
					Unit:      "tokens",
					Attrs:     attrs,
				})
			}
			if t.CacheReadTokens > 0 {
				out = append(out, metrics.Record{
					Timestamp: ts,
					Kind:      metrics.KindCounter,
					Name:      "agent.turn.cache_read_tokens",
					Value:     float64(t.CacheReadTokens),
					Unit:      "tokens",
					Attrs:     attrs,
				})
			}
			if t.EstCostUSD > 0 {
				out = append(out, metrics.Record{
					Timestamp: ts,
					Kind:      metrics.KindCounter,
					Name:      "agent.turn.cost_usd",
					Value:     t.EstCostUSD,
					Unit:      "usd",
					Attrs:     attrs,
				})
			}
			if t.ActiveLatencyMs > 0 {
				out = append(out, metrics.Record{
					Timestamp: ts,
					Kind:      metrics.KindTimer,
					Name:      "agent.turn.latency",
					Value:     float64(t.ActiveLatencyMs),
					Unit:      "ms",
					OK:        &okTrue,
					Attrs:     attrs,
					Sub: map[string]float64{
						"llm_ms":        float64(t.LLMLatencyMs),
						"tool_ms":       float64(t.ToolLatencyMs),
						"human_wait_ms": float64(t.HumanWaitMs),
					},
				})
			}
			if t.CurrentContextTokens > 0 {
				out = append(out, metrics.Record{
					Timestamp: ts,
					Kind:      metrics.KindGauge,
					Name:      "agent.context.tokens",
					Value:     float64(t.CurrentContextTokens),
					Unit:      "tokens",
					Attrs:     map[string]string{"conv_kind": convKind},
				})
			}
		}
	}
	return out
}

// BuildMetricsReport queries pushed harness metrics and optionally merges projected transcript metrics
// (`includeTurns=true`) through the single metrics.Aggregate + SLO engine.
func BuildMetricsReport(vaultDir, sinceStr, matchGlob string, kind metrics.Kind, attrFilter map[string]string, includeTurns bool, slowest int, now time.Time) (metrics.QueryReport, error) {
	if now.IsZero() {
		now = time.Now()
	}
	cutoff := ParseSinceCutoff(sinceStr, now)
	recs := loadRecentMetricRecords(vaultDir, cutoff, now)
	if includeTurns {
		if idx, err := LoadOrRefreshIndex(vaultDir); err == nil && idx != nil {
			recs = append(recs, ProjectIndexMetrics(idx, cutoff)...)
		}
	}
	rep := metrics.Aggregate(recs, metrics.QueryOptions{
		Since:        cutoff,
		NameGlob:     matchGlob,
		Kind:         kind,
		AttrFilter:   attrFilter,
		SlowestLimit: slowest,
		SLORules:     metrics.DefaultSLORules(),
	})
	if sinceStr != "" {
		rep.Since = sinceStr
	}
	return rep, nil
}

func computeTurnLatencyRow(key string, activeVals, llmVals, toolVals []float64) TurnLatencyRow {
	sort.Float64s(activeVals)
	sort.Float64s(llmVals)
	sort.Float64s(toolVals)
	return TurnLatencyRow{
		Key:         key,
		Count:       len(activeVals),
		ActiveP50Ms: math.Round(metrics.Percentile(activeVals, 50)*10) / 10,
		ActiveP95Ms: math.Round(metrics.Percentile(activeVals, 95)*10) / 10,
		ActiveMaxMs: math.Round(metrics.Percentile(activeVals, 100)*10) / 10,
		LLMP50Ms:    math.Round(metrics.Percentile(llmVals, 50)*10) / 10,
		LLMP95Ms:    math.Round(metrics.Percentile(llmVals, 95)*10) / 10,
		ToolP50Ms:   math.Round(metrics.Percentile(toolVals, 50)*10) / 10,
		ToolP95Ms:   math.Round(metrics.Percentile(toolVals, 95)*10) / 10,
	}
}

// BuildLatencyReport builds the curated `hq obs latency` scorecard combining harness timers
// and transcript-derived LLM vs. Tool turn latencies.
func BuildLatencyReport(vaultDir, sinceStr, cat string, slowest int, now time.Time) (LatencyReport, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if strings.TrimSpace(sinceStr) == "" {
		sinceStr = "24h"
	}
	if slowest <= 0 {
		slowest = 10
	}
	catNorm := strings.ToLower(strings.TrimSpace(cat))
	cutoff := ParseSinceCutoff(sinceStr, now)

	glob := ""
	includeHarness := catNorm != "turn"
	includeTurns := catNorm == "" || catNorm == "turn"
	if includeHarness && catNorm != "" {
		glob = catNorm + ".*"
	}

	var harnessRep metrics.QueryReport
	if includeHarness {
		recs := loadRecentMetricRecords(vaultDir, cutoff, now)
		var timerSLOs []metrics.SLORule
		for _, r := range metrics.DefaultSLORules() {
			if r.Kind == metrics.KindTimer {
				timerSLOs = append(timerSLOs, r)
			}
		}
		harnessRep = metrics.Aggregate(recs, metrics.QueryOptions{
			Since:        cutoff,
			NameGlob:     glob,
			Kind:         metrics.KindTimer,
			SlowestLimit: slowest,
			SLORules:     timerSLOs,
		})
	}

	rep := LatencyReport{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		Since:       sinceStr,
		Category:    catNorm,
		Harness:     harnessRep,
	}

	if includeTurns {
		if idx, err := LoadOrRefreshIndex(vaultDir); err == nil && idx != nil {
			type acc struct {
				active []float64
				llm    []float64
				tool   []float64
			}
			var all acc
			byModel := make(map[string]*acc)
			for _, cm := range idx.Conversations {
				for _, t := range cm.Turns {
					if t.ActiveLatencyMs <= 0 {
						continue
					}
					if !cutoff.IsZero() {
						ts := t.EndedAt
						if ts == "" {
							ts = t.StartedAt
						}
						pt := transcript.ParseStepTime(ts)
						if pt.IsZero() || pt.Before(cutoff) {
							continue
						}
					}
					m := t.Model
					if m == "" {
						m = cm.Model
					}
					if m == "" {
						m = "unknown"
					}
					a := float64(t.ActiveLatencyMs)
					l := float64(t.LLMLatencyMs)
					tl := float64(t.ToolLatencyMs)
					all.active = append(all.active, a)
					all.llm = append(all.llm, l)
					all.tool = append(all.tool, tl)
					ma := byModel[m]
					if ma == nil {
						ma = &acc{}
						byModel[m] = ma
					}
					ma.active = append(ma.active, a)
					ma.llm = append(ma.llm, l)
					ma.tool = append(ma.tool, tl)
				}
			}
			if len(all.active) > 0 {
				row := computeTurnLatencyRow("all", all.active, all.llm, all.tool)
				rep.TurnSummary = &row
				rows := make([]TurnLatencyRow, 0, len(byModel))
				for k, v := range byModel {
					rows = append(rows, computeTurnLatencyRow(k, v.active, v.llm, v.tool))
				}
				sort.Slice(rows, func(i, j int) bool {
					if rows[i].Count != rows[j].Count {
						return rows[i].Count > rows[j].Count
					}
					return rows[i].Key < rows[j].Key
				})
				rep.TurnsByModel = rows
			}
		}
	}
	return rep, nil
}
