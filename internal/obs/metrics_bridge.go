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
	TurnAnatomy  *TurnAnatomySummary     `json:"turnAnatomy,omitempty"`
}

// TurnLatencyRow summarizes end-to-end per-turn LLM vs. Tool vs. Active latency percentiles,
// sequential LLM round-trips per turn, and time-to-first-LLM completion.
type TurnLatencyRow struct {
	Key           string  `json:"key"`
	Count         int     `json:"count"`
	ActiveP50Ms   float64 `json:"activeP50Ms"`
	ActiveP95Ms   float64 `json:"activeP95Ms"`
	ActiveMaxMs   float64 `json:"activeMaxMs"`
	LLMP50Ms      float64 `json:"llmP50Ms"`
	LLMP95Ms      float64 `json:"llmP95Ms"`
	ToolP50Ms     float64 `json:"toolP50Ms"`
	ToolP95Ms     float64 `json:"toolP95Ms"`
	FirstLLMP50Ms float64 `json:"firstLlmP50Ms,omitempty"`
	FirstLLMP95Ms float64 `json:"firstLlmP95Ms,omitempty"`
	RoundsP50     float64 `json:"roundsP50,omitempty"`
	RoundsMean    float64 `json:"roundsMean,omitempty"`
	LLMSharePct   float64 `json:"llmSharePct,omitempty"`
	ToolSharePct  float64 `json:"toolSharePct,omitempty"`
}

// ToolLatencyRow summarizes aggregate wall time for a single tool name across turns.
type ToolLatencyRow struct {
	Tool    string  `json:"tool"`
	Calls   int     `json:"calls"`
	TotalMs int64   `json:"totalMs"`
	MeanMs  float64 `json:"meanMs"`
	MaxMs   int64   `json:"maxMs"`
}

// TurnAnatomySummary breaks down end-to-end user-perceived turn latency by role, model,
// context window size, prefix-cache warmth, and top wall-time tools.
type TurnAnatomySummary struct {
	Overall   TurnLatencyRow   `json:"overall"`
	ByKind    []TurnLatencyRow `json:"byKind,omitempty"`
	ByModel   []TurnLatencyRow `json:"byModel,omitempty"`
	ByContext []TurnLatencyRow `json:"byContext,omitempty"`
	ByCache   []TurnLatencyRow `json:"byCache,omitempty"`
	TopTools  []ToolLatencyRow `json:"topTools,omitempty"`
}

// LatencyReport is returned by `hq obs latency`, joining harness timer metrics with transcript turn latencies.
type LatencyReport struct {
	GeneratedAt  string              `json:"generatedAt"`
	Since        string              `json:"since"`
	Category     string              `json:"category,omitempty"`
	Harness      metrics.QueryReport `json:"harness"`
	TurnSummary  *TurnLatencyRow     `json:"turnSummary,omitempty"`
	TurnsByModel []TurnLatencyRow    `json:"turnsByModel,omitempty"`
	TurnAnatomy  *TurnAnatomySummary `json:"turnAnatomy,omitempty"`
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
						"init_ms":       float64(t.SessionInitMs),
						"human_wait_ms": float64(t.HumanWaitMs),
						"rounds":        float64(t.PlannerSteps),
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

type turnAnatomyAcc struct {
	active    []float64
	llm       []float64
	tool      []float64
	firstLLM  []float64
	rounds    []float64
	sumActive float64
	sumLLM    float64
	sumTool   float64
	sumRounds float64
}

func (a *turnAnatomyAcc) add(t TurnMetrics) {
	act := float64(t.ActiveLatencyMs)
	llm := float64(t.LLMLatencyMs)
	tol := float64(t.ToolLatencyMs)
	rds := float64(t.PlannerSteps)
	if rds < 1 {
		rds = 1
	}
	a.active = append(a.active, act)
	a.llm = append(a.llm, llm)
	a.tool = append(a.tool, tol)
	a.rounds = append(a.rounds, rds)
	a.sumActive += act
	a.sumLLM += llm
	a.sumTool += tol
	a.sumRounds += rds
	if t.FirstLLMLatencyMs > 0 {
		a.firstLLM = append(a.firstLLM, float64(t.FirstLLMLatencyMs))
	}
}

func (a *turnAnatomyAcc) summarize(key string) TurnLatencyRow {
	sort.Float64s(a.active)
	sort.Float64s(a.llm)
	sort.Float64s(a.tool)
	sort.Float64s(a.rounds)
	sort.Float64s(a.firstLLM)
	n := len(a.active)
	row := TurnLatencyRow{
		Key:         key,
		Count:       n,
		ActiveP50Ms: math.Round(metrics.Percentile(a.active, 50)*10) / 10,
		ActiveP95Ms: math.Round(metrics.Percentile(a.active, 95)*10) / 10,
		ActiveMaxMs: math.Round(metrics.Percentile(a.active, 100)*10) / 10,
		LLMP50Ms:    math.Round(metrics.Percentile(a.llm, 50)*10) / 10,
		LLMP95Ms:    math.Round(metrics.Percentile(a.llm, 95)*10) / 10,
		ToolP50Ms:   math.Round(metrics.Percentile(a.tool, 50)*10) / 10,
		ToolP95Ms:   math.Round(metrics.Percentile(a.tool, 95)*10) / 10,
		RoundsP50:   math.Round(metrics.Percentile(a.rounds, 50)*10) / 10,
	}
	if n > 0 {
		row.RoundsMean = math.Round((a.sumRounds/float64(n))*10) / 10
	}
	if len(a.firstLLM) > 0 {
		row.FirstLLMP50Ms = math.Round(metrics.Percentile(a.firstLLM, 50)*10) / 10
		row.FirstLLMP95Ms = math.Round(metrics.Percentile(a.firstLLM, 95)*10) / 10
	}
	if a.sumActive > 0 {
		row.LLMSharePct = math.Round((a.sumLLM/a.sumActive)*1000) / 10
		row.ToolSharePct = math.Round((a.sumTool/a.sumActive)*1000) / 10
	}
	return row
}

func contextBucketLabel(peakCtx int64) string {
	switch {
	case peakCtx < 50_000:
		return "<50k"
	case peakCtx < 150_000:
		return "50k-150k"
	default:
		return ">=150k"
	}
}

func normalizeAnatomyKind(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "front_desk":
		return "front_desk"
	case "subagent", "nested_subagent":
		return "subagent"
	case "auto":
		return "auto"
	default:
		return "task"
	}
}

// BuildTurnAnatomy computes end-to-end agent turn latency breakdowns by role/kind, model,
// context window bucket, prefix-cache warmth, and top tools by total wall time.
func BuildTurnAnatomy(idx *ObsIndex, cutoff time.Time) *TurnAnatomySummary {
	if idx == nil {
		return nil
	}
	var all turnAnatomyAcc
	byKind := make(map[string]*turnAnatomyAcc)
	byModel := make(map[string]*turnAnatomyAcc)
	byCtx := make(map[string]*turnAnatomyAcc)
	byCache := make(map[string]*turnAnatomyAcc)
	toolAgg := make(map[string]*ToolTimingStat)

	addTo := func(m map[string]*turnAnatomyAcc, key string, t TurnMetrics) {
		acc := m[key]
		if acc == nil {
			acc = &turnAnatomyAcc{}
			m[key] = acc
		}
		acc.add(t)
	}

	for _, cm := range idx.Conversations {
		kind := normalizeAnatomyKind(cm.Kind)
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
			model := t.Model
			if model == "" {
				model = cm.Model
			}
			if model == "" {
				model = "unknown"
			}
			all.add(t)
			addTo(byKind, kind, t)
			addTo(byModel, model, t)

			ctxTok := t.PeakContextTokens
			if ctxTok <= 0 {
				ctxTok = t.InputTokens + t.CacheReadTokens
			}
			if ctxTok > 0 {
				addTo(byCtx, contextBucketLabel(ctxTok), t)
			}
			if ctxTok >= 30_000 {
				chr := t.FirstStepCHR
				if chr == 0 && t.CacheHitRatio > 0 {
					chr = t.CacheHitRatio
				}
				switch {
				case chr < 0.20:
					addTo(byCache, "cold (<20% CHR)", t)
				case chr >= 0.80:
					addTo(byCache, "warm (>=80% CHR)", t)
				default:
					addTo(byCache, "mixed (20-80%)", t)
				}
			}
			for toolName, st := range t.ToolTimings {
				if toolName == "" || st.Count <= 0 {
					continue
				}
				agg := toolAgg[toolName]
				if agg == nil {
					agg = &ToolTimingStat{}
					toolAgg[toolName] = agg
				}
				agg.Count += st.Count
				agg.TotalMs += st.TotalMs
				if st.MaxMs > agg.MaxMs {
					agg.MaxMs = st.MaxMs
				}
			}
		}
	}

	if len(all.active) == 0 {
		return nil
	}

	sortRowsByCount := func(m map[string]*turnAnatomyAcc) []TurnLatencyRow {
		rows := make([]TurnLatencyRow, 0, len(m))
		for k, v := range m {
			rows = append(rows, v.summarize(k))
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].Count != rows[j].Count {
				return rows[i].Count > rows[j].Count
			}
			return rows[i].Key < rows[j].Key
		})
		return rows
	}

	orderFixed := func(m map[string]*turnAnatomyAcc, order []string) []TurnLatencyRow {
		var rows []TurnLatencyRow
		for _, k := range order {
			if v := m[k]; v != nil && len(v.active) > 0 {
				rows = append(rows, v.summarize(k))
			}
		}
		return rows
	}

	toolRows := make([]ToolLatencyRow, 0, len(toolAgg))
	for name, st := range toolAgg {
		mean := 0.0
		if st.Count > 0 {
			mean = math.Round((float64(st.TotalMs)/float64(st.Count))*10) / 10
		}
		toolRows = append(toolRows, ToolLatencyRow{
			Tool:    name,
			Calls:   st.Count,
			TotalMs: st.TotalMs,
			MeanMs:  mean,
			MaxMs:   st.MaxMs,
		})
	}
	sort.Slice(toolRows, func(i, j int) bool {
		if toolRows[i].TotalMs != toolRows[j].TotalMs {
			return toolRows[i].TotalMs > toolRows[j].TotalMs
		}
		if toolRows[i].Calls != toolRows[j].Calls {
			return toolRows[i].Calls > toolRows[j].Calls
		}
		return toolRows[i].Tool < toolRows[j].Tool
	})
	if len(toolRows) > 12 {
		toolRows = toolRows[:12]
	}

	return &TurnAnatomySummary{
		Overall:   all.summarize("all"),
		ByKind:    orderFixed(byKind, []string{"front_desk", "task", "subagent", "auto"}),
		ByModel:   sortRowsByCount(byModel),
		ByContext: orderFixed(byCtx, []string{"<50k", "50k-150k", ">=150k"}),
		ByCache:   orderFixed(byCache, []string{"cold (<20% CHR)", "mixed (20-80%)", "warm (>=80% CHR)"}),
		TopTools:  toolRows,
	}
}

// BuildLatencyReport builds the curated `hq obs latency` scorecard combining harness timers
// and transcript-derived end-to-end turn latencies (LLM vs. Tool, rounds/turn, context/cache, top tools).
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
			if anat := BuildTurnAnatomy(idx, cutoff); anat != nil {
				ov := anat.Overall
				rep.TurnSummary = &ov
				rep.TurnsByModel = anat.ByModel
				rep.TurnAnatomy = anat
			}
		}
	}
	return rep, nil
}
