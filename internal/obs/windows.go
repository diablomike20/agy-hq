package obs

import (
	"math"
	"sort"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/routing"
)

const (
	maxWindowModels    = 32
	maxWindowRootTrees = 12
	maxTreeChildren    = 8
)

// HourlyBurnPoint is a 1-hour summary for the 24h hourly trend chart in the Console Tokens tab.
type HourlyBurnPoint struct {
	Hour            string  `json:"hour"`
	Label           string  `json:"label"`
	UncachedTokens  int64   `json:"uncachedTokens"`
	CacheReadTokens int64   `json:"cacheReadTokens"`
	OutputTokens    int64   `json:"outputTokens"`
	GrossTokens     int64   `json:"grossTokens"`
	CacheHitRatio   float64 `json:"cacheHitRatio"`
	EstCostUSD      float64 `json:"estCostUsd"`
}

// ModelBurnRow summarizes token usage, prefix-cache hit ratio, and API-equivalent USD cost for one model or family.
type ModelBurnRow struct {
	Model            string  `json:"model"`
	Family           string  `json:"family"`
	Tier             string  `json:"tier"`
	ConvCount        int     `json:"convCount"`
	TurnCount        int     `json:"turnCount"`
	InputTokens      int64   `json:"inputTokens"`
	CacheReadTokens  int64   `json:"cacheReadTokens"`
	OutputTokens     int64   `json:"outputTokens"`
	UncachedTokens   int64   `json:"uncachedTokens"`
	GrossTokens      int64   `json:"grossTokens"`
	CacheHitRatio    float64 `json:"cacheHitRatio"`
	EstCostUSD       float64 `json:"estCostUsd"`
	CacheSavedUSD    float64 `json:"cacheSavedUsd"`
	SharePct         float64 `json:"sharePct"`
	TurnLatencyP50Ms float64 `json:"turnLatencyP50Ms,omitempty"`
	TurnLatencyP95Ms float64 `json:"turnLatencyP95Ms,omitempty"`
	LLMLatencyP50Ms  float64 `json:"llmLatencyP50Ms,omitempty"`
	ToolLatencyP50Ms float64 `json:"toolLatencyP50Ms,omitempty"`
}

// TaskTreeChildRow summarizes a direct child subagent subtree inside a root task tree within a window.
type TaskTreeChildRow struct {
	ConversationID  string  `json:"conversationId"`
	Title           string  `json:"title"`
	Kind            string  `json:"kind"`
	Model           string  `json:"model"`
	TurnCount       int     `json:"turnCount"`
	UncachedTokens  int64   `json:"uncachedTokens"`
	CacheReadTokens int64   `json:"cacheReadTokens"`
	OutputTokens    int64   `json:"outputTokens"`
	GrossTokens     int64   `json:"grossTokens"`
	CacheHitRatio   float64 `json:"cacheHitRatio"`
	EstCostUSD      float64 `json:"estCostUsd"`
}

// TaskTreeBurnRow summarizes a disjoint root conversation tree (Front Desk, Task, or Auto) within a window.
type TaskTreeBurnRow struct {
	ConversationID   string             `json:"conversationId"`
	TaskSlug         string             `json:"taskSlug,omitempty"`
	Title            string             `json:"title"`
	Kind             string             `json:"kind"`
	Scope            string             `json:"scope,omitempty"`
	Model            string             `json:"model"`
	TurnCount        int                `json:"turnCount"`
	DescendantCount  int                `json:"descendantCount"`
	SelfUncached     int64              `json:"selfUncachedTokens"`
	SubagentUncached int64              `json:"subagentUncachedTokens"`
	InputTokens      int64              `json:"inputTokens"`
	CacheReadTokens  int64              `json:"cacheReadTokens"`
	OutputTokens     int64              `json:"outputTokens"`
	UncachedTokens   int64              `json:"uncachedTokens"`
	GrossTokens      int64              `json:"grossTokens"`
	CacheHitRatio    float64            `json:"cacheHitRatio"`
	PeakContext      int64              `json:"peakContextTokens"`
	EstCostUSD       float64            `json:"estCostUsd"`
	CacheSavedUSD    float64            `json:"cacheSavedUsd"`
	Children         []TaskTreeChildRow `json:"children,omitempty"`
}

// WindowBreakdown pre-aggregates token usage for a selectable Console window ("today", "7d", "30d", "all").
type WindowBreakdown struct {
	Window           string            `json:"window"`
	TurnCount        int               `json:"turnCount"`
	ConvCount        int               `json:"convCount"`
	InputTokens      int64             `json:"inputTokens"`
	CacheReadTokens  int64             `json:"cacheReadTokens"`
	OutputTokens     int64             `json:"outputTokens"`
	UncachedTokens   int64             `json:"uncachedTokens"`
	GrossTokens      int64             `json:"grossTokens"`
	DeepUncached     int64             `json:"deepUncachedTokens"`
	CacheHitRatio    float64           `json:"cacheHitRatio"`
	EstCostUSD       float64           `json:"estCostUsd"`
	CacheSavedUSD    float64           `json:"cacheSavedUsd"`
	ColdSpikes       int               `json:"coldSpikes,omitempty"`
	ColdSpikeTokens  int64             `json:"coldSpikeTokens,omitempty"`
	LLMLatencyMs     int64             `json:"llmLatencyMs,omitempty"`
	ToolLatencyMs    int64             `json:"toolLatencyMs,omitempty"`
	ActiveLatencyMs  int64             `json:"activeLatencyMs,omitempty"`
	TurnLatencyP50Ms float64           `json:"turnLatencyP50Ms,omitempty"`
	TurnLatencyP95Ms float64           `json:"turnLatencyP95Ms,omitempty"`
	ByModel          []ModelBurnRow    `json:"byModel,omitempty"`
	ByFamily         []ModelBurnRow    `json:"byFamily,omitempty"`
	TopRootTrees     []TaskTreeBurnRow `json:"topRootTrees,omitempty"`
}

func resolveDirectChildUnderRoot(idx *ObsIndex, cid, rootID string) string {
	if cid == "" || cid == rootID {
		return ""
	}
	cur := cid
	visited := map[string]bool{cur: true}
	for {
		cm, ok := idx.Conversations[cur]
		if !ok || cm.ParentConversationID == "" {
			return cur
		}
		if cm.ParentConversationID == rootID {
			return cur
		}
		if visited[cm.ParentConversationID] {
			return cur
		}
		visited[cm.ParentConversationID] = true
		cur = cm.ParentConversationID
	}
}

type modelAcc struct {
	row      ModelBurnRow
	convs    map[string]bool
	activeMs []float64
	llmMs    []float64
	toolMs   []float64
}

type childAcc struct {
	row   TaskTreeChildRow
	input int64
}

type treeAcc struct {
	row      TaskTreeBurnRow
	children map[string]*childAcc
}

type windowAcc struct {
	name       string
	cutoff     time.Time
	wb         WindowBreakdown
	quotaUnits float64
	activeMs   []float64
	convsSeen  map[string]bool
	byModel    map[string]*modelAcc
	byFamily   map[string]*modelAcc
	trees      map[string]*treeAcc
}

func newWindowAcc(name string, cutoff time.Time) *windowAcc {
	return &windowAcc{
		name:      name,
		cutoff:    cutoff,
		wb:        WindowBreakdown{Window: name},
		convsSeen: make(map[string]bool),
		byModel:   make(map[string]*modelAcc),
		byFamily:  make(map[string]*modelAcc),
		trees:     make(map[string]*treeAcc),
	}
}

func addModelAcc(m map[string]*modelAcc, key, model, family, tier, cid string, t TurnMetrics) {
	acc := m[key]
	if acc == nil {
		acc = &modelAcc{
			row: ModelBurnRow{
				Model:  model,
				Family: family,
				Tier:   tier,
			},
			convs: make(map[string]bool),
		}
		m[key] = acc
	}
	if !acc.convs[cid] {
		acc.convs[cid] = true
		acc.row.ConvCount++
	}
	acc.row.TurnCount++
	acc.row.InputTokens += t.InputTokens
	acc.row.CacheReadTokens += t.CacheReadTokens
	acc.row.OutputTokens += t.OutputTokens
	acc.row.UncachedTokens += t.UncachedTokens
	acc.row.GrossTokens += t.GrossTokens
	acc.row.EstCostUSD += t.EstCostUSD
	acc.row.CacheSavedUSD += t.CacheSavedUSD
	if t.ActiveLatencyMs > 0 {
		acc.activeMs = append(acc.activeMs, float64(t.ActiveLatencyMs))
		acc.llmMs = append(acc.llmMs, float64(t.LLMLatencyMs))
		acc.toolMs = append(acc.toolMs, float64(t.ToolLatencyMs))
	}
}

func finalizeModelRows(m map[string]*modelAcc, totalUncached int64, tieBreakByFamily bool) []ModelBurnRow {
	rows := make([]ModelBurnRow, 0, len(m))
	for _, acc := range m {
		r := acc.row
		if denom := r.InputTokens + r.CacheReadTokens; denom > 0 {
			r.CacheHitRatio = float64(r.CacheReadTokens) / float64(denom)
		}
		if totalUncached > 0 {
			r.SharePct = (float64(r.UncachedTokens) / float64(totalUncached)) * 100.0
		}
		if len(acc.activeMs) > 0 {
			sort.Float64s(acc.activeMs)
			sort.Float64s(acc.llmMs)
			sort.Float64s(acc.toolMs)
			r.TurnLatencyP50Ms = math.Round(metrics.Percentile(acc.activeMs, 50)*10) / 10
			r.TurnLatencyP95Ms = math.Round(metrics.Percentile(acc.activeMs, 95)*10) / 10
			r.LLMLatencyP50Ms = math.Round(metrics.Percentile(acc.llmMs, 50)*10) / 10
			r.ToolLatencyP50Ms = math.Round(metrics.Percentile(acc.toolMs, 50)*10) / 10
		}
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if !floatApproxEqual(rows[i].EstCostUSD, rows[j].EstCostUSD) {
			return rows[i].EstCostUSD > rows[j].EstCostUSD
		}
		if rows[i].UncachedTokens != rows[j].UncachedTokens {
			return rows[i].UncachedTokens > rows[j].UncachedTokens
		}
		if tieBreakByFamily {
			return rows[i].Family < rows[j].Family
		}
		return rows[i].Model < rows[j].Model
	})
	return rows
}

func (wa *windowAcc) observeTurn(idx *ObsIndex, cid, rootID, directChildID string, rootCM ConversationMetrics, t TurnMetrics, tModel, tTier, tFam string) {
	wa.convsSeen[cid] = true
	wa.wb.TurnCount++
	wa.wb.InputTokens += t.InputTokens
	wa.wb.CacheReadTokens += t.CacheReadTokens
	wa.wb.OutputTokens += t.OutputTokens
	wa.wb.UncachedTokens += t.UncachedTokens
	wa.wb.GrossTokens += t.GrossTokens
	wa.wb.EstCostUSD += t.EstCostUSD
	wa.wb.CacheSavedUSD += t.CacheSavedUSD
	wa.wb.LLMLatencyMs += t.LLMLatencyMs
	wa.wb.ToolLatencyMs += t.ToolLatencyMs
	wa.wb.ActiveLatencyMs += t.ActiveLatencyMs
	if t.ActiveLatencyMs > 0 {
		wa.activeMs = append(wa.activeMs, float64(t.ActiveLatencyMs))
	}
	wa.quotaUnits += t.QuotaUnits
	if t.ColdStartInputTokens >= 50_000 {
		wa.wb.ColdSpikes++
		wa.wb.ColdSpikeTokens += t.ColdStartInputTokens
	}
	if tTier == "deep" {
		wa.wb.DeepUncached += t.UncachedTokens
	}

	addModelAcc(wa.byModel, tModel, tModel, tFam, tTier, cid, t)
	addModelAcc(wa.byFamily, tFam, tFam, tFam, tTier, cid, t)

	ta := wa.trees[rootID]
	if ta == nil {
		ta = &treeAcc{
			row: TaskTreeBurnRow{
				ConversationID:  rootID,
				TaskSlug:        rootCM.TaskSlug,
				Title:           rootCM.Title,
				Kind:            rootCM.Kind,
				Scope:           rootCM.Scope,
				Model:           rootCM.Model,
				DescendantCount: rootCM.DescendantCount,
			},
			children: make(map[string]*childAcc),
		}
		wa.trees[rootID] = ta
	}
	ta.row.TurnCount++
	ta.row.InputTokens += t.InputTokens
	ta.row.CacheReadTokens += t.CacheReadTokens
	ta.row.OutputTokens += t.OutputTokens
	ta.row.UncachedTokens += t.UncachedTokens
	ta.row.GrossTokens += t.GrossTokens
	ta.row.EstCostUSD += t.EstCostUSD
	ta.row.CacheSavedUSD += t.CacheSavedUSD
	if t.PeakContextTokens > ta.row.PeakContext {
		ta.row.PeakContext = t.PeakContextTokens
	}
	if cid == rootID {
		ta.row.SelfUncached += t.UncachedTokens
	} else {
		ta.row.SubagentUncached += t.UncachedTokens
		if directChildID != "" {
			chCM := idx.Conversations[directChildID]
			ca := ta.children[directChildID]
			if ca == nil {
				ca = &childAcc{
					row: TaskTreeChildRow{
						ConversationID: directChildID,
						Title:          chCM.Title,
						Kind:           chCM.Kind,
						Model:          chCM.Model,
					},
				}
				ta.children[directChildID] = ca
			}
			ca.input += t.InputTokens
			ca.row.TurnCount++
			ca.row.UncachedTokens += t.UncachedTokens
			ca.row.CacheReadTokens += t.CacheReadTokens
			ca.row.OutputTokens += t.OutputTokens
			ca.row.GrossTokens += t.GrossTokens
			ca.row.EstCostUSD += t.EstCostUSD
		}
	}
}

func (wa *windowAcc) finalize() WindowBreakdown {
	wb := wa.wb
	wb.ConvCount = len(wa.convsSeen)
	if denom := wb.InputTokens + wb.CacheReadTokens; denom > 0 {
		wb.CacheHitRatio = float64(wb.CacheReadTokens) / float64(denom)
	}
	if len(wa.activeMs) > 0 {
		sort.Float64s(wa.activeMs)
		wb.TurnLatencyP50Ms = math.Round(metrics.Percentile(wa.activeMs, 50)*10) / 10
		wb.TurnLatencyP95Ms = math.Round(metrics.Percentile(wa.activeMs, 95)*10) / 10
	}

	models := finalizeModelRows(wa.byModel, wb.UncachedTokens, false)
	if len(models) > maxWindowModels {
		tail := ModelBurnRow{
			Model:  "other-models",
			Family: "other",
			Tier:   "standard",
		}
		for _, m := range models[maxWindowModels-1:] {
			tail.ConvCount += m.ConvCount
			tail.TurnCount += m.TurnCount
			tail.InputTokens += m.InputTokens
			tail.CacheReadTokens += m.CacheReadTokens
			tail.OutputTokens += m.OutputTokens
			tail.UncachedTokens += m.UncachedTokens
			tail.GrossTokens += m.GrossTokens
			tail.EstCostUSD += m.EstCostUSD
			tail.CacheSavedUSD += m.CacheSavedUSD
		}
		if denom := tail.InputTokens + tail.CacheReadTokens; denom > 0 {
			tail.CacheHitRatio = float64(tail.CacheReadTokens) / float64(denom)
		}
		if wb.UncachedTokens > 0 {
			tail.SharePct = (float64(tail.UncachedTokens) / float64(wb.UncachedTokens)) * 100.0
		}
		models = append(models[:maxWindowModels-1], tail)
	}
	wb.ByModel = models
	wb.ByFamily = finalizeModelRows(wa.byFamily, wb.UncachedTokens, true)

	rootRows := make([]TaskTreeBurnRow, 0, len(wa.trees))
	for _, ta := range wa.trees {
		r := ta.row
		if denom := r.InputTokens + r.CacheReadTokens; denom > 0 {
			r.CacheHitRatio = float64(r.CacheReadTokens) / float64(denom)
		}
		if len(ta.children) > 0 {
			kids := make([]TaskTreeChildRow, 0, len(ta.children))
			for _, ca := range ta.children {
				kr := ca.row
				if denom := ca.input + kr.CacheReadTokens; denom > 0 {
					kr.CacheHitRatio = float64(kr.CacheReadTokens) / float64(denom)
				}
				kids = append(kids, kr)
			}
			sort.Slice(kids, func(i, j int) bool {
				if kids[i].UncachedTokens != kids[j].UncachedTokens {
					return kids[i].UncachedTokens > kids[j].UncachedTokens
				}
				return kids[i].ConversationID < kids[j].ConversationID
			})
			if len(kids) > maxTreeChildren {
				kids = kids[:maxTreeChildren]
			}
			r.Children = kids
		}
		rootRows = append(rootRows, r)
	}
	sort.Slice(rootRows, func(i, j int) bool {
		if rootRows[i].UncachedTokens != rootRows[j].UncachedTokens {
			return rootRows[i].UncachedTokens > rootRows[j].UncachedTokens
		}
		if !floatApproxEqual(rootRows[i].EstCostUSD, rootRows[j].EstCostUSD) {
			return rootRows[i].EstCostUSD > rootRows[j].EstCostUSD
		}
		return rootRows[i].ConversationID < rootRows[j].ConversationID
	})
	if len(rootRows) > maxWindowRootTrees {
		rootRows = rootRows[:maxWindowRootTrees]
	}
	wb.TopRootTrees = rootRows
	return wb
}

func populateDashboardWindows(vaultDir string, sum *DashboardSummary, idx *ObsIndex, now time.Time) {
	if sum == nil || idx == nil {
		return
	}
	classifier := routing.NewTierClassifier(vaultDir)
	loc := now.Location()

	// 1. Prepare 7-day DailyTrend, 24h HourlyTrend, TierBreakdown, and 4 window accumulators in one pass
	dayBuckets := make(map[string]*DailyBurnPoint, 7)
	dayOrder := make([]string, 0, 7)
	for d := 6; d >= 0; d-- {
		ds := now.AddDate(0, 0, -d).Format("2006-01-02")
		dayOrder = append(dayOrder, ds)
		dayBuckets[ds] = &DailyBurnPoint{Date: ds}
	}

	curHour := time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, loc)
	hourMap := make(map[string]*HourlyBurnPoint, 24)
	hourOrder := make([]string, 0, 24)
	for h := 23; h >= 0; h-- {
		ht := curHour.Add(-time.Duration(h) * time.Hour)
		key := ht.Format("2006-01-02 15:00")
		hourOrder = append(hourOrder, key)
		hourMap[key] = &HourlyBurnPoint{
			Hour:  key,
			Label: ht.Format("15:04"),
		}
	}

	tierBuckets := map[string]*TierBurnPoint{
		"deep":     {Tier: "deep"},
		"standard": {Tier: "standard"},
		"quick":    {Tier: "quick"},
	}
	tierInput := make(map[string]int64, 3)
	tierCache := make(map[string]int64, 3)

	windowNames := []string{"today", "7d", "30d", "all"}
	accs := make([]*windowAcc, 0, len(windowNames))
	for _, wName := range windowNames {
		accs = append(accs, newWindowAcc(wName, ParseSinceCutoff(wName, now)))
	}

	var extraInput, extraCache, extraUncached, extraGross int64
	var extraCost, extraSaved float64

	for cid, cm := range idx.Conversations {
		if len(cm.Turns) == 0 && cm.Self.GrossTokens > 0 {
			extraInput += cm.Self.InputTokens
			extraCache += cm.Self.CacheReadTokens
			extraUncached += cm.Self.UncachedTokens
			extraGross += cm.Self.GrossTokens
			extraCost += cm.Self.EstCostUSD
			extraSaved += cm.Self.CacheSavedUSD
			continue
		}
		rootID := cm.RootConversationID
		if rootID == "" {
			rootID = cid
		}
		if _, rootExists := idx.Conversations[rootID]; !rootExists {
			rootID = cid
		}
		rootCM := idx.Conversations[rootID]
		directChildID := resolveDirectChildUnderRoot(idx, cid, rootID)

		for _, t := range cm.Turns {
			tModel := turnModel(t, cm)
			tTier := turnModelTier(t, cm, classifier)
			tFam := routing.ParseModelID(tModel).UIFamily()

			tb := tierBuckets[tTier]
			if tb == nil {
				tb = tierBuckets["standard"]
			}
			tb.UncachedTokens += t.UncachedTokens
			tb.GrossTokens += t.GrossTokens
			tb.QuotaUnits += t.QuotaUnits
			tb.EstCostUSD += t.EstCostUSD
			tierInput[tTier] += t.InputTokens
			tierCache[tTier] += t.CacheReadTokens

			ts := turnEffectiveTime(t)
			if !ts.IsZero() {
				localTS := ts
				if loc != nil {
					localTS = ts.In(loc)
				}
				if dp, ok := dayBuckets[localTS.Format("2006-01-02")]; ok {
					dp.UncachedTokens += t.UncachedTokens
					dp.CacheReadTokens += t.CacheReadTokens
					dp.OutputTokens += t.OutputTokens
					dp.GrossTokens += t.GrossTokens
					dp.QuotaUnits += t.QuotaUnits
					dp.EstCostUSD += t.EstCostUSD
					dp.CacheSavedUSD += t.CacheSavedUSD
				}
				if hp, ok := hourMap[localTS.Format("2006-01-02 15:00")]; ok {
					hp.UncachedTokens += t.UncachedTokens
					hp.CacheReadTokens += t.CacheReadTokens
					hp.OutputTokens += t.OutputTokens
					hp.GrossTokens += t.GrossTokens
					hp.EstCostUSD += t.EstCostUSD
				}
			}

			for _, wa := range accs {
				if wa.cutoff.IsZero() || (!ts.IsZero() && !ts.Before(wa.cutoff)) {
					wa.observeTurn(idx, cid, rootID, directChildID, rootCM, t, tModel, tTier, tFam)
				}
			}
		}
	}

	sum.DailyTrend = make([]DailyBurnPoint, 0, 7)
	for _, ds := range dayOrder {
		dp := dayBuckets[ds]
		inTok := dp.UncachedTokens - dp.OutputTokens
		if denom := inTok + dp.CacheReadTokens; denom > 0 {
			dp.CacheHitRatio = float64(dp.CacheReadTokens) / float64(denom)
		}
		sum.DailyTrend = append(sum.DailyTrend, *dp)
	}

	sum.HourlyTrend = make([]HourlyBurnPoint, 0, 24)
	for _, hk := range hourOrder {
		hp := hourMap[hk]
		inTok := hp.UncachedTokens - hp.OutputTokens
		if denom := inTok + hp.CacheReadTokens; denom > 0 {
			hp.CacheHitRatio = float64(hp.CacheReadTokens) / float64(denom)
		}
		sum.HourlyTrend = append(sum.HourlyTrend, *hp)
	}

	sum.Windows = make(map[string]WindowBreakdown, len(accs))
	var todayQuotaUnits float64
	for _, wa := range accs {
		sum.Windows[wa.name] = wa.finalize()
		if wa.name == "today" {
			todayQuotaUnits = wa.quotaUnits
		}
	}

	// Populate Today* and AllTime* directly from finalized Windows["today"] / Windows["all"]
	todayWin := sum.Windows["today"]
	sum.TodayInputTokens = todayWin.InputTokens
	sum.TodayCacheReadTokens = todayWin.CacheReadTokens
	sum.TodayOutputTokens = todayWin.OutputTokens
	sum.TodayUncachedTokens = todayWin.UncachedTokens
	sum.TodayGrossTokens = todayWin.GrossTokens
	sum.TodayCacheHitRatio = todayWin.CacheHitRatio
	sum.TodayDeepUncachedTokens = todayWin.DeepUncached
	sum.TodayQuotaUnits = todayQuotaUnits
	sum.TodayEstCostUSD = todayWin.EstCostUSD
	sum.TodayCacheSavedUSD = todayWin.CacheSavedUSD
	sum.TodayColdSpikes = todayWin.ColdSpikes
	sum.TodayColdSpikeTokens = todayWin.ColdSpikeTokens
	sum.TodayTurnCount = todayWin.TurnCount

	allWin := sum.Windows["all"]
	allInput := allWin.InputTokens + extraInput
	allCache := allWin.CacheReadTokens + extraCache
	sum.AllTimeUncachedTokens = allWin.UncachedTokens + extraUncached
	sum.AllTimeGrossTokens = allWin.GrossTokens + extraGross
	sum.AllTimeEstCostUSD = allWin.EstCostUSD + extraCost
	sum.AllTimeCacheSavedUSD = allWin.CacheSavedUSD + extraSaved
	if denom := allInput + allCache; denom > 0 {
		sum.AllTimeCacheHitRatio = float64(allCache) / float64(denom)
	}

	sum.TierBreakdown = make([]TierBurnPoint, 0, 3)
	for _, tKey := range []string{"deep", "standard", "quick"} {
		tb := tierBuckets[tKey]
		if denom := tierInput[tKey] + tierCache[tKey]; denom > 0 {
			tb.CacheHitRatio = float64(tierCache[tKey]) / float64(denom)
		}
		if sum.AllTimeUncachedTokens > 0 {
			tb.SharePct = (float64(tb.UncachedTokens) / float64(sum.AllTimeUncachedTokens)) * 100.0
		}
		sum.TierBreakdown = append(sum.TierBreakdown, *tb)
	}
}
