package obs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
)

type summaryCacheRecord struct {
	Version              int              `json:"version"`
	Date                 string           `json:"date"`
	WrittenAt            string           `json:"writtenAt"`
	BrainDir             string           `json:"brainDir"`
	FrontDeskConvID      string           `json:"frontDeskConvId,omitempty"`
	FrontDeskTranscript  string           `json:"frontDeskTranscript,omitempty"`
	FrontDeskFileSize    int64            `json:"frontDeskFileSize,omitempty"`
	FrontDeskModTimeNano int64            `json:"frontDeskModTimeNano,omitempty"`
	TodayJournalSize     int64            `json:"todayJournalSize"`
	TodayJournalModNano  int64            `json:"todayJournalModNano"`
	ObsIndexSize         int64            `json:"obsIndexSize"`
	ObsIndexModNano      int64            `json:"obsIndexModNano"`
	TasksFileSize        int64            `json:"tasksFileSize"`
	TasksModTimeNano     int64            `json:"tasksModTimeNano"`
	ConfigFileSize       int64            `json:"configFileSize"`
	ConfigModTimeNano    int64            `json:"configModTimeNano"`
	ExtFileSize          int64            `json:"extFileSize"`
	ExtModTimeNano       int64            `json:"extModTimeNano"`
	MetricsFilesStamp    string           `json:"metricsFilesStamp,omitempty"`
	Summary              DashboardSummary `json:"summary"`
}

type summaryPreComputeStamps struct {
	fdConvID   string
	fdPath     string
	fdSize     int64
	fdMod      int64
	jStamp     fileStatStamp
	tasksStamp fileStatStamp
	cfgStamp   fileStatStamp
	extStamp   fileStatStamp
}

func captureSummaryPreComputeStamps(vaultDir, brainDir, dateStr string) summaryPreComputeStamps {
	fdConvID, fdPath, fdSize, fdMod := currentFrontDeskTranscriptStamp(vaultDir, brainDir)
	jStamp, _, tasksStamp, cfgStamp, extStamp := currentNonFDActivityStamps(vaultDir, dateStr)
	return summaryPreComputeStamps{
		fdConvID:   fdConvID,
		fdPath:     fdPath,
		fdSize:     fdSize,
		fdMod:      fdMod,
		jStamp:     jStamp,
		tasksStamp: tasksStamp,
		cfgStamp:   cfgStamp,
		extStamp:   extStamp,
	}
}

func obsSummaryCacheFilePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "obs", "summary_cache.json")
}

// FrontDeskTranscriptStamp returns a lightweight O(1) stat fingerprint for the active
// Front Desk lease and its transcript.jsonl so caches and daemon ticks detect /compact
// checkpoints and new turns without scanning or parsing transcripts.
func FrontDeskTranscriptStamp(vaultDir string) (convID, transcriptPath string, size, modNano int64) {
	return currentFrontDeskTranscriptStamp(vaultDir, resolveBrainDir(vaultDir))
}

func currentFrontDeskTranscriptStamp(vaultDir, brainDir string) (convID, transcriptPath string, size, modNano int64) {
	if vaultDir == "" {
		return "", "", 0, 0
	}
	fd, ok := kernel.GetFrontDesk(vaultDir)
	if !ok || strings.TrimSpace(fd.ConversationID) == "" {
		return "", "", 0, 0
	}
	rawID := strings.TrimSpace(fd.ConversationID)
	convID = strings.ToLower(rawID)
	if fd.ArtifactDir != "" {
		if tp, sz, mt := resolveTranscriptInDirWithStat(fd.ArtifactDir); tp != "" {
			return convID, tp, sz, mt
		}
	}
	if brainDir != "" {
		if tp, sz, mt := resolveTranscriptInDirWithStat(filepath.Join(brainDir, rawID)); tp != "" {
			return convID, tp, sz, mt
		}
		if convID != rawID {
			if tp, sz, mt := resolveTranscriptInDirWithStat(filepath.Join(brainDir, convID)); tp != "" {
				return convID, tp, sz, mt
			}
		}
	}
	return convID, "", 0, 0
}

// InvalidateSummaryCache removes the persisted summary_cache.json and clears the
// in-process index throttle timer so the next DashboardSummary / SyncMarkdownConsole
// call immediately recomputes from disk (e.g. right after a /compact CHECKPOINT).
func InvalidateSummaryCache(vaultDir string) {
	if vaultDir == "" {
		return
	}
	_ = os.Remove(obsSummaryCacheFilePath(vaultDir))
	cleanVault := filepath.Clean(vaultDir)
	obsCacheMu.Lock()
	if mem, ok := obsMemByV[cleanVault]; ok && mem != nil {
		mem.lastCheckedAt = time.Time{}
	}
	obsCacheMu.Unlock()
}

func currentNonFDActivityStamps(vaultDir string, dateStr string) (jStamp, idxStamp, tasksStamp, cfgStamp, extStamp fileStatStamp) {
	memDir := filepath.Join(vaultDir, "memory")
	jStamp = statFileStamp(filepath.Join(memDir, "journal", dateStr))
	idxStamp = statFileStamp(obsIndexFilePath(vaultDir))
	tasksStamp = statFileStamp(filepath.Join(memDir, "tasks.json"))
	cfgStamp = statFileStamp(filepath.Join(vaultDir, "config.yaml"))
	extStamp = statFileStamp(filepath.Join(vaultDir, "extensions.json"))
	return jStamp, idxStamp, tasksStamp, cfgStamp, extStamp
}

func saveSummaryCache(vaultDir, brainDir string, now time.Time, sum DashboardSummary, preStamps ...summaryPreComputeStamps) {
	if vaultDir == "" {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	dateStr := now.Format("2006-01-02")
	var pre summaryPreComputeStamps
	if len(preStamps) > 0 {
		pre = preStamps[0]
	} else {
		pre = captureSummaryPreComputeStamps(vaultDir, brainDir, dateStr)
	}
	idxStamp := statFileStamp(obsIndexFilePath(vaultDir))
	rec := summaryCacheRecord{
		Version:              currentObsIndexVersion,
		Date:                 dateStr,
		WrittenAt:            now.UTC().Format(time.RFC3339Nano),
		BrainDir:             brainDir,
		FrontDeskConvID:      pre.fdConvID,
		FrontDeskTranscript:  pre.fdPath,
		FrontDeskFileSize:    pre.fdSize,
		FrontDeskModTimeNano: pre.fdMod,
		TodayJournalSize:     pre.jStamp.size,
		TodayJournalModNano:  pre.jStamp.modNano,
		ObsIndexSize:         idxStamp.size,
		ObsIndexModNano:      idxStamp.modNano,
		TasksFileSize:        pre.tasksStamp.size,
		TasksModTimeNano:     pre.tasksStamp.modNano,
		ConfigFileSize:       pre.cfgStamp.size,
		ConfigModTimeNano:    pre.cfgStamp.modNano,
		ExtFileSize:          pre.extStamp.size,
		ExtModTimeNano:       pre.extStamp.modNano,
		MetricsFilesStamp:    metrics.DailyFilesStamp(vaultDir, now),
		Summary:              sum,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_ = store.WriteAtomic(obsSummaryCacheFilePath(vaultDir), append(data, '\n'), 0o600)
}

func loadSummaryCacheCore(vaultDir, brainDir string, now time.Time, maxAge time.Duration, includeRuntime bool) (DashboardSummary, bool) {
	if vaultDir == "" || maxAge <= 0 {
		return DashboardSummary{}, false
	}
	data, err := os.ReadFile(obsSummaryCacheFilePath(vaultDir))
	if err != nil {
		return DashboardSummary{}, false
	}
	var rec summaryCacheRecord
	if json.Unmarshal(data, &rec) != nil {
		return DashboardSummary{}, false
	}
	if rec.Version != currentObsIndexVersion || rec.BrainDir != brainDir {
		return DashboardSummary{}, false
	}
	dateStr := now.Format("2006-01-02")
	if rec.Date != dateStr {
		return DashboardSummary{}, false
	}
	fdConvID, fdPath, fdSize, fdMod := currentFrontDeskTranscriptStamp(vaultDir, brainDir)
	if rec.FrontDeskConvID != fdConvID || rec.FrontDeskTranscript != fdPath || rec.FrontDeskFileSize != fdSize || rec.FrontDeskModTimeNano != fdMod {
		return DashboardSummary{}, false
	}
	jStamp, idxStamp, tasksStamp, cfgStamp, extStamp := currentNonFDActivityStamps(vaultDir, dateStr)
	if rec.TodayJournalSize != jStamp.size || rec.TodayJournalModNano != jStamp.modNano ||
		rec.ObsIndexSize != idxStamp.size || rec.ObsIndexModNano != idxStamp.modNano ||
		rec.TasksFileSize != tasksStamp.size || rec.TasksModTimeNano != tasksStamp.modNano ||
		rec.ConfigFileSize != cfgStamp.size || rec.ConfigModTimeNano != cfgStamp.modNano ||
		rec.ExtFileSize != extStamp.size || rec.ExtModTimeNano != extStamp.modNano {
		return DashboardSummary{}, false
	}
	writtenAt, err := time.Parse(time.RFC3339Nano, rec.WrittenAt)
	if err != nil {
		return DashboardSummary{}, false
	}
	age := now.Sub(writtenAt)
	if age < 0 || age > maxAge {
		return DashboardSummary{}, false
	}
	sum := rec.Summary
	if sum.TaskBadges == nil {
		sum.TaskBadges = make(map[string]TaskTokenBadge)
	}
	applyBudgetPcts(&sum, LoadBudgetConfig(vaultDir))
	if includeRuntime {
		curMetricsStamp := metrics.DailyFilesStamp(vaultDir, now)
		if sum.RuntimeMetrics == nil || rec.MetricsFilesStamp == "" || rec.MetricsFilesStamp != curMetricsStamp {
			var prevAnatomy *TurnAnatomySummary
			if sum.RuntimeMetrics != nil {
				prevAnatomy = sum.RuntimeMetrics.TurnAnatomy
			}
			sum.RuntimeMetrics = BuildRuntimeMetricsSummary(vaultDir, now)
			if sum.RuntimeMetrics != nil && sum.RuntimeMetrics.TurnAnatomy == nil {
				sum.RuntimeMetrics.TurnAnatomy = prevAnatomy
			}
		}
	}
	return sum, true
}

func loadSummaryCache(vaultDir, brainDir string, now time.Time, maxAge time.Duration) (DashboardSummary, bool) {
	return loadSummaryCacheCore(vaultDir, brainDir, now, maxAge, true)
}

// BuildDashboardSummaryCached returns a recently persisted DashboardSummary from
// local/memory/obs/summary_cache.json when fresh within maxAge, avoiding full
// index.json unmarshaling and brain-directory rescans on cold hook/CLI invocations.
// Inside Go tests it always computes fresh unless explicitly enabled for cache tests.
func BuildDashboardSummaryCached(vaultDir string, now time.Time, maxAge time.Duration) DashboardSummary {
	return BuildDashboardSummaryCachedWithMetrics(vaultDir, now, maxAge, true)
}

// BuildDashboardSummaryCachedWithMetrics is BuildDashboardSummaryCached with control over
// whether cache hit/miss counters are recorded (pass recordCacheMetric=false on periodic UI polls
// so polling traffic does not artificially inflate the summary_cache hit-rate SLO).
func BuildDashboardSummaryCachedWithMetrics(vaultDir string, now time.Time, maxAge time.Duration, recordCacheMetric bool) DashboardSummary {
	if now.IsZero() {
		now = time.Now()
	}
	if maxAge > 0 && diskCachesEnabled() {
		if sum, ok := loadSummaryCache(vaultDir, resolveBrainDir(vaultDir), now, maxAge); ok {
			if recordCacheMetric {
				metrics.Count(vaultDir, "obs.summary_cache", 1, metrics.Attr("result", "hit"))
			}
			return sum
		}
		if recordCacheMetric {
			metrics.Count(vaultDir, "obs.summary_cache", 1, metrics.Attr("result", "miss"))
		}
	}
	return BuildDashboardSummary(vaultDir, now)
}
