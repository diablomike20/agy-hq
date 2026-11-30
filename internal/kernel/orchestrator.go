package kernel

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/routing"
	"github.com/zjshen14/agy-hq/internal/store"
)

// CatalogModelEntry describes a single model discovered from GetCascadeModelConfigData or static fallback.
type CatalogModelEntry struct {
	ModelID string `json:"modelId"`
	Label   string `json:"label,omitempty"`
	Enum    string `json:"enum"`
	Family  string `json:"family,omitempty"`
	Tier    string `json:"tier,omitempty"`
}

// ModelCatalogSnapshot is passively persisted to `<vault>/private/runtime/models_catalog.json`
// during non-hook CLI/daemon LS queries so post-compile model IDs resolve on cold paths.
type ModelCatalogSnapshot struct {
	UpdatedAt string              `json:"updatedAt"`
	Models    []CatalogModelEntry `json:"models"`
}

func modelsCatalogFilePath(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "runtime", "models_catalog.json")
}

func isHookCLIProcess() bool {
	return len(os.Args) >= 2 && os.Args[1] == "hook"
}

func saveModelsCatalogSnapshot(vaultDir string, configs []lsModelConfig) {
	if strings.TrimSpace(vaultDir) == "" || len(configs) == 0 || LSEnvIsolationReason(vaultDir) != "" || isHookCLIProcess() {
		return
	}
	entries := toCatalogEntries(vaultDir, configs)
	if len(entries) == 0 {
		return
	}
	snap := ModelCatalogSnapshot{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Models:    entries,
	}
	_ = store.WriteJSONAtomic(modelsCatalogFilePath(vaultDir), snap, 0o600)
}

func toCatalogEntries(vaultDir string, configs []lsModelConfig) []CatalogModelEntry {
	classifier := routing.NewTierClassifier(vaultDir)
	seen := make(map[string]bool, len(configs))
	out := make([]CatalogModelEntry, 0, len(configs))
	for _, cfg := range configs {
		enumVal := strings.TrimSpace(cfg.ModelOrAlias.Model)
		if enumVal == "" {
			continue
		}
		id := strings.TrimSpace(cfg.ModelID)
		if id == "" {
			id = normalizeModelLabelSlug(cfg.Label)
		}
		if id == "" {
			continue
		}
		key := strings.ToLower(id)
		if seen[key] {
			continue
		}
		seen[key] = true
		parsed := routing.ParseModelID(id)
		out = append(out, CatalogModelEntry{
			ModelID: id,
			Label:   strings.TrimSpace(cfg.Label),
			Enum:    enumVal,
			Family:  parsed.UIFamily(),
			Tier:    classifier.CanonicalTier(id),
		})
	}
	return out
}

func loadModelsCatalogSnapshot(vaultDir string) (ModelCatalogSnapshot, bool) {
	if strings.TrimSpace(vaultDir) == "" {
		return ModelCatalogSnapshot{}, false
	}
	snap, err := store.ReadJSONFile[ModelCatalogSnapshot](modelsCatalogFilePath(vaultDir))
	if err != nil || len(snap.Models) == 0 {
		return ModelCatalogSnapshot{}, false
	}
	return snap, true
}

func resolveCachedCatalogEnum(vaultDir, candidate string) (enumVal, resolvedID string, ok bool) {
	snap, hasSnap := loadModelsCatalogSnapshot(vaultDir)
	if !hasSnap {
		return "", "", false
	}
	configs := make([]lsModelConfig, 0, len(snap.Models))
	for _, m := range snap.Models {
		var cfg lsModelConfig
		cfg.ModelID = m.ModelID
		cfg.Label = m.Label
		cfg.ModelOrAlias.Model = m.Enum
		configs = append(configs, cfg)
	}
	matched, matchedOK := matchLiveModelConfig(configs, candidate)
	if !matchedOK {
		return "", "", false
	}
	resID := strings.TrimSpace(matched.ModelID)
	if resID == "" {
		resID = candidate
	}
	return matched.ModelOrAlias.Model, resID, true
}

// ListCatalogModels queries active models from the live Language Server when reachable (refreshing
// `models_catalog.json`), falling back to the cached snapshot or built-in static table offline.
func ListCatalogModels(vaultDir string) (models []CatalogModelEntry, source, updatedAt string) {
	classifier := routing.NewTierClassifier(vaultDir)
	if creds, ok := discoverLSCredentials(vaultDir); ok {
		if activeConfigs, _, liveOK := fetchLiveModelConfigs(vaultDir, creds.BaseURL, creds.CSRFToken); liveOK {
			if entries := toCatalogEntries(vaultDir, activeConfigs); len(entries) > 0 {
				return entries, "live_ls", time.Now().UTC().Format(time.RFC3339)
			}
		}
	}
	if snap, ok := loadModelsCatalogSnapshot(vaultDir); ok {
		for i := range snap.Models {
			p := routing.ParseModelID(snap.Models[i].ModelID)
			snap.Models[i].Family = p.UIFamily()
			snap.Models[i].Tier = classifier.CanonicalTier(snap.Models[i].ModelID)
		}
		return snap.Models, "cached_catalog", snap.UpdatedAt
	}
	keys := make([]string, 0, len(staticModelEnumMap))
	for k := range staticModelEnumMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]CatalogModelEntry, 0, len(keys))
	for _, k := range keys {
		p := routing.ParseModelID(k)
		out = append(out, CatalogModelEntry{
			ModelID: k,
			Enum:    staticModelEnumMap[k],
			Family:  p.UIFamily(),
			Tier:    classifier.CanonicalTier(k),
		})
	}
	return out, "builtin_static", ""
}

// ResolveParentConversationModel looks up `parentConvID`'s live executed model from turn journals
// or task records for `hq subagent --model=inherit`, applying `explicitDepth` when non-composite.
func ResolveParentConversationModel(vaultDir, parentConvID, explicitDepth string) string {
	parentConvID = strings.TrimSpace(parentConvID)
	if parentConvID == "" {
		parentConvID = strings.TrimSpace(os.Getenv("ANTIGRAVITY_CONVERSATION_ID"))
	}

	rawModel := lookupLatestJournalModel(vaultDir, parentConvID)
	if rawModel == "" && parentConvID != "" {
		if t, _, ok := FindTaskAnywhere(vaultDir, parentConvID); ok {
			rawModel = strings.TrimSpace(t.Model)
		} else if IsFrontDeskConversation(vaultDir, parentConvID) {
			if vCfg, hasV := routing.LoadVaultRouting(vaultDir); hasV && strings.TrimSpace(vCfg.FrontDeskModel) != "" {
				rawModel = strings.TrimSpace(vCfg.FrontDeskModel)
			} else {
				rawModel = routing.BuiltinDefaultModel("front_desk_model")
			}
		}
	}
	if idx := strings.Index(rawModel, " (fallback"); idx >= 0 {
		rawModel = strings.TrimSpace(rawModel[:idx])
	}
	parsed := routing.ParseModelID(rawModel)
	if rawModel == "" || parsed.Normalized == "inherit" || parsed.Normalized == "auto" {
		return routing.Resolve(vaultDir, routing.Request{ExplicitTier: "standard", ExplicitDepth: explicitDepth}).ModelID
	}
	if parsed.Kind == routing.ModelKindComposite {
		// Dual-model host Orchestrator / flash-worker resolves to the clean heavy (`gemini-4-neon-high`) tier model.
		return routing.Resolve(vaultDir, routing.Request{ExplicitTier: "heavy", ExplicitDepth: explicitDepth}).ModelID
	}
	if strings.TrimSpace(explicitDepth) != "" {
		return routing.ApplyExplicitDepth(rawModel, explicitDepth)
	}
	return rawModel
}

func lookupLatestJournalModel(vaultDir, convID string) string {
	if strings.TrimSpace(vaultDir) == "" || strings.TrimSpace(convID) == "" {
		return ""
	}
	jRoot := filepath.Join(vaultDir, "memory", "journal")
	dateDirs, err := os.ReadDir(jRoot)
	if err != nil {
		return ""
	}
	var names []string
	for _, d := range dateDirs {
		if d.IsDir() && d.Name() != "archive" {
			names = append(names, d.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	prefix := strings.ToLower(strings.TrimSpace(convID)) + "-"
	for _, dateName := range names {
		files, fErr := os.ReadDir(filepath.Join(jRoot, dateName))
		if fErr != nil {
			continue
		}
		bestExec := -1
		bestModel := ""
		for _, f := range files {
			fn := strings.ToLower(f.Name())
			if f.IsDir() || !strings.HasPrefix(fn, prefix) || !strings.HasSuffix(fn, ".json") {
				continue
			}
			numStr := strings.TrimSuffix(strings.TrimPrefix(fn, prefix), ".json")
			execNum, nErr := strconv.Atoi(numStr)
			if nErr != nil {
				execNum = 0
			}
			if execNum < bestExec {
				continue
			}
			b, rErr := os.ReadFile(filepath.Join(jRoot, dateName, f.Name()))
			if rErr != nil {
				continue
			}
			var rec struct {
				ModelName string `json:"modelName"`
			}
			if json.Unmarshal(b, &rec) == nil && strings.TrimSpace(rec.ModelName) != "" {
				bestExec = execNum
				bestModel = strings.TrimSpace(rec.ModelName)
			}
		}
		if bestModel != "" {
			return bestModel
		}
	}
	return ""
}

// select429FallbackLadder returns ordered step-down models (`deep -> standard -> fallback_on_429`)
// shared symmetrically across `SpawnTask` and `SpawnSubagent`.
// For hydrogen/flash/quick-bucket models, an explicitly configured cross-model or cross-family
// `routing.fallback_on_429` override is tried instead of returning nil, while avoiding retrying
// the same model or stepping up from a low/quick hydrogen model to the unmodified default.
func select429FallbackLadder(vaultDir, failedModel string) []string {
	parsed := routing.ParseModelID(failedModel)
	classifier := routing.NewTierClassifier(vaultDir)
	canonTier := classifier.CanonicalTier(failedModel)

	var out []string
	seen := map[string]bool{parsed.Normalized: true}
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" {
			return
		}
		k := routing.ParseModelID(m).Normalized
		if k == "" {
			k = strings.ToLower(m)
		}
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, m)
	}

	if parsed.UIFamily() == "hydrogen" || parsed.IsQuickClass() || canonTier == "quick" {
		vaultCfg, hasVaultCfg := routing.LoadVaultRouting(vaultDir)
		fb := strings.TrimSpace(vaultCfg.FallbackOn429)
		if !hasVaultCfg || fb == "" {
			return nil
		}
		fbParsed := routing.ParseModelID(fb)
		if parsed.IsQuickClass() &&
			fbParsed.Normalized == strings.ToLower(routing.BuiltinDefaultModel("fallback_on_429")) &&
			parsed.Vendor != "" && parsed.Vendor == fbParsed.Vendor &&
			parsed.Gen == fbParsed.Gen && parsed.Family == fbParsed.Family {
			return nil
		}
		add(fb)
		return out
	}

	if parsed.IsDeepClass() || canonTier == "deep" {
		std := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "standard"}).ModelID
		add(std)
	}
	add(resolveRoutineFallbackModel(vaultDir))
	return out
}

// RegisteredBudgetUsageProvider is wired by `internal/obs` init() to supply live daily and deep-tier
// budget percentages without introducing an `obs <- kernel` import cycle.
var RegisteredBudgetUsageProvider func(vaultDir string, now time.Time) (dailyPct, deepPct float64, ok bool)

// ResolveVaultModelThrottled resolves the target model and applies 80%/95% soft `routing.StepDown`
// when `force == false` and neither `--model` nor `--tier` (`--orchestrator`) was explicitly pinned.
func ResolveVaultModelThrottled(vaultDir, prompt, explicitModel, explicitDepth, explicitTier string, force bool) (modelID, tier, subagentModel string) {
	res := routing.Resolve(vaultDir, routing.Request{
		Prompt:        prompt,
		ExplicitModel: explicitModel,
		ExplicitDepth: explicitDepth,
		ExplicitTier:  explicitTier,
	})
	explicitPinned := strings.TrimSpace(explicitModel) != "" || strings.TrimSpace(explicitTier) != ""
	if !force && !explicitPinned && strings.TrimSpace(vaultDir) != "" && RegisteredBudgetUsageProvider != nil {
		if dailyPct, deepPct, ok := RegisteredBudgetUsageProvider(vaultDir, time.Now()); ok {
			stepped, reason := routing.StepDown(vaultDir, res, explicitPinned, dailyPct, deepPct)
			if reason != "" && stepped.ModelID != res.ModelID {
				fmt.Fprintf(os.Stderr, "[hq throttle] %s -> %s (pass --force or --tier=%s to override)\n", reason, stepped.ModelID, res.LogicalTier)
				res = stepped
			}
		}
	}
	return res.ModelID, res.CanonicalTier, res.SubagentModel
}

var (
	reSysMsgHeader       = regexp.MustCompile(`(?is)The following is a <SYSTEM_MESSAGE>\s+not actually sent by the user\.\s*It is provided by the system as important information to pay attention to\.`)
	reSwarmWorkerBlock   = regexp.MustCompile(`(?is)<swarm_worker>.*?</swarm_worker>`)
	reMsgEnvelopePrefix  = regexp.MustCompile(`(?is)\[Message\]\s+timestamp=\S+\s+sender=\S+\s+priority=\S+\s+content=`)
	reSwarmAssignSummary = regexp.MustCompile(`(?is)You have just started\.\s*Your assignment\s*\(recorded on the board as #\d+\s+for\s+@([a-zA-Z0-9_-]+)\):`)
)

// CleanSystemMessageEnvelope strips Antigravity `<SYSTEM_MESSAGE>`, `<swarm_worker>`, and `[Message] ... content=`
// wrappers so task titles and observability previews surface the human-meaningful payload.
func CleanSystemMessageEnvelope(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = reSysMsgHeader.ReplaceAllString(s, " ")
	s = reSwarmWorkerBlock.ReplaceAllString(s, " ")
	s = strings.ReplaceAll(s, "<SYSTEM_MESSAGE>", " ")
	s = strings.ReplaceAll(s, "</SYSTEM_MESSAGE>", " ")
	s = strings.ReplaceAll(s, "<swarm_worker>", " ")
	s = strings.ReplaceAll(s, "</swarm_worker>", " ")
	s = reMsgEnvelopePrefix.ReplaceAllString(s, "")
	if m := reSwarmAssignSummary.FindStringSubmatchIndex(s); len(m) >= 4 {
		name := s[m[2]:m[3]]
		rest := strings.TrimSpace(s[m[1]:])
		if rest != "" {
			s = fmt.Sprintf("Swarm @%s: %s", name, rest)
		} else {
			s = fmt.Sprintf("Swarm @%s", name)
		}
	}
	return strings.TrimSpace(s)
}

// PendingSwarmMember records a coordinator-side `swarm{action:"add"}` invocation so `/swarm` workers
// link back to their coordinator even when worker hooks do not fire.
type PendingSwarmMember struct {
	CoordinatorConvID string    `json:"coordinatorConvId"`
	Name              string    `json:"name"`
	CreatedAt         time.Time `json:"createdAt"`
}

func pendingSwarmFilePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "pending_swarm_members.json")
}

// QueuePendingSwarmAdd records one or more roster members added via `swarm{action:"add"}` under `RankSubagentQueue`.
func QueuePendingSwarmAdd(vaultDir, coordConvID string, names []string, _ string) error {
	coordConvID = strings.ToLower(strings.TrimSpace(coordConvID))
	if strings.TrimSpace(vaultDir) == "" || coordConvID == "" || len(names) == 0 {
		return nil
	}
	now := time.Now().UTC()
	return withSubagentQueueLock(vaultDir, func() error {
		existing, _ := store.ReadJSONOrDefault[[]PendingSwarmMember](pendingSwarmFilePath(vaultDir), nil)
		cutoff := now.Add(-12 * time.Hour)
		kept := make([]PendingSwarmMember, 0, len(existing)+len(names))
		for _, it := range existing {
			if it.CreatedAt.After(cutoff) {
				kept = append(kept, it)
			}
		}
		for _, n := range names {
			cleanName := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "@")
			if cleanName == "" {
				continue
			}
			kept = append(kept, PendingSwarmMember{
				CoordinatorConvID: coordConvID,
				Name:              cleanName,
				CreatedAt:         now,
			})
		}
		return store.WriteJSONAtomic(pendingSwarmFilePath(vaultDir), kept, 0o644)
	})
}

// MatchPendingSwarmMember finds the closest coordinator `PendingSwarmMember` matching `memberName`
// (and optional `startedAt` timestamp) for DAG lineage enrichment.
func MatchPendingSwarmMember(vaultDir, memberName string, startedAt time.Time) (coordConvID string, ok bool) {
	cleanName := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(memberName)), "@")
	if strings.TrimSpace(vaultDir) == "" || cleanName == "" {
		return "", false
	}
	var items []PendingSwarmMember
	_ = withSubagentQueueLock(vaultDir, func() error {
		items, _ = store.ReadJSONOrDefault[[]PendingSwarmMember](pendingSwarmFilePath(vaultDir), nil)
		return nil
	})
	if len(items) == 0 {
		return "", false
	}
	bestIdx := -1
	var bestDiff time.Duration
	for i := len(items) - 1; i >= 0; i-- {
		it := items[i]
		if it.Name != cleanName || it.CoordinatorConvID == "" {
			continue
		}
		if startedAt.IsZero() || it.CreatedAt.IsZero() {
			return it.CoordinatorConvID, true
		}
		diff := startedAt.Sub(it.CreatedAt)
		if diff < 0 {
			diff = -diff
		}
		if diff <= 2*time.Hour && (bestIdx < 0 || diff < bestDiff) {
			bestIdx = i
			bestDiff = diff
		}
	}
	if bestIdx >= 0 {
		return items[bestIdx].CoordinatorConvID, true
	}
	return "", false
}
