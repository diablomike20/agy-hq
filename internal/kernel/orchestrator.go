package kernel

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	entries := toCatalogEntries(configs)
	if len(entries) == 0 {
		return
	}
	snap := ModelCatalogSnapshot{
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
		Models:    entries,
	}
	data, err := json.MarshalIndent(snap, "", "  ")
	if err != nil {
		return
	}
	p := modelsCatalogFilePath(vaultDir)
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	_ = store.WriteAtomic(p, append(data, '\n'), 0o600)
}

func toCatalogEntries(configs []lsModelConfig) []CatalogModelEntry {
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
			Tier:    parsed.CanonicalTier(),
		})
	}
	return out
}

func loadModelsCatalogSnapshot(vaultDir string) (ModelCatalogSnapshot, bool) {
	if strings.TrimSpace(vaultDir) == "" {
		return ModelCatalogSnapshot{}, false
	}
	raw, err := os.ReadFile(modelsCatalogFilePath(vaultDir))
	if err != nil {
		return ModelCatalogSnapshot{}, false
	}
	var snap ModelCatalogSnapshot
	if json.Unmarshal(raw, &snap) != nil || len(snap.Models) == 0 {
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
	if creds, ok := discoverLSCredentials(vaultDir); ok {
		if status, respBytes, err := postLSJSON(creds.BaseURL, creds.CSRFToken, "GetCascadeModelConfigData", json.RawMessage("{}"), false, 2*time.Second, 0); err == nil && status >= 200 && status < 300 {
			var payload struct {
				ClientModelConfigs []lsModelConfig `json:"clientModelConfigs"`
			}
			if json.Unmarshal(respBytes, &payload) == nil && len(payload.ClientModelConfigs) > 0 {
				saveModelsCatalogSnapshot(vaultDir, payload.ClientModelConfigs)
				entries := toCatalogEntries(payload.ClientModelConfigs)
				if len(entries) > 0 {
					return entries, "live_ls", time.Now().UTC().Format(time.RFC3339)
				}
			}
		}
	}
	if snap, ok := loadModelsCatalogSnapshot(vaultDir); ok {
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
			Tier:    p.CanonicalTier(),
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
		// Dual-model host Orchestrator / flash-worker resolves to the clean orchestrator tier model.
		return routing.Resolve(vaultDir, routing.Request{ExplicitTier: "orchestrator", ExplicitDepth: explicitDepth}).ModelID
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
func select429FallbackLadder(vaultDir, failedModel string) []string {
	parsed := routing.ParseModelID(failedModel)
	if parsed.UIFamily() == "hydrogen" || parsed.IsQuickClass() {
		return nil
	}
	var out []string
	seen := map[string]bool{parsed.Normalized: true}
	add := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" {
			return
		}
		k := strings.ToLower(m)
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, m)
	}
	if parsed.IsDeepClass() {
		std := routing.Resolve(vaultDir, routing.Request{ExplicitTier: "standard"}).ModelID
		add(std)
	}
	add(resolveRoutineFallbackModel(vaultDir))
	return out
}
