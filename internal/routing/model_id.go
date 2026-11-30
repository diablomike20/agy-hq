package routing

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// ModelKind distinguishes standard multi-depth model IDs from composite dual-model routers and opaque IDs.
type ModelKind string

const (
	ModelKindStandard  ModelKind = "standard"
	ModelKindComposite ModelKind = "composite"
	ModelKindOpaque    ModelKind = "opaque"
)

// ParsedModel is the canonical structured decomposition of any Antigravity or provider model identifier.
type ParsedModel struct {
	Raw        string    `json:"raw"`
	Normalized string    `json:"normalized"`
	Vendor     string    `json:"vendor,omitempty"`
	Gen        string    `json:"gen,omitempty"`
	Family     string    `json:"family,omitempty"`
	Variant    string    `json:"variant,omitempty"`
	Depth      string    `json:"depth,omitempty"`
	Kind       ModelKind `json:"kind"`
}

// ParseModelID parses any model ID, coarse alias, composite orchestrator/worker router, or future family
// using per-vendor grammars with zero disk I/O.
func ParseModelID(raw string) ParsedModel {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(norm, " (fallback"); idx >= 0 {
		norm = strings.TrimSpace(norm[:idx])
	}
	out := ParsedModel{
		Raw:        raw,
		Normalized: norm,
		Kind:       ModelKindOpaque,
	}
	if norm == "" || norm == "auto" || norm == "inherit" {
		return out
	}

	// 1. Composite intra-session routers / internal worker executors (*orchestrator*, *-worker-*)
	if strings.Contains(norm, "orchestrator") || strings.Contains(norm, "-worker-") || strings.HasSuffix(norm, "-worker") {
		out.Kind = ModelKindComposite
		switch {
		case strings.HasPrefix(norm, "gemini-"):
			out.Vendor = "gemini"
		case strings.HasPrefix(norm, "claude-"):
			out.Vendor = "claude"
		}
		if idx := strings.Index(norm, "orchestrator-"); idx >= 0 {
			out.Family = norm[idx:]
		} else if strings.Contains(norm, "orchestrator") {
			out.Family = "orchestrator"
		} else if idx := strings.Index(norm, "flash-worker"); idx >= 0 {
			out.Family = "flash-worker"
			rest := strings.TrimPrefix(norm[idx+len("flash-worker"):], "-")
			out.Variant = rest
		} else {
			out.Family = norm
		}
		return out
	}

	// 2. Single-token coarse aliases and shorthands
	switch norm {
	case "flash_lite", "flash-lite":
		out.Vendor, out.Family, out.Depth, out.Kind = "gemini", "flash-lite", "low", ModelKindStandard
		return out
	case "flash":
		out.Vendor, out.Family, out.Kind = "gemini", "flash", ModelKindStandard
		return out
	case "pro":
		out.Vendor, out.Family, out.Kind = "gemini", "pro", ModelKindStandard
		return out
	case "neon", "hydrogen", "carbon", "argon":
		out.Vendor, out.Family, out.Kind = "gemini", norm, ModelKindStandard
		return out
	case "opus", "claude-opus":
		out.Vendor, out.Family, out.Kind = "claude", "opus", ModelKindStandard
		return out
	case "sonnet", "claude-sonnet":
		out.Vendor, out.Family, out.Kind = "claude", "sonnet", ModelKindStandard
		return out
	}

	// 3. Strip trailing thinking depth (-xhigh, -high, -medium, -low, -max)
	stem := norm
	for _, d := range []string{"xhigh", "high", "medium", "low", "max"} {
		suf := "-" + d
		if strings.HasSuffix(stem, suf) && len(stem) > len(suf) {
			out.Depth = d
			stem = strings.TrimSuffix(stem, suf)
			break
		}
	}

	// 4. Per-vendor stem grammars
	switch {
	case strings.HasPrefix(stem, "claude-"):
		rest := strings.TrimPrefix(stem, "claude-")
		if parseClaudeStem(&out, rest) {
			return out
		}

	case stem == "opus" || stem == "sonnet" || strings.HasPrefix(stem, "opus-") || strings.HasPrefix(stem, "sonnet-"):
		if parseClaudeStem(&out, stem) {
			return out
		}

	case strings.HasPrefix(stem, "gpt-oss-"):
		out.Vendor = "gpt"
		out.Family = stem
		out.Kind = ModelKindStandard
		return out

	case strings.HasPrefix(stem, "gemini-"):
		out.Vendor = "gemini"
		rest := strings.TrimPrefix(stem, "gemini-")
		switch {
		case rest == "3.5-flash-lite" || rest == "3-5-flash-lite":
			out.Gen = "3.5"
			out.Family = "flash-lite"
			if out.Depth == "" {
				out.Depth = "low"
			}
			out.Kind = ModelKindStandard
			return out
		case rest == "3.8-flash" || rest == "3-8-flash":
			out.Gen = "3.8"
			out.Family = "flash"
			out.Kind = ModelKindStandard
			return out
		}
		parts := strings.Split(rest, "-")
		if len(parts) >= 2 && isNumericToken(parts[0]) {
			famIdx := 1
			out.Gen = parts[0]
			if !strings.Contains(parts[0], ".") && len(parts) >= 3 && len(parts[1]) == 1 && isDigitsOnly(parts[1]) {
				out.Gen = parts[0] + "." + parts[1]
				famIdx = 2
			}
			if famIdx < len(parts) && parts[famIdx] != "" {
				out.Family = parts[famIdx]
				if famIdx+1 < len(parts) {
					out.Variant = strings.Join(parts[famIdx+1:], "-")
				}
				out.Kind = ModelKindStandard
				return out
			}
		}
	}

	// 5. Fallback for custom/shorthand `<family>-<depth>` (e.g. `xenon-high`, `hydrogen-alias-high`) or opaque IDs
	out.Family = stem
	if out.Depth != "" && !strings.Contains(stem, "-") {
		out.Kind = ModelKindStandard
	}
	return out
}

func parseClaudeStem(out *ParsedModel, rest string) bool {
	parts := strings.Split(rest, "-")
	if len(parts) < 1 || parts[0] == "" {
		return false
	}
	out.Vendor = "claude"
	out.Family = parts[0]
	if len(parts) > 1 {
		allNum := true
		for _, p := range parts[1:] {
			if !isNumericToken(p) {
				allNum = false
				break
			}
		}
		if allNum {
			out.Gen = strings.Join(parts[1:], ".")
		} else {
			out.Gen = strings.Join(parts[1:], "-")
		}
	}
	out.Kind = ModelKindStandard
	return true
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isNumericToken(s string) bool {
	if s == "" {
		return false
	}
	dots := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			dots++
			if dots > 1 || i == 0 || i == len(s)-1 {
				return false
			}
			continue
		}
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsDeepClass reports whether the parsed model belongs to the frontier `deep` quota class
// (Carbon, Argon, Claude Opus/Sonnet, or explicit `pro`), never misclassifying `gemini-pro-orchestrator-neon`.
func (p ParsedModel) IsDeepClass() bool {
	switch p.Family {
	case "carbon", "argon", "opus", "sonnet", "pro",
		"orchestrator-carbon", "orchestrator-argon", "orchestrator-opus", "orchestrator-sonnet":
		return true
	}
	if p.Kind == ModelKindComposite {
		return false
	}
	if p.Kind == ModelKindOpaque {
		return strings.Contains(p.Normalized, "carbon") ||
			strings.Contains(p.Normalized, "argon") ||
			strings.Contains(p.Normalized, "opus") ||
			strings.Contains(p.Normalized, "sonnet") ||
			strings.HasSuffix(p.Normalized, "-pro")
	}
	return false
}

// IsQuickClass reports whether the parsed model belongs to the low-latency `quick` class.
func (p ParsedModel) IsQuickClass() bool {
	if p.IsDeepClass() {
		return false
	}
	if p.Family == "flash-lite" || p.Depth == "low" {
		return true
	}
	return strings.Contains(p.Normalized, "flash_lite") ||
		strings.Contains(p.Normalized, "flash-lite") ||
		strings.Contains(p.Normalized, "-low") ||
		p.Normalized == "low"
}

// CanonicalTier returns "quick", "standard", or "deep" strictly from the parsed model.
func (p ParsedModel) CanonicalTier() string {
	if p.IsDeepClass() {
		return "deep"
	}
	if p.IsQuickClass() {
		return "quick"
	}
	return "standard"
}

// UIFamily returns the canonical UI/observability model family ("claude", "carbon", "neon", "hydrogen",
// a future standard family slug such as "xenon", or "other").
func (p ParsedModel) UIFamily() string {
	switch {
	case p.Vendor == "claude" || p.Family == "opus" || p.Family == "sonnet" || strings.Contains(p.Normalized, "claude"):
		return "claude"
	case p.IsDeepClass():
		return "carbon"
	case p.Family == "neon" || p.Family == "orchestrator-neon" || strings.Contains(p.Normalized, "neon"):
		return "neon"
	case p.Family == "hydrogen" || p.Family == "flash" || p.Family == "flash-lite" || p.Family == "flash-worker" ||
		strings.Contains(p.Normalized, "hydrogen") || strings.Contains(p.Normalized, "flash"):
		return "hydrogen"
	case p.Kind == ModelKindStandard && p.Family != "":
		return p.Family
	default:
		return "other"
	}
}

// RatesPerMillion returns API-equivalent USD rates per 1M tokens (input, cacheRead, output).
func (p ParsedModel) RatesPerMillion(normalizedFallbackTier string) (inPerM, cachePerM, outPerM float64) {
	if p.Normalized == "" || p.Normalized == "inherit" || p.Normalized == "auto" {
		switch normalizedFallbackTier {
		case "deep":
			return 1.25, 0.3125, 10.00
		case "quick":
			return 0.10, 0.025, 0.40
		default:
			return 0.30, 0.075, 2.50
		}
	}
	switch {
	case p.Family == "opus" || p.Family == "orchestrator-opus":
		return 5.00, 0.50, 25.00
	case p.Family == "sonnet" || p.Family == "orchestrator-sonnet":
		return 3.00, 0.30, 15.00
	case p.IsDeepClass() || (normalizedFallbackTier == "deep" && p.Kind == ModelKindOpaque):
		return 1.25, 0.3125, 10.00
	case p.Family == "neon" || p.Family == "orchestrator-neon":
		return 0.50, 0.125, 3.00
	case p.IsQuickClass():
		return 0.10, 0.025, 0.40
	case (p.Family == "hydrogen" && p.Depth == "medium") || p.Normalized == "flash":
		return 0.25, 0.0625, 1.50
	case p.Family == "hydrogen" || p.Family == "flash" || p.Family == "flash-worker" ||
		strings.Contains(p.Normalized, "hydrogen") || strings.Contains(p.Normalized, "flash"):
		return 0.30, 0.075, 2.50
	case p.Kind == ModelKindStandard:
		switch normalizedFallbackTier {
		case "deep":
			return 1.25, 0.3125, 10.00
		case "quick":
			return 0.10, 0.025, 0.40
		default:
			return 0.50, 0.125, 3.00
		}
	default:
		switch normalizedFallbackTier {
		case "deep":
			return 1.25, 0.3125, 10.00
		case "quick":
			return 0.10, 0.025, 0.40
		default:
			return 0.30, 0.075, 2.50
		}
	}
}

// SubagentAlias returns the coarse native subagent alias ("flash_lite", "flash", "pro", or "inherit").
func (p ParsedModel) SubagentAlias(logicalTier string) string {
	switch {
	case p.IsDeepClass():
		return "pro"
	case p.Depth == "low" && (p.Vendor == "gemini" || strings.Contains(p.Normalized, "hydrogen") || strings.Contains(p.Normalized, "neon") || strings.Contains(p.Normalized, "flash")):
		return "flash_lite"
	case logicalTier == "quick" || p.Family == "flash-lite":
		return "flash_lite"
	case logicalTier == "deep" || logicalTier == "deep_routine":
		return "pro"
	default:
		return "flash"
	}
}

// StepDown applies pure, import-free dynamic budget throttling at 80% and 95% daily / deep budget usage
// for unpinned inferred spawns (`explicitPinned == false` and `res.Source != "explicit"`).
// Returns the adjusted Result and a human-readable reason.
func StepDown(vaultDir string, res Result, explicitPinned bool, dailyPct, deepPct float64) (Result, string) {
	if explicitPinned || res.Source == "explicit" {
		return res, ""
	}
	cur := res.LogicalTier
	if cur == "" {
		cur = "standard"
	}
	targetTier := ""
	var reason string

	switch {
	case dailyPct >= 0.95 && cur != "quick" && cur != "routine":
		targetTier = "routine"
		reason = fmt.Sprintf("daily token budget at %.0f%% (>=95%%); stepping %s (%s) down to routine", dailyPct*100, cur, res.ModelID)
	case deepPct >= 0.80 && (cur == "deep" || cur == "deep_routine"):
		targetTier = "heavy"
		reason = fmt.Sprintf("daily deep budget at %.0f%% (>=80%%); stepping %s (%s) down to heavy", deepPct*100, cur, res.ModelID)
	case dailyPct >= 0.80 && cur == "heavy":
		targetTier = "standard"
		reason = fmt.Sprintf("daily token budget at %.0f%% (>=80%%); stepping heavy (%s) down to standard", dailyPct*100, res.ModelID)
	}
	if targetTier == "" {
		return res, ""
	}
	next := Resolve(vaultDir, Request{ExplicitTier: targetTier})
	next.Source = "throttle"
	return next, reason
}

var validPinTiers = map[string]bool{
	"quick": true, "routine": true, "standard": true,
	"heavy": true, "orchestrator": true, "deep_routine": true, "deep-medium": true, "deep": true,
}

func normalizePinTarget(raw string) (normalized string, isTopKey bool, err error) {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "front_desk" || t == "front_desk_model" {
		return "front_desk_model", true, nil
	}
	if t == "fallback_on_429" {
		return "fallback_on_429", true, nil
	}
	if !validPinTiers[t] {
		return "", false, fmt.Errorf("unknown routing target %q (expected quick, routine, standard, heavy, deep-medium, deep, front_desk_model, or fallback_on_429)", raw)
	}
	return NormalizeLogicalTier(t), false, nil
}

// PinVaultRoutingTarget surgically sets a routing override (`front_desk_model`, `fallback_on_429`, or a logical tier)
// inside `<vault>/config.yaml` while preserving all comments and unrelated sections verbatim.
func PinVaultRoutingTarget(vaultDir, target, modelID string) error {
	modelID = strings.TrimSpace(modelID)
	if modelID == "" {
		return fmt.Errorf("model ID cannot be empty")
	}
	normTarget, isTopKey, err := normalizePinTarget(target)
	if err != nil {
		return err
	}

	cfgPath := filepath.Join(vaultDir, "config.yaml")
	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	updated := upsertRoutingYAML(string(rawBytes), normTarget, modelID, isTopKey)
	return store.WriteAtomic(cfgPath, []byte(updated), 0o600)
}

// UnpinVaultRoutingTarget surgically removes one routing override (or `--all` overrides under `routing:`)
// inside `<vault>/config.yaml` while preserving all comments and unrelated sections verbatim.
func UnpinVaultRoutingTarget(vaultDir, target string, unpinAll bool) error {
	cfgPath := filepath.Join(vaultDir, "config.yaml")
	rawBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	normTarget := ""
	if !unpinAll {
		var tErr error
		normTarget, _, tErr = normalizePinTarget(target)
		if tErr != nil {
			return tErr
		}
	}
	updated := removeRoutingYAML(string(rawBytes), normTarget, unpinAll)
	return store.WriteAtomic(cfgPath, []byte(updated), 0o600)
}

func findRoutingBlockBounds(lines []string) (start, end int) {
	start = -1
	for i, raw := range lines {
		clean := yamlmini.StripComment(raw)
		if clean == "" {
			continue
		}
		if yamlmini.LeadingIndent(raw) == 0 && strings.HasPrefix(clean, "routing:") {
			start = i
			break
		}
	}
	if start < 0 {
		return -1, -1
	}
	end = len(lines)
	for i := start + 1; i < len(lines); i++ {
		clean := yamlmini.StripComment(lines[i])
		if clean == "" {
			continue
		}
		if yamlmini.LeadingIndent(lines[i]) == 0 {
			end = i
			break
		}
	}
	return start, end
}

func upsertRoutingYAML(content, target, modelID string, isTopKey bool) string {
	trimmed := strings.TrimRight(content, "\n")
	var lines []string
	if trimmed != "" {
		lines = strings.Split(trimmed, "\n")
	}
	// Remove existing active entry for this target first so we never duplicate keys.
	cleaned := removeRoutingYAML(strings.Join(lines, "\n"), target, false)
	lines = nil
	if strings.TrimRight(cleaned, "\n") != "" {
		lines = strings.Split(strings.TrimRight(cleaned, "\n"), "\n")
	}

	rStart, rEnd := findRoutingBlockBounds(lines)
	if rStart < 0 {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "routing:")
		if isTopKey {
			lines = append(lines, fmt.Sprintf("  %s: %s", target, modelID))
		} else {
			lines = append(lines, "  tiers:", fmt.Sprintf("    %s: %s", target, modelID))
		}
		return strings.Join(lines, "\n") + "\n"
	}

	insertAt := rStart + 1
	if !isTopKey {
		tiersIdx := -1
		tiersEnd := rEnd
		for i := rStart + 1; i < rEnd; i++ {
			clean := yamlmini.StripComment(lines[i])
			if clean == "" {
				continue
			}
			ind := yamlmini.LeadingIndent(lines[i])
			if ind == 2 && strings.HasPrefix(clean, "tiers:") {
				tiersIdx = i
				for j := i + 1; j < rEnd; j++ {
					c2 := yamlmini.StripComment(lines[j])
					if c2 != "" && yamlmini.LeadingIndent(lines[j]) <= 2 {
						tiersEnd = j
						break
					}
				}
				break
			}
		}
		if tiersIdx >= 0 {
			insertLine := fmt.Sprintf("    %s: %s", target, modelID)
			out := append([]string{}, lines[:tiersEnd]...)
			out = append(out, insertLine)
			out = append(out, lines[tiersEnd:]...)
			return strings.Join(out, "\n") + "\n"
		}
		insertLines := []string{"  tiers:", fmt.Sprintf("    %s: %s", target, modelID)}
		out := append([]string{}, lines[:insertAt]...)
		out = append(out, insertLines...)
		out = append(out, lines[insertAt:]...)
		return strings.Join(out, "\n") + "\n"
	}

	insertLine := fmt.Sprintf("  %s: %s", target, modelID)
	out := append([]string{}, lines[:insertAt]...)
	out = append(out, insertLine)
	out = append(out, lines[insertAt:]...)
	return strings.Join(out, "\n") + "\n"
}

func removeRoutingYAML(content, normTarget string, unpinAll bool) string {
	lines := yamlmini.Lines(strings.TrimRight(content, "\n"))
	rStart, rEnd := findRoutingBlockBounds(lines)
	if rStart < 0 {
		if content == "" {
			return ""
		}
		return strings.TrimRight(content, "\n") + "\n"
	}

	var kept []string
	kept = append(kept, lines[:rStart+1]...)
	inTiers := false
	tiersIndent := 2
	skipIndent := -1

	for i := rStart + 1; i < rEnd; i++ {
		raw := lines[i]
		clean := yamlmini.StripComment(raw)
		if clean == "" {
			kept = append(kept, raw)
			continue
		}
		ind := yamlmini.LeadingIndent(raw)
		if skipIndent >= 0 {
			if ind > skipIndent {
				continue
			}
			skipIndent = -1
		}
		if unpinAll {
			// Drop all active lines inside routing: while keeping comment/blank lines intact.
			continue
		}
		if inTiers && ind <= tiersIndent {
			inTiers = false
		}
		k, _, ok := yamlmini.SplitKV(clean)
		if !ok {
			kept = append(kept, raw)
			continue
		}
		if !inTiers {
			if k == "tiers" {
				inTiers = true
				tiersIndent = ind
				kept = append(kept, raw)
				continue
			}
			if k == normTarget {
				continue
			}
			kept = append(kept, raw)
			continue
		}
		if NormalizeLogicalTier(k) == normTarget {
			skipIndent = ind
			continue
		}
		kept = append(kept, raw)
	}
	kept = append(kept, lines[rEnd:]...)
	return strings.Join(kept, "\n") + "\n"
}
