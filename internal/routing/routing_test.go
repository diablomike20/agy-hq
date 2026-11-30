package routing

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/zjshen14/agy-hq/internal/extension"
)

func TestResolvePrecedenceVaultPackAndBuiltin(t *testing.T) {
	vaultDir := t.TempDir()

	// 1. Builtin fallback when no config.yaml exists
	r0 := Resolve(vaultDir, Request{Prompt: "Morning brief and multi-source summary"})
	if r0.ModelID != "gemini-4-hydrogen-medium" || r0.LogicalTier != "routine" || r0.Source != "builtin" {
		t.Fatalf("unexpected builtin resolution: %+v", r0)
	}

	// 2. Pack routing_defaults (only when use_pack_routing=true)
	err := extension.UpdateVaultState(context.Background(), vaultDir, func(st *extension.VaultState) error {
		st.Packs["acme-workspace"] = extension.PackActivation{
			Enabled:        true,
			UsePackRouting: true,
			RoutingTiers: map[string]string{
				"routine":      "gemini-3.8-flash-medium",
				"deep_routine": "claude-sonnet-5-5-medium",
			},
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	r1 := Resolve(vaultDir, Request{ExplicitTier: "deep-medium"})
	if r1.ModelID != "claude-sonnet-5-5-medium" || r1.CanonicalTier != "deep" || r1.SubagentModel != "pro" || r1.Source != "pack:acme-workspace" {
		t.Fatalf("unexpected pack resolution: %+v", r1)
	}

	// 3. Vault config.yaml overrides pack routing_defaults
	cfgYAML := `routing:
  front_desk_model: gemini-3.8-flash-medium
  tiers:
    quick: gemini-3.8-flash-low
    routine:
      model: gemini-3.8-flash-medium
      subagent_model: flash
    deep_routine:
      model: gemini-4-argon-medium
      subagent_model: pro
  fallback_on_429: gemini-3.8-flash-low
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := Resolve(vaultDir, Request{ExplicitTier: "deep-medium"})
	if r2.ModelID != "gemini-4-argon-medium" || r2.Source != "vault" || r2.FallbackModel != "gemini-3.8-flash-low" {
		t.Fatalf("unexpected vault resolution: %+v", r2)
	}
	rQuick := Resolve(vaultDir, Request{ExplicitTier: "quick"})
	if rQuick.ModelID != "gemini-3.8-flash-low" || rQuick.SubagentModel != "flash_lite" {
		t.Fatalf("unexpected inline quick tier resolution: %+v", rQuick)
	}

	// 4. Explicit caller model overrides Vault config.yaml
	r3 := Resolve(vaultDir, Request{Prompt: "Use opus to audit concurrency", ExplicitTier: "deep"})
	if r3.ModelID != "claude-opus-5-5-high" || r3.Source != "explicit" {
		t.Fatalf("unexpected explicit override resolution: %+v", r3)
	}

	// 5. Coarse alias (`flash_lite`, `flash`, `pro`) honors customized Vault/Pack tier overrides,
	//    and suffixless custom explicit model IDs are preserved verbatim without appending `-high`.
	rCoarseQuick := Resolve(vaultDir, Request{ExplicitModel: "flash_lite"})
	if rCoarseQuick.ModelID != "gemini-3.8-flash-low" || rCoarseQuick.Source != "vault" {
		t.Fatalf("expected flash_lite alias to honor customized vault quick tier, got: %+v", rCoarseQuick)
	}
	rCustomVerbatim := Resolve(vaultDir, Request{ExplicitModel: "acme-custom-fast-v2"})
	if rCustomVerbatim.ModelID != "acme-custom-fast-v2" {
		t.Fatalf("expected suffixless custom model ID preserved verbatim, got: %+v", rCustomVerbatim)
	}
	cands := CustomFallbackCandidates(vaultDir, "retired-low-model")
	if len(cands) == 0 || cands[0] != "gemini-3.8-flash-low" {
		t.Fatalf("expected CustomFallbackCandidates to surface customized vault quick model first, got: %v", cands)
	}
}

func TestNeonDefaultsAndExplicitResolution(t *testing.T) {
	vaultDir := t.TempDir()

	tierCases := []struct {
		tier      string
		wantModel string
		wantCanon string
		wantSub   string
	}{
		{"quick", "gemini-4-hydrogen-low", "quick", "flash_lite"},
		{"routine", "gemini-4-hydrogen-medium", "standard", "flash"},
		{"standard", "gemini-4-neon-medium", "standard", "flash"},
		{"heavy", "gemini-4-neon-high", "standard", "flash"},
		{"deep_routine", "gemini-4-neon-high", "deep", "pro"},
		{"deep-medium", "gemini-4-neon-high", "deep", "pro"},
		{"deep", "gemini-4-carbon-high", "deep", "pro"},
	}
	for _, tc := range tierCases {
		res := Resolve(vaultDir, Request{ExplicitTier: tc.tier})
		if res.ModelID != tc.wantModel || res.CanonicalTier != tc.wantCanon || res.SubagentModel != tc.wantSub {
			t.Fatalf("Resolve(tier=%q) = %+v, want model=%q tier=%q sub=%q", tc.tier, res, tc.wantModel, tc.wantCanon, tc.wantSub)
		}
	}

	explicitCases := []struct {
		req       Request
		wantModel string
		wantCanon string
		wantSub   string
	}{
		{Request{ExplicitModel: "neon"}, "gemini-4-neon-medium", "standard", "flash"},
		{Request{ExplicitModel: "neon", ExplicitDepth: "low"}, "gemini-4-neon-low", "standard", "flash_lite"},
		{Request{ExplicitModel: "neon", ExplicitDepth: "medium"}, "gemini-4-neon-medium", "standard", "flash"},
		{Request{ExplicitModel: "neon", ExplicitDepth: "high"}, "gemini-4-neon-high", "standard", "flash"},
		{Request{ExplicitModel: "neon", ExplicitDepth: "xhigh"}, "gemini-4-neon-xhigh", "standard", "flash"},
		{Request{ExplicitModel: "neon", ExplicitTier: "deep"}, "gemini-4-neon-high", "deep", "pro"},
		{Request{ExplicitModel: "gemini-4-neon-low"}, "gemini-4-neon-low", "quick", "flash_lite"},
		{Request{ExplicitModel: "gemini-4-neon-medium"}, "gemini-4-neon-medium", "standard", "flash"},
		{Request{ExplicitModel: "gemini-4-neon-high"}, "gemini-4-neon-high", "standard", "flash"},
		{Request{ExplicitModel: "gemini-4-neon-xhigh"}, "gemini-4-neon-xhigh", "standard", "flash"},
		{Request{Prompt: "Use neon to debug the parser"}, "gemini-4-neon-medium", "standard", "flash"},
		{Request{Prompt: "Use neon to consolidate memory", ExplicitTier: "deep-medium"}, "gemini-4-neon-high", "deep", "pro"},
	}
	for _, tc := range explicitCases {
		res := Resolve(vaultDir, tc.req)
		if res.ModelID != tc.wantModel || res.CanonicalTier != tc.wantCanon || res.SubagentModel != tc.wantSub {
			t.Fatalf("Resolve(%+v) = %+v, want model=%q tier=%q sub=%q", tc.req, res, tc.wantModel, tc.wantCanon, tc.wantSub)
		}
	}

	// Unmodified template config.yaml defaults match builtinDefaultModelForLogical so pack routing still applies.
	tplCfg := `routing:
  front_desk_model: gemini-4-hydrogen-medium
  tiers:
    quick:
      model: gemini-4-hydrogen-low
      subagent_model: flash_lite
    routine:
      model: gemini-4-hydrogen-medium
      subagent_model: flash
    standard:
      model: gemini-4-neon-medium
      subagent_model: flash
    heavy:
      model: gemini-4-neon-high
      subagent_model: flash
    deep_routine:
      model: gemini-4-neon-high
      subagent_model: pro
    deep:
      model: gemini-4-carbon-high
      subagent_model: pro
  fallback_on_429: gemini-4-hydrogen-medium
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(tplCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := extension.UpdateVaultState(context.Background(), vaultDir, func(st *extension.VaultState) error {
		st.Packs["neon-pack"] = extension.PackActivation{
			Enabled:        true,
			UsePackRouting: true,
			RoutingTiers: map[string]string{
				"standard": "gemini-4-neon-high",
			},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rPack := Resolve(vaultDir, Request{ExplicitTier: "standard"})
	if rPack.ModelID != "gemini-4-neon-high" || rPack.Source != "pack:neon-pack" {
		t.Fatalf("expected pack override over unmodified template defaults, got %+v", rPack)
	}
}

func TestVaultAndPackAwareCanonicalTier(t *testing.T) {
	// 1. Vault config.yaml exclusive deep/quick mappings + mixed quick/routine model
	vaultDir := t.TempDir()
	cfgYAML := `routing:
  front_desk_model: acme-flash-next
  fallback_on_429: acme-flash-next
  tiers:
    quick: acme-lite-v1
    routine: acme-flash-next
    standard: auto
    heavy: auto
    deep_routine: acme-deep-v2-medium
    deep: acme-deep-v2-high
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	wantVault := map[string]string{
		"acme-deep-v2-high":            "deep",
		"acme-deep-v2-medium":          "deep",
		"acme-deep-v2-max":             "deep", // same exclusive deep stem
		"acme-deep-v2-low":             "deep", // deep-only family overrides naive -low heuristic
		"acme-deep-v2-high (fallback)": "deep",
		"acme-lite-v1":                 "quick",
		"acme-flash-next":              "standard",
		"auto":                         "standard",
		"opus-4-6-max":                 "deep",
		"sonnet-4-6-medium":            "deep",
	}
	tc := NewTierClassifier(vaultDir)
	for model, want := range wantVault {
		if got := tc.CanonicalTier(model); got != want {
			t.Fatalf("TierClassifier.CanonicalTier(%q) = %q, want %q", model, got, want)
		}
		if got := CanonicalTier(vaultDir, model); got != want {
			t.Fatalf("CanonicalTier(vault, %q) = %q, want %q", model, got, want)
		}
	}

	// Explicit Resolve on custom Vault-classified deep/quick models enriches CanonicalTier & SubagentModel
	rExpDeep := Resolve(vaultDir, Request{ExplicitModel: "acme-deep-v2-high"})
	if rExpDeep.CanonicalTier != "deep" || rExpDeep.SubagentModel != "pro" {
		t.Fatalf("expected explicit acme-deep-v2-high to inherit deep/pro from Vault mapping, got %+v", rExpDeep)
	}
	rExpQuick := Resolve(vaultDir, Request{ExplicitModel: "acme-lite-v1"})
	if rExpQuick.CanonicalTier != "quick" || rExpQuick.SubagentModel != "flash_lite" {
		t.Fatalf("expected explicit acme-lite-v1 to inherit quick/flash_lite from Vault mapping, got %+v", rExpQuick)
	}

	// CustomFallbackCandidates treats custom Vault deep model as deep-tier when ordering candidates
	fbCands := CustomFallbackCandidates(vaultDir, "acme-deep-v2-max")
	if len(fbCands) < 2 || fbCands[0] != "acme-deep-v2-high" || fbCands[1] != "acme-deep-v2-medium" {
		t.Fatalf("expected deep custom models prioritized for acme-deep-v2-max fallback, got %v", fbCands)
	}

	// Opaque models honor Vault-resolved tier in RatesPerMillion
	if inR, _, outR := ParseModelID("acme-deep-v2-high").RatesPerMillion("deep"); inR != 1.25 || outR != 10.00 {
		t.Fatalf("expected deep rates (1.25, 10.00) for opaque deep model, got (%v, %v)", inR, outR)
	}
	if inR, _, outR := ParseModelID("acme-lite-v1").RatesPerMillion("quick"); inR != 0.10 || outR != 0.40 {
		t.Fatalf("expected quick rates (0.10, 0.40) for opaque quick model, got (%v, %v)", inR, outR)
	}

	// 2. Model shared across BOTH quick and routine is NOT exclusively quick -> stays standard
	sharedVault := t.TempDir()
	sharedYAML := `routing:
  tiers:
    quick: acme-flash-next
    routine: acme-flash-next
`
	if err := os.WriteFile(filepath.Join(sharedVault, "config.yaml"), []byte(sharedYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := CanonicalTier(sharedVault, "acme-flash-next"); got != "standard" {
		t.Fatalf("expected model mapped to both quick and routine to remain standard, got %q", got)
	}

	// 3. Opted-in extension pack routing_defaults drive CanonicalTier when Vault has no override;
	//    non-opted-in packs are ignored.
	packVault := t.TempDir()
	if err := extension.UpdateVaultState(context.Background(), packVault, func(st *extension.VaultState) error {
		st.Packs["acme-ent"] = extension.PackActivation{
			Enabled:        true,
			UsePackRouting: true,
			RoutingTiers: map[string]string{
				"quick":        "acme-pack-quick",
				"deep_routine": "acme-pack-deep-medium",
				"deep":         "acme-pack-deep-high",
			},
		}
		st.Packs["unopted-pack"] = extension.PackActivation{
			Enabled:        true,
			UsePackRouting: false,
			RoutingTiers: map[string]string{
				"deep": "acme-unopted-deep",
			},
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if got := CanonicalTier(packVault, "acme-pack-deep-high"); got != "deep" {
		t.Fatalf("expected opted-in pack deep model -> deep, got %q", got)
	}
	if got := CanonicalTier(packVault, "acme-pack-deep-max"); got != "deep" {
		t.Fatalf("expected opted-in pack deep stem variant -> deep, got %q", got)
	}
	if got := CanonicalTier(packVault, "acme-pack-quick"); got != "quick" {
		t.Fatalf("expected opted-in pack quick model -> quick, got %q", got)
	}
	if got := CanonicalTier(packVault, "acme-unopted-deep"); got != "standard" {
		t.Fatalf("expected non-opted-in pack model to stay standard, got %q", got)
	}
}
