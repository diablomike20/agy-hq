package routing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseModelIDGrammarAndPricing(t *testing.T) {
	cases := []struct {
		raw       string
		wantKind  ModelKind
		wantVend  string
		wantGen   string
		wantFam   string
		wantVar   string
		wantDepth string
		wantTier  string
		wantUI    string
		wantIn    float64
	}{
		{"gemini-pro-orchestrator-neon", ModelKindComposite, "gemini", "", "orchestrator-neon", "", "", "standard", "neon", 0.50},
		{"gemini-flash-worker-agy", ModelKindComposite, "gemini", "", "flash-worker", "agy", "", "standard", "hydrogen", 0.30},
		{"gemini-4-neon-high", ModelKindStandard, "gemini", "4", "neon", "", "high", "standard", "neon", 0.50},
		{"gemini-4-hydrogen-tiered-high", ModelKindStandard, "gemini", "4", "hydrogen", "tiered", "high", "standard", "hydrogen", 0.30},
		{"gemini-4-hydrogen-medium", ModelKindStandard, "gemini", "4", "hydrogen", "", "medium", "standard", "hydrogen", 0.25},
		{"gemini-4.5-xenon-high", ModelKindStandard, "gemini", "4.5", "xenon", "", "high", "standard", "xenon", 0.50},
		{"gemini-4-5-xenon-medium", ModelKindStandard, "gemini", "4.5", "xenon", "", "medium", "standard", "xenon", 0.50},
		{"gemini-3.5-flash-lite", ModelKindStandard, "gemini", "3.5", "flash-lite", "", "low", "quick", "hydrogen", 0.10},
		{"claude-opus-5-5-high", ModelKindStandard, "claude", "5.5", "opus", "", "high", "deep", "claude", 5.00},
		{"claude-sonnet-5-5-medium", ModelKindStandard, "claude", "5.5", "sonnet", "", "medium", "deep", "claude", 3.00},
		{"opus-4-6-high", ModelKindStandard, "claude", "4.6", "opus", "", "high", "deep", "claude", 5.00},
		{"opus-4-6-max", ModelKindStandard, "claude", "4.6", "opus", "", "max", "deep", "claude", 5.00},
		{"opus-4.6-medium", ModelKindStandard, "claude", "4.6", "opus", "", "medium", "deep", "claude", 5.00},
		{"sonnet-4-6-medium", ModelKindStandard, "claude", "4.6", "sonnet", "", "medium", "deep", "claude", 3.00},
		{"sonnet-4.6-high", ModelKindStandard, "claude", "4.6", "sonnet", "", "high", "deep", "claude", 3.00},
		{"opus-high", ModelKindStandard, "claude", "", "opus", "", "high", "deep", "claude", 5.00},
		{"sonnet-low", ModelKindStandard, "claude", "", "sonnet", "", "low", "deep", "claude", 3.00},
		{"gpt-oss-120b-medium", ModelKindStandard, "gpt", "", "gpt-oss-120b", "", "medium", "standard", "gpt-oss-120b", 0.50},
		{"acme-custom-fast-v2", ModelKindOpaque, "", "", "acme-custom-fast-v2", "", "", "standard", "other", 0.30},
		{"retired-low-model", ModelKindOpaque, "", "", "retired-low-model", "", "", "quick", "other", 0.10},
	}

	for _, tc := range cases {
		p := ParseModelID(tc.raw)
		if p.Kind != tc.wantKind || p.Vendor != tc.wantVend || p.Gen != tc.wantGen ||
			p.Family != tc.wantFam || p.Variant != tc.wantVar || p.Depth != tc.wantDepth {
			t.Fatalf("ParseModelID(%q) = %+v, want kind=%s vend=%s gen=%s fam=%s var=%s depth=%s",
				tc.raw, p, tc.wantKind, tc.wantVend, tc.wantGen, tc.wantFam, tc.wantVar, tc.wantDepth)
		}
		if gotT := p.CanonicalTier(); gotT != tc.wantTier {
			t.Fatalf("ParseModelID(%q).CanonicalTier() = %q, want %q", tc.raw, gotT, tc.wantTier)
		}
		if gotUI := p.UIFamily(); gotUI != tc.wantUI {
			t.Fatalf("ParseModelID(%q).UIFamily() = %q, want %q", tc.raw, gotUI, tc.wantUI)
		}
		inRate, _, _ := p.RatesPerMillion("")
		if inRate != tc.wantIn {
			t.Fatalf("ParseModelID(%q).RatesPerMillion() in=%v, want %v", tc.raw, inRate, tc.wantIn)
		}
	}
}

func TestOrchestratorAliasPhase2GuardAndCompositeDepth(t *testing.T) {
	vaultDir := t.TempDir()

	// 1. `orchestrator` / `coordinator` normalize cleanly to `heavy` (`gemini-4-neon-high`, standard bucket)
	rOrch := Resolve(vaultDir, Request{ExplicitTier: "orchestrator"})
	if rOrch.ModelID != "gemini-4-neon-high" || rOrch.CanonicalTier != "standard" || rOrch.LogicalTier != "heavy" {
		t.Fatalf("expected orchestrator alias to resolve to heavy (gemini-4-neon-high), got %+v", rOrch)
	}

	// 2. Phase 1 RFC stays deep, while Phase 2 implementation routes to standard/heavy instead of Carbon
	rRFC := Resolve(vaultDir, Request{Prompt: "Phase 1 RFC: Neon Orchestrator Mode architecture"})
	if rRFC.LogicalTier != "deep" || rRFC.ModelID != "gemini-4-carbon-high" {
		t.Fatalf("expected Phase 1 RFC to stay deep, got %+v", rRFC)
	}
	rP2 := Resolve(vaultDir, Request{Prompt: "Implement Phase 2 of RFC-0032 orchestrator routing"})
	if rP2.LogicalTier != "standard" || rP2.ModelID != "gemini-4-neon-medium" {
		t.Fatalf("expected Phase 2 implementation to route to standard, got %+v", rP2)
	}
	rP2Audit := Resolve(vaultDir, Request{Prompt: "Implement Phase 2 and run concurrency audit on race condition"})
	if rP2Audit.LogicalTier != "deep" {
		t.Fatalf("expected explicit race/concurrency audit to stay deep, got %+v", rP2Audit)
	}

	// 3. Pinning `heavy` (including composite models) never appends `-high` even when ExplicitDepth="high"
	if err := PinVaultRoutingTarget(vaultDir, "heavy", "gemini-4.5-xenon-high"); err != nil {
		t.Fatalf("pin heavy: %v", err)
	}
	rHeavyXenon := Resolve(vaultDir, Request{ExplicitTier: "heavy"})
	if rHeavyXenon.ModelID != "gemini-4.5-xenon-high" {
		t.Fatalf("expected customized heavy pin, got %+v", rHeavyXenon)
	}
	if err := PinVaultRoutingTarget(vaultDir, "heavy", "gemini-pro-orchestrator-neon"); err != nil {
		t.Fatalf("pin heavy composite: %v", err)
	}
	rHeavyComp := Resolve(vaultDir, Request{ExplicitTier: "heavy", ExplicitDepth: "high"})
	if rHeavyComp.ModelID != "gemini-pro-orchestrator-neon" || rHeavyComp.CanonicalTier != "standard" {
		t.Fatalf("expected composite pin preserved without -high suffix, got %+v", rHeavyComp)
	}
}

func TestSurgicalPinUnpinPreservesCommentsAndStepDown(t *testing.T) {
	vaultDir := t.TempDir()
	initial := "# Top header comment\nvault_version: 1\n\nrouting:\n  # Keep this routing comment\n  front_desk_model: gemini-4-hydrogen-medium\n  tiers:\n    # Tier comment\n    standard:\n      model: gemini-4-neon-medium\n      subagent_model: flash\n\napprovals:\n  # Keep approvals comment\n  ask_ttl: \"24h\"\n"
	cfgPath := filepath.Join(vaultDir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := PinVaultRoutingTarget(vaultDir, "heavy", "gemini-4-neon-xhigh"); err != nil {
		t.Fatalf("pin heavy: %v", err)
	}
	rPinned := Resolve(vaultDir, Request{ExplicitTier: "heavy"})
	if rPinned.ModelID != "gemini-4-neon-xhigh" || rPinned.Source != "vault" {
		t.Fatalf("expected pinned heavy model, got %+v", rPinned)
	}

	if err := UnpinVaultRoutingTarget(vaultDir, "", true); err != nil {
		t.Fatalf("unpin --all: %v", err)
	}
	afterBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	after := string(afterBytes)
	for _, wantComment := range []string{"# Top header comment", "# Keep this routing comment", "# Tier comment", "# Keep approvals comment", "ask_ttl: \"24h\""} {
		if !strings.Contains(after, wantComment) {
			t.Fatalf("expected comment/section %q preserved after unpin --all, got:\n%s", wantComment, after)
		}
	}
	if _, hasAny := LoadVaultRouting(vaultDir); hasAny {
		t.Fatalf("expected zero active routing pins after unpin --all, got:\n%s", after)
	}

	// StepDown checks: 80% deep -> heavy, 95% daily -> routine, explicit exempt
	inferredDeep := Resolve(vaultDir, Request{Prompt: "Phase 1 RFC design"})
	stepped1, reason1 := StepDown(vaultDir, inferredDeep, false, 0.50, 0.82)
	if stepped1.LogicalTier != "heavy" || stepped1.ModelID != "gemini-4-neon-high" || reason1 == "" {
		t.Fatalf("expected 82%% deep budget to step inferred deep down to heavy, got %+v (%q)", stepped1, reason1)
	}
	stepped2, _ := StepDown(vaultDir, inferredDeep, true, 0.99, 0.99)
	if stepped2.ModelID != "gemini-4-carbon-high" {
		t.Fatalf("expected explicitPinned=true to bypass StepDown, got %+v", stepped2)
	}
	inferredStd := Resolve(vaultDir, Request{Prompt: "Add unit test"})
	stepped3, _ := StepDown(vaultDir, inferredStd, false, 0.96, 0.20)
	if stepped3.LogicalTier != "routine" || stepped3.ModelID != "gemini-4-hydrogen-medium" {
		t.Fatalf("expected 96%% daily budget to step standard down to routine, got %+v", stepped3)
	}
}

func TestApplyExplicitDepthPreservesSuffixlessAndStripsMax(t *testing.T) {
	cases := []struct {
		model string
		depth string
		want  string
	}{
		// Suffixless single-variant/alias models are preserved verbatim
		{"auto", "high", "auto"},
		{"inherit", "high", "inherit"},
		{"acme-flash-next", "high", "acme-flash-next"},
		{"acme-custom-fast-v2", "medium", "acme-custom-fast-v2"},
		{"gemini-3.5-flash-lite", "high", "gemini-3.5-flash-lite"},
		{"gemini-pro-orchestrator-neon", "high", "gemini-pro-orchestrator-neon"},
		// Existing depth suffixes (including -max) are stripped and replaced
		{"opus-4-6-max", "high", "opus-4-6-high"},
		{"acme-deep-v2-max", "medium", "acme-deep-v2-medium"},
		{"gemini-4-neon-xhigh", "low", "gemini-4-neon-low"},
		{"claude-opus-5-5-high", "max", "claude-opus-5-5-max"},
		// Known multi-depth base stems append -<depth>
		{"gemini-4-neon", "high", "gemini-4-neon-high"},
		{"gemini-4-carbon", "medium", "gemini-4-carbon-medium"},
		{"gemini-4-hydrogen", "low", "gemini-4-hydrogen-low"},
		{"claude-opus-5-5", "high", "claude-opus-5-5-high"},
		{"claude-sonnet-5-5", "medium", "claude-sonnet-5-5-medium"},
		// Empty explicit depth preserves input verbatim
		{"gemini-4-neon-high", "", "gemini-4-neon-high"},
	}
	for _, tc := range cases {
		if got := ApplyExplicitDepth(tc.model, tc.depth); got != tc.want {
			t.Fatalf("ApplyExplicitDepth(%q, %q) = %q, want %q", tc.model, tc.depth, got, tc.want)
		}
	}

	// Vault tiers configured with suffixless aliases or -max models preserve/replace depth accurately on Resolve
	vaultDir := t.TempDir()
	cfgYAML := `routing:
  tiers:
    routine: acme-flash-next
    standard: auto
    deep: acme-deep-v2-max
`
	if err := os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := Resolve(vaultDir, Request{ExplicitTier: "standard", ExplicitDepth: "high"}); r.ModelID != "auto" {
		t.Fatalf("expected standard=auto with --depth=high to stay auto, got %+v", r)
	}
	if r := Resolve(vaultDir, Request{ExplicitTier: "routine", ExplicitDepth: "high"}); r.ModelID != "acme-flash-next" {
		t.Fatalf("expected routine=acme-flash-next with --depth=high to stay acme-flash-next, got %+v", r)
	}
	if r := Resolve(vaultDir, Request{ExplicitTier: "deep", ExplicitDepth: "medium"}); r.ModelID != "acme-deep-v2-medium" {
		t.Fatalf("expected deep=acme-deep-v2-max with --depth=medium to swap -max -> -medium, got %+v", r)
	}
	if r := Resolve(vaultDir, Request{ExplicitModel: "auto", ExplicitDepth: "high"}); r.ModelID != "auto" {
		t.Fatalf("expected explicit --model=auto --depth=high to stay auto, got %+v", r)
	}
}
