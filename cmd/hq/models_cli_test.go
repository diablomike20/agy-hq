package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/zjshen14/agy-hq/internal/kernel"
)

func TestModelsCLIUsesVaultAwareCanonicalTierAndUnprefixedClaudeFamily(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-models-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	vaultDir := t.TempDir()
	cfgYAML := `routing:
  front_desk_model: acme-lite-v1
  fallback_on_429: acme-deep-v2-medium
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

	// Seed a stale cached catalog snapshot (written before Vault mapping / parser update)
	// to verify `hq models --json` re-derives Vault-aware tiers and Claude families cleanly.
	runtimeDir := filepath.Join(vaultDir, "private", "runtime")
	if err := os.MkdirAll(runtimeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	snap := kernel.ModelCatalogSnapshot{
		UpdatedAt: "2026-11-30T00:00:00Z",
		Models: []kernel.CatalogModelEntry{
			{ModelID: "acme-deep-v2-high", Enum: "MODEL_ACME_DEEP_HIGH", Family: "other", Tier: "standard"},
			{ModelID: "acme-deep-v2-max", Enum: "MODEL_ACME_DEEP_MAX", Family: "other", Tier: "standard"},
			{ModelID: "acme-lite-v1", Enum: "MODEL_ACME_LITE_V1", Family: "other", Tier: "standard"},
			{ModelID: "acme-flash-next", Enum: "MODEL_ACME_FLASH_NEXT", Family: "hydrogen", Tier: "standard"},
			{ModelID: "opus-4-6-max", Enum: "MODEL_OPUS_46_MAX", Family: "carbon", Tier: "deep"},
			{ModelID: "sonnet-4-6-medium", Enum: "MODEL_SONNET_46_MED", Family: "carbon", Tier: "deep"},
		},
	}
	snapBytes, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "models_catalog.json"), snapBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(binPath, "models", "--json")
	cmd.Env = append(os.Environ(),
		"HQ_VAULT_DIR="+vaultDir,
		"HQ_DISABLE_LS=1",
		"HQ_BRAIN_DIR="+filepath.Join(t.TempDir(), "brain"),
	)
	outBytes, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hq models --json failed: %v\n%s", err, string(outBytes))
	}

	var payload struct {
		Routing       []modelTierStatusRow    `json:"routing"`
		CatalogSource string                  `json:"catalogSource"`
		Models        []modelCatalogStatusRow `json:"models"`
	}
	if err := json.Unmarshal(outBytes, &payload); err != nil {
		t.Fatalf("unmarshal hq models --json: %v\n%s", err, string(outBytes))
	}
	if payload.CatalogSource != "cached_catalog" {
		t.Fatalf("expected catalogSource=cached_catalog, got %q", payload.CatalogSource)
	}

	routingByTarget := make(map[string]modelTierStatusRow, len(payload.Routing))
	for _, r := range payload.Routing {
		routingByTarget[r.Target] = r
	}
	if r := routingByTarget["front_desk_model"]; r.ModelID != "acme-lite-v1" || r.CanonicalTier != "quick" {
		t.Fatalf("expected front_desk_model acme-lite-v1 -> quick, got %+v", r)
	}
	if r := routingByTarget["fallback_on_429"]; r.ModelID != "acme-deep-v2-medium" || r.CanonicalTier != "deep" {
		t.Fatalf("expected fallback_on_429 acme-deep-v2-medium -> deep, got %+v", r)
	}

	catByID := make(map[string]modelCatalogStatusRow, len(payload.Models))
	for _, m := range payload.Models {
		catByID[m.ModelID] = m
	}
	if m := catByID["acme-deep-v2-high"]; m.Tier != "deep" {
		t.Fatalf("expected catalog acme-deep-v2-high -> deep, got %+v", m)
	}
	if m := catByID["acme-deep-v2-max"]; m.Tier != "deep" {
		t.Fatalf("expected catalog acme-deep-v2-max -> deep, got %+v", m)
	}
	if m := catByID["acme-lite-v1"]; m.Tier != "quick" {
		t.Fatalf("expected catalog acme-lite-v1 -> quick, got %+v", m)
	}
	if m := catByID["opus-4-6-max"]; m.Family != "claude" || m.Tier != "deep" {
		t.Fatalf("expected catalog opus-4-6-max -> claude/deep, got %+v", m)
	}
	if m := catByID["sonnet-4-6-medium"]; m.Family != "claude" || m.Tier != "deep" {
		t.Fatalf("expected catalog sonnet-4-6-medium -> claude/deep, got %+v", m)
	}
}
