package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/routing"
)

type modelTierStatusRow struct {
	Target        string `json:"target"`
	ModelID       string `json:"modelId"`
	CanonicalTier string `json:"canonicalTier"`
	Source        string `json:"source"`
	BuiltinModel  string `json:"builtinModel"`
}

type modelCatalogStatusRow struct {
	ModelID        string  `json:"modelId"`
	Label          string  `json:"label,omitempty"`
	Enum           string  `json:"enum"`
	Family         string  `json:"family,omitempty"`
	Tier           string  `json:"tier,omitempty"`
	Turns7d        int     `json:"turns7d,omitempty"`
	Uncached7d     int64   `json:"uncached7d,omitempty"`
	CacheHitRatio7 float64 `json:"cacheHitRatio7d,omitempty"`
}

func runModelsCLI(vaultDir string, args []string) {
	denyIfCallerTainted(vaultDir, "models")
	sub := "list"
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = strings.ToLower(strings.TrimSpace(args[0]))
		rest = args[1:]
	}

	switch sub {
	case "list", "status":
		fs := flag.NewFlagSet("models list", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		vaultCfg, hasVaultCfg := routing.LoadVaultRouting(vaultDir)
		classifier := routing.NewTierClassifier(vaultDir)
		fdModel := routing.BuiltinDefaultModel("front_desk_model")
		fdSource := "builtin"
		if hasVaultCfg && strings.TrimSpace(vaultCfg.FrontDeskModel) != "" {
			fdModel = strings.TrimSpace(vaultCfg.FrontDeskModel)
			fdSource = "vault"
		}
		fbModel := routing.BuiltinDefaultModel("fallback_on_429")
		fbSource := "builtin"
		if hasVaultCfg && strings.TrimSpace(vaultCfg.FallbackOn429) != "" {
			fbModel = strings.TrimSpace(vaultCfg.FallbackOn429)
			fbSource = "vault"
		}

		tierRows := []modelTierStatusRow{
			{
				Target:        "front_desk_model",
				ModelID:       fdModel,
				CanonicalTier: classifier.CanonicalTier(fdModel),
				Source:        fdSource,
				BuiltinModel:  routing.BuiltinDefaultModel("front_desk_model"),
			},
		}
		for _, t := range []string{"quick", "routine", "standard", "heavy", "deep_routine", "deep"} {
			res := routing.Resolve(vaultDir, routing.Request{ExplicitTier: t})
			tierRows = append(tierRows, modelTierStatusRow{
				Target:        t,
				ModelID:       res.ModelID,
				CanonicalTier: res.CanonicalTier,
				Source:        res.Source,
				BuiltinModel:  routing.BuiltinDefaultModel(t),
			})
		}
		tierRows = append(tierRows, modelTierStatusRow{
			Target:        "fallback_on_429",
			ModelID:       fbModel,
			CanonicalTier: classifier.CanonicalTier(fbModel),
			Source:        fbSource,
			BuiltinModel:  routing.BuiltinDefaultModel("fallback_on_429"),
		})

		catEntries, catSource, catUpdatedAt := kernel.ListCatalogModels(vaultDir)
		statsByModel := make(map[string]obs.BucketMetrics)
		if rep, err := obs.BuildSummaryReport(vaultDir, "7d", "model", time.Now()); err == nil && rep != nil {
			for _, b := range rep.Buckets {
				statsByModel[strings.ToLower(strings.TrimSpace(b.Key))] = b
			}
		}

		catRows := make([]modelCatalogStatusRow, 0, len(catEntries))
		for _, c := range catEntries {
			row := modelCatalogStatusRow{
				ModelID: c.ModelID,
				Label:   c.Label,
				Enum:    c.Enum,
				Family:  c.Family,
				Tier:    classifier.CanonicalTier(c.ModelID),
			}
			if b, ok := statsByModel[strings.ToLower(strings.TrimSpace(c.ModelID))]; ok {
				row.Turns7d = b.Rollup.TurnCount
				row.Uncached7d = b.Rollup.UncachedTokens
				row.CacheHitRatio7 = b.Rollup.CacheHitRatio
			}
			catRows = append(catRows, row)
		}

		if *asJSON {
			printJSON(map[string]interface{}{
				"routing":          tierRows,
				"catalogSource":    catSource,
				"catalogUpdatedAt": catUpdatedAt,
				"models":           catRows,
			})
			return
		}

		fmt.Println("HQ Active Model Routing (Built-ins -> Trusted Packs -> Vault Overrides)")
		fmt.Println(strings.Repeat("─", 84))
		fmt.Printf("  %-18s %-28s %-10s %-14s %s\n", "TARGET", "EFFECTIVE_MODEL", "BUCKET", "SOURCE", "BUILTIN_DEFAULT")
		for _, r := range tierRows {
			fmt.Printf("  %-18s %-28s %-10s %-14s %s\n", r.Target, r.ModelID, r.CanonicalTier, r.Source, r.BuiltinModel)
		}
		catHeader := fmt.Sprintf("\nAntigravity Model Catalog (%d models · source=%s", len(catRows), catSource)
		if catUpdatedAt != "" {
			catHeader += " · updated=" + catUpdatedAt
		}
		catHeader += ")"
		fmt.Println(catHeader)
		fmt.Println(strings.Repeat("─", 84))
		fmt.Printf("  %-28s %-12s %-10s %7s %10s %8s\n", "MODEL_ID", "FAMILY", "BUCKET", "7D_TRN", "7D_UNCACH", "7D_CHR")
		for _, c := range catRows {
			chrStr := "-"
			uncStr := "-"
			if c.Turns7d > 0 {
				chrStr = fmt.Sprintf("%.1f%%", c.CacheHitRatio7*100.0)
				uncStr = obs.FormatTokensCompact(c.Uncached7d)
			}
			fmt.Printf("  %-28s %-12s %-10s %7d %10s %8s\n", c.ModelID, c.Family, c.Tier, c.Turns7d, uncStr, chrStr)
		}

	case "pin", "set":
		if len(rest) < 2 {
			fmt.Fprintln(os.Stderr, "usage: hq models pin <quick|routine|standard|heavy|deep-medium|deep|front_desk_model|fallback_on_429> <model-id>")
			os.Exit(1)
		}
		target, modelID := rest[0], rest[1]
		if err := routing.PinVaultRoutingTarget(vaultDir, target, modelID); err != nil {
			fmt.Fprintf(os.Stderr, "hq models pin error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Pinned routing target %q -> %s in config.yaml\n", target, modelID)

	case "unpin", "reset":
		fs := flag.NewFlagSet("models unpin", flag.ExitOnError)
		allFlag := fs.Bool("all", false, "Remove all routing overrides so every tier tracks built-in defaults")
		var pos []string
		var flags []string
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				flags = append(flags, a)
			} else {
				pos = append(pos, a)
			}
		}
		_ = fs.Parse(flags)
		if !*allFlag && len(pos) < 1 {
			fmt.Fprintln(os.Stderr, "usage: hq models unpin <tier|front_desk_model|fallback_on_429|--all>")
			os.Exit(1)
		}
		target := ""
		if len(pos) > 0 {
			target = pos[0]
		}
		if err := routing.UnpinVaultRoutingTarget(vaultDir, target, *allFlag); err != nil {
			fmt.Fprintf(os.Stderr, "hq models unpin error: %v\n", err)
			os.Exit(1)
		}
		if *allFlag {
			fmt.Println("Cleared all routing overrides in config.yaml (all tiers now track built-in defaults)")
		} else {
			fmt.Printf("Unpinned routing target %q (reverted to built-in default %s)\n", target, routing.BuiltinDefaultModel(target))
		}

	default:
		fmt.Fprintf(os.Stderr, "unknown models subcommand %q (expected list, pin, or unpin)\n", sub)
		os.Exit(1)
	}
}
