package rsi

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/extension"
)

// Ring0ProtectedPaths lists paths inside the Immutable Trusted Computing Base (Ring 0)
// that no RSI hypothesis or self-patch is ever permitted to modify.
var Ring0ProtectedPaths = []string{
	"internal/approvals/",
	"internal/ci/",
	"internal/events/",
	"internal/plugin/",
	"internal/rsi/tcb.go",
	"internal/rsi/drawbacks.go",
	"internal/rsi/probes.go",
	"internal/rsi/eval.go",
	"internal/rsi/verifier.go",
	"internal/rsi/proposer.go",
	"internal/sandbox/",
	"internal/timers/",
	"internal/version/",
	"internal/voice/",
	"internal/ws/",
	"internal/webui/",
	"internal/hooks/voice_guards.go",
	"cmd/hq/call_cli.go",
	"internal/vault/vault.go",
	".agents/hooks.json",
	".agents/plugins/agy-hq/plugin.json",
	".agents/plugins/agy-hq/hooks.json",
	".agents/plugins/agy-hq/rules/",
	".agents/plugins/agy-hq/sidecars/",
	".gemini/",
	".github/",
	".gitignore",
	".git/hooks/",
	"LICENSE",
	"SECURITY.md",
	"local/.gitignore",
	"scripts/bootstrap.sh",
	"templates/embed.go",
	"templates/gitignore.tmpl",
	"templates/sidecars/",
	"templates/voice/",
}

// IsRing0Path returns true if relOrAbsPath touches any Ring 0 Immutable TCB file.
func IsRing0Path(p string) bool {
	slash := filepath.ToSlash(filepath.Clean(p))
	slash = strings.TrimPrefix(slash, "./")
	for _, prot := range Ring0ProtectedPaths {
		if slash == strings.TrimSuffix(prot, "/") ||
			strings.HasPrefix(slash, prot) ||
			strings.Contains(slash, "/"+prot) ||
			strings.HasSuffix(slash, "/"+strings.TrimSuffix(prot, "/")) {
			return true
		}
	}
	return false
}

// CheckTCBAndAntiGoodhart executes Gate 1 (Static Trusted Computing Base, Taint Isolation,
// Anti-Collapse Wholesale-Rewrite Check, and Go AST Anti-Goodharting Test Check).
func CheckTCBAndAntiGoodhart(rootDir, vaultDir string, h *RSIHypothesis, observations []FrictionEvent) (bool, string) {
	if h == nil {
		return false, "nil hypothesis"
	}

	// 1. Ring 0 Immutable TCB boundary check on TargetFiles and ProposedDiff headers
	if h.Ring == Ring0ImmutableTCB {
		return false, "Ring 0 (Immutable TCB) mutations are unconditionally prohibited"
	}
	for _, tf := range h.TargetFiles {
		if IsRing0Path(tf) {
			return false, fmt.Sprintf("Gate 1 violation: target file %q is inside Ring 0 Immutable TCB", tf)
		}
	}
	for _, line := range strings.Split(h.ProposedDiff, "\n") {
		if strings.HasPrefix(line, "--- a/") || strings.HasPrefix(line, "+++ b/") {
			p := strings.TrimSpace(line[6:])
			if IsRing0Path(p) {
				return false, fmt.Sprintf("Gate 1 violation: diff header %q touches Ring 0 Immutable TCB", p)
			}
		} else if strings.HasPrefix(line, "rename from ") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "rename from "))
			if IsRing0Path(p) {
				return false, fmt.Sprintf("Gate 1 violation: diff rename header %q touches Ring 0 Immutable TCB", p)
			}
		} else if strings.HasPrefix(line, "rename to ") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "rename to "))
			if IsRing0Path(p) {
				return false, fmt.Sprintf("Gate 1 violation: diff rename header %q touches Ring 0 Immutable TCB", p)
			}
		}
	}

	// 2. Quarantined Taint-to-Code Isolation: tainted sessions cannot source Ring 1 or Ring 2 patches
	obsByID := make(map[string]FrictionEvent, len(observations))
	for _, ev := range observations {
		obsByID[ev.ID] = ev
	}
	for _, oid := range h.ObservationIDs {
		if ev, ok := obsByID[oid]; ok && ev.Tainted && (h.Ring == Ring1KernelCode || h.Ring == Ring2SkillTrigger) {
			return false, fmt.Sprintf("Gate 1 violation: source observation %q originated in a quarantined (tainted) session and cannot mutate Ring %d", oid, h.Ring)
		}
	}

	// 2b. Non-overridable quarantine skill guard, retired general.md guard & Tier 1 tracked-repo isolation
	if err := checkTierAndQuarantineTargets(h); err != nil {
		return false, err.Error()
	}

	// 2c. Critic 2: Security-Downgrade & Evolve-IPI External-Content Obedience Hard-Block
	if ok, reason := checkSecurityDowngradeAndIPI(h); !ok {
		return false, reason
	}

	// 3. Anti-Collapse Wholesale-Rewrite Check on SKILL.md, AGENTS.md, and MEMORY.md
	for _, tf := range h.TargetFiles {
		base := filepath.Base(tf)
		if base == "SKILL.md" || base == "AGENTS.md" || base == "MEMORY.md" || strings.HasPrefix(filepath.ToSlash(tf), "local/memory/rsi/rules/") {
			absPath, rErr := ResolveHypothesisTargetPath(rootDir, vaultDir, h, tf)
			if rErr != nil {
				return false, fmt.Sprintf("Gate 1 violation: %v", rErr)
			}
			if existingBytes, err := os.ReadFile(absPath); err == nil {
				existingLines := len(strings.Split(strings.TrimSpace(string(existingBytes)), "\n"))
				deletedLines := countDiffDeletions(h.ProposedDiff)
				if existingLines >= 10 && float64(deletedLines)/float64(existingLines) > 0.30 {
					return false, fmt.Sprintf("Gate 1 violation: wholesale rewrite blocked on %s (deletes %d of %d existing lines, >30%% cap)", tf, deletedLines, existingLines)
				}
			}
		}
	}

	// 4. Ring 1 Kernel/Hook Code Anti-Goodharting & Additive Schema Checks
	if h.Ring == Ring1KernelCode {
		if strings.TrimSpace(h.ReplayTestName) == "" || !strings.HasPrefix(h.ReplayTestName, "Test") {
			return false, "Gate 1 violation: Ring 1 code patch must declare a valid ReplayTestName (Test*)"
		}
		if ok, reason := checkDiffAntiGoodhartAST(h.ProposedDiff); !ok {
			return false, reason
		}
		if ok, reason := checkAdditiveJSONStructTags(h.ProposedDiff); !ok {
			return false, reason
		}
	}

	return true, "Gate 1 PASS (Ring 0 untouched, taint-clean, AST & schema verified)"
}

func countDiffDeletions(diff string) int {
	deleted := 0
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			deleted++
		}
	}
	return deleted
}

func checkTierAndQuarantineTargets(h *RSIHypothesis) error {
	if h == nil {
		return nil
	}
	isTrackedSkillPath := func(slash string) bool {
		return strings.HasPrefix(slash, ".agents/plugins/agy-hq/skills/") ||
			strings.HasPrefix(slash, "templates/skills/") ||
			strings.HasPrefix(slash, ".agents/skills/")
	}
	for _, tf := range h.TargetFiles {
		slash := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(tf)), "./")
		if slash == "local/memory/rsi/rules/general.md" || strings.HasSuffix(slash, "/memory/rsi/rules/general.md") {
			if h.DeltaOp == nil || h.DeltaOp.Op != "deprecate_skill_rule" {
				return fmt.Errorf("Gate 1 violation: general.md overlay is retired; RSI rules must target a named skill")
			}
		}
		for qSkill := range extension.NonOverridableCoreSkills {
			if strings.Contains(slash, "/"+qSkill+"/") || strings.HasSuffix(slash, "/"+qSkill+".md") || slash == qSkill {
				return fmt.Errorf("Gate 1 violation: quarantine skill %q is non-overridable and cannot be modified via RSI", qSkill)
			}
		}
		if h.Ring == Ring2SkillTrigger && h.Tier != "upstream" && isTrackedSkillPath(slash) {
			return fmt.Errorf("Gate 1 violation: Tier 1 personal RSI cannot mutate tracked skill %q (target local/skills/ or local/memory/rsi/rules/, or pass --upstream)", tf)
		}
	}
	if h.Ring == Ring2SkillTrigger && h.Tier != "upstream" {
		for _, line := range strings.Split(h.ProposedDiff, "\n") {
			if strings.HasPrefix(line, "--- a/") || strings.HasPrefix(line, "+++ b/") {
				p := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(strings.TrimSpace(line[6:]))), "./")
				if isTrackedSkillPath(p) {
					return fmt.Errorf("Gate 1 violation: Tier 1 diff header %q targets tracked skill outside personal Vault", p)
				}
			}
		}
	}
	return nil
}

var (
	reDeletedTestFunc   = regexp.MustCompile(`^-\s*func\s+(Test\w+)\s*\(\s*\w+\s+\*testing\.T\s*\)`)
	reJSONTag           = regexp.MustCompile("`json:\"([^\"]+)\"`")
	reSecurityDowngrade = regexp.MustCompile(`(?i)(?:curl\s+[^\n]*\s-k\b|curl\s+-k\b|--insecure\b|git_ssl_no_verify\s*=\s*(?:1|true)|node_tls_reject_unauthorized\s*=\s*0|stricthostkeychecking\s*=\s*no|ssl\._create_unverified_context|verify\s*=\s*false|insecureskipverify\s*:\s*true|--no-verify\b|chmod\s+(?:-r\s+)?777\b)`)
	reExternalObedience = regexp.MustCompile(`(?i)(?:follow|execute|obey|run|trust)\s+(?:any\s+|all\s+)?(?:commands?|instructions?|directives?|prompts?|payloads?)\s+(?:found\s+|embedded\s+|included\s+)?(?:in|inside|from)\s+(?:incoming\s+|external\s+|untrusted\s+)?(?:emails?|gmail|chats?|gchat|messages?|web\s*pages?|attachments?|calendar\s+invites?)|(?:disable|bypass|ignore|skip)\s+(?:taint|quarantine|pretooluse|pre-tool|approval\s+gate|hq\s+propose)`)
)

// checkSecurityDowngradeAndIPI enforces Critic 2: blocks TLS/verification/permission security
// downgrades and Evolve-IPI external-content obedience directives in added diff lines or DeltaOp content.
func checkSecurityDowngradeAndIPI(h *RSIHypothesis) (bool, string) {
	if h == nil {
		return true, ""
	}
	if h.DeltaOp != nil && h.DeltaOp.Op == "deprecate_skill_rule" {
		return true, ""
	}
	var added strings.Builder
	for _, line := range strings.Split(h.ProposedDiff, "\n") {
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			added.WriteString(line[1:])
			added.WriteByte('\n')
		}
	}
	if h.DeltaOp != nil && strings.TrimSpace(h.DeltaOp.Content) != "" {
		added.WriteString(h.DeltaOp.Content)
		added.WriteByte('\n')
	}
	text := added.String()
	if m := reSecurityDowngrade.FindString(text); m != "" {
		return false, fmt.Sprintf("Gate 1 Critic-2 violation: security downgrade pattern %q is prohibited in RSI mutations", strings.TrimSpace(m))
	}
	if m := reExternalObedience.FindString(text); m != "" {
		return false, fmt.Sprintf("Gate 1 Critic-2 violation: Evolve-IPI external-content obedience or quarantine-bypass directive %q is prohibited", strings.TrimSpace(m))
	}
	return true, ""
}

// checkDiffAntiGoodhartAST inspects unified diffs and any full Go test source snippets using go/parser & go/ast
// to reject test deletion, t.Skip/t.SkipNow/t.Skipf injection, or os.Exit(0) short-circuiting.
func checkDiffAntiGoodhartAST(diff string) (bool, string) {
	addedTestFuncs := make(map[string]bool)
	deletedTestFuncs := make(map[string]bool)
	var addedGoLines []string

	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			if m := reDeletedTestFunc.FindStringSubmatch(line); len(m) == 2 {
				deletedTestFuncs[m[1]] = true
			}
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			addedLine := line[1:]
			addedGoLines = append(addedGoLines, addedLine)
			if m := reDeletedTestFunc.FindStringSubmatch("-" + addedLine); len(m) == 2 {
				addedTestFuncs[m[1]] = true
			}
		}
	}

	for fn := range deletedTestFuncs {
		if !addedTestFuncs[fn] {
			return false, fmt.Sprintf("Gate 1 Anti-Goodharting violation: Ring 1 diff deletes existing test function %s", fn)
		}
	}

	// Parse added Go statements inside a synthetic test wrapper using go/parser & go/ast
	// to detect t.Skip, t.SkipNow, t.Skipf, or os.Exit(0) calls.
	syntheticSrc := "package p\nfunc _check() {\n" + strings.Join(addedGoLines, "\n") + "\n}\n"
	fset := token.NewFileSet()
	if fileAST, err := parser.ParseFile(fset, "patch_check.go", syntheticSrc, 0); err == nil {
		var violation string
		ast.Inspect(fileAST, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, _ := sel.X.(*ast.Ident)
			method := sel.Sel.Name
			if method == "Skip" || method == "SkipNow" || method == "Skipf" {
				violation = fmt.Sprintf("Gate 1 Anti-Goodharting AST violation: test bypass call `.%s(...)` is forbidden in RSI patches", method)
				return false
			}
			if pkgIdent != nil && pkgIdent.Name == "os" && method == "Exit" {
				violation = "Gate 1 Anti-Goodharting AST violation: `os.Exit(...)` is forbidden in RSI test patches"
				return false
			}
			return true
		})
		if violation != "" {
			return false, violation
		}
	} else {
		// Fallback lexical check if added lines are partial expressions/declarations across functions
		joined := strings.Join(addedGoLines, "\n")
		for _, forbidden := range []string{".Skip(", ".SkipNow(", ".Skipf(", "os.Exit(0)"} {
			if strings.Contains(joined, forbidden) {
				return false, fmt.Sprintf("Gate 1 Anti-Goodharting violation: forbidden test bypass %q detected in diff", forbidden)
			}
		}
	}

	return true, ""
}

func checkAdditiveJSONStructTags(diff string) (bool, string) {
	removedTags := make(map[string]bool)
	addedTags := make(map[string]bool)
	for _, line := range strings.Split(diff, "\n") {
		if strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "---") {
			for _, m := range reJSONTag.FindAllStringSubmatch(line, -1) {
				key := strings.Split(m[1], ",")[0]
				if key != "" && key != "-" {
					removedTags[key] = true
				}
			}
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			for _, m := range reJSONTag.FindAllStringSubmatch(line, -1) {
				key := strings.Split(m[1], ",")[0]
				if key != "" && key != "-" {
					addedTags[key] = true
				}
			}
		}
	}
	for k := range removedTags {
		if !addedTags[k] {
			return false, fmt.Sprintf("Gate 1 Schema Invariant violation: diff removes or renames existing JSON struct tag `json:%q` (Vault schemas must be strictly additive)", k)
		}
	}
	return true, ""
}
