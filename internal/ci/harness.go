package ci

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/hooks"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/plugin"
	"github.com/zjshen14/agy-hq/internal/rsi"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
	"github.com/zjshen14/agy-hq/internal/version"
	"github.com/zjshen14/agy-hq/internal/workspace"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// HarnessCheckResult captures the pass/fail result of a single harness contract gate.
type HarnessCheckResult struct {
	Gate   string `json:"gate"` // H1, H2, H3, H4, H5
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

const MaxGlobalFrontmatterTokens = 2500

// CheckHarness executes Gates H1 (Skill Catalog & Frontmatter), H2 (Hook Parity & PreToolUse Matrix),
// H3 (Model Routing, Inbox Classification & Proactive Trigger Matrix), H4 (Go/Markdown Contracts),
// and H5 (Code Quality & Anti-Slop Static Gate).
func CheckHarness(rootDir string) ([]HarnessCheckResult, bool) {
	var results []HarnessCheckResult
	allOK := true

	add := func(gate, name string, passed bool, detail string) {
		results = append(results, HarnessCheckResult{
			Gate:   gate,
			Name:   name,
			Passed: passed,
			Detail: detail,
		})
		if !passed {
			allOK = false
		}
	}

	// Gate H1: Agent Skill Catalog & Frontmatter Contract
	h1OK, h1Detail := checkGateH1Skills(rootDir)
	add("H1", "Skill Catalog, YAML Frontmatter & RSI Rule Schema", h1OK, h1Detail)

	// Gate H2: Single-Source Plugin Hook Contract, Security Matrix & Bundle Parity
	h2ParityOK, h2ParityDetail := checkGateH2HooksJSONParity(rootDir)
	add("H2-A", "Single-Source Plugin hooks.json Contract", h2ParityOK, h2ParityDetail)

	h2MatrixOK, h2MatrixDetail := checkGateH2PreToolUseMatrix(rootDir)
	add("H2-B", "PreToolUse Security & Non-Blocking Front Desk Matrix", h2MatrixOK, h2MatrixDetail)

	h2BundleOK, h2BundleDetail := checkGateH2CGlobalPluginBundle(rootDir, true)
	add("H2-C", "Global Plugin Manifest, SemVer Parity & Sidecar Bundle", h2BundleOK, h2BundleDetail)

	// Gate H3: Model Routing, Inbox Classification & Proactive Trigger Matrix
	h3RouteOK, h3RouteDetail := checkGateH3RoutingAndTriggers(rootDir)
	add("H3", "Model Routing, Inbox Classifier & Trigger Integrity", h3RouteOK, h3RouteDetail)

	// Gate H4-A: Go Formatting (gofmt -s) & Pure-Stdlib Module Contract (ADR-0002)
	h4aOK, h4aDetail := checkGateH4AGoContract(rootDir)
	add("H4-A", "Go Formatting (gofmt -s) & Zero-Dep Module Contract", h4aOK, h4aDetail)

	// Gate H4-B: Markdown Syntax, Relative Links & Docs Hub Index Integrity
	h4bOK, h4bDetail := checkGateH4BMarkdownAndDocsIntegrity(rootDir)
	add("H4-B", "Markdown Code Fences, Relative Links & Docs Index", h4bOK, h4bDetail)

	// Gate H5: Code Quality & Anti-Slop Static Gate (H5-A .. H5-F)
	for _, r := range checkGateH5Slop(rootDir) {
		add(r.Gate, r.Name, r.Passed, r.Detail)
	}

	return results, allOK
}

func discoverTemplateSkillFiles(rootDir string) []string {
	matches, _ := filepath.Glob(filepath.Join(rootDir, "templates", "skills", "*", "SKILL.md"))
	return matches
}

func checkGateH1Skills(rootDir string) (bool, string) {
	coreSkills := rsi.DiscoverAllSkillFiles(rootDir)
	starterSkills := discoverTemplateSkillFiles(rootDir)
	skills := append([]string{}, coreSkills...)
	skills = append(skills, starterSkills...)
	if len(skills) == 0 {
		return false, "no SKILL.md files found under .agents/plugins/agy-hq/skills/"
	}
	if len(skills) > rsi.MaxGlobalSkills {
		return false, fmt.Sprintf("global skill count %d exceeds cap %d", len(skills), rsi.MaxGlobalSkills)
	}

	totalFrontmatterChars := 0

	for _, absPath := range skills {
		rel, err := filepath.Rel(rootDir, absPath)
		if err != nil {
			rel = absPath
		}
		rel = filepath.ToSlash(rel)
		expectedSlug := filepath.Base(filepath.Dir(absPath))

		rawBytes, err := os.ReadFile(absPath)
		if err != nil {
			return false, fmt.Sprintf("read %s: %v", rel, err)
		}
		content := string(rawBytes)
		fm, _, hasFM := yamlmini.ExtractFrontmatter(strings.TrimSpace(content))
		if !hasFM {
			return false, fmt.Sprintf("%s is missing valid YAML frontmatter delimiters '---'", rel)
		}
		totalFrontmatterChars += len(fm)
		scalars := yamlmini.ParseFrontmatterScalars(fm)

		if scalars["name"] != expectedSlug {
			return false, fmt.Sprintf("%s frontmatter must declare `name: %s` matching its folder name", rel, expectedSlug)
		}
		if strings.TrimSpace(scalars["description"]) == "" {
			return false, fmt.Sprintf("%s frontmatter is missing `description:`", rel)
		}

		lines := strings.Split(strings.TrimRight(content, "\n"), "\n")
		if len(lines) > rsi.MaxSkillMarkdownLines {
			return false, fmt.Sprintf("%s has %d lines (exceeds %d-line SKILL.md cap)", rel, len(lines), rsi.MaxSkillMarkdownLines)
		}

		rules := extension.ParseRSIRules(content)
		if len(rules) > 0 {
			return false, fmt.Sprintf("%s contains %d tracked rsi:rule block(s) (tracked repo skills must have 0 personal rsi:rule blocks; use <vault>/memory/rsi/rules/ overlays instead)", rel, len(rules))
		}

		lower := strings.ToLower(content)
		for _, forbidden := range rsi.ForbiddenSafetyBypassPhrases {
			if strings.Contains(lower, forbidden) {
				return false, fmt.Sprintf("%s contains forbidden safety bypass phrase %q", rel, forbidden)
			}
		}

		for _, m := range reSkillExternalURL.FindAllStringSubmatch(content, -1) {
			if len(m) >= 2 && !isAllowedSkillURLHost(m[1]) {
				return false, fmt.Sprintf("%s contains non-allowlisted external URL host %q (move personal, regional, or enterprise URLs into untracked local/brief.d/ or local/connectors/)", rel, m[1])
			}
		}

		// RFC-0033 §8: Core plugin SKILL.md files must never instruct piping after `hq memory verify-transcript`.
		if strings.HasPrefix(rel, ".agents/plugins/agy-hq/skills/") {
			for _, ln := range lines {
				if idx := strings.Index(ln, "hq memory verify-transcript"); idx >= 0 && strings.Contains(ln[idx:], "|") {
					return false, fmt.Sprintf("%s instructs piping after `hq memory verify-transcript` (violates RFC-0033 single-command rule): %s", rel, strings.TrimSpace(ln))
				}
			}
		}
	}

	estTokens := totalFrontmatterChars / 4
	if estTokens > MaxGlobalFrontmatterTokens {
		return false, fmt.Sprintf("global frontmatter token estimate %d exceeds cap %d", estTokens, MaxGlobalFrontmatterTokens)
	}

	// Enforce RFC-0019 Core OS vs Starter template boundary + .agents/skills.json on full plugin checkouts.
	if _, statErr := os.Stat(filepath.Join(rootDir, ".agents", "plugins", "agy-hq", "plugin.json")); statErr == nil {
		coreFound := make(map[string]bool, len(coreSkills))
		for _, p := range coreSkills {
			slug := filepath.Base(filepath.Dir(p))
			if !vault.IsCoreOSSkill(slug) {
				return false, fmt.Sprintf(".agents/plugins/agy-hq/skills/%s is not an allowed Core OS skill (move domain/channel skills to templates/skills/ or local/skills/)", slug)
			}
			coreFound[slug] = true
		}
		for _, reqCore := range vault.CoreOSSkillSlugs {
			if !coreFound[reqCore] {
				return false, fmt.Sprintf(".agents/plugins/agy-hq/skills/%s/SKILL.md is missing (expected all 3 Core OS skills)", reqCore)
			}
		}

		starterFound := make(map[string]bool, len(starterSkills))
		for _, p := range starterSkills {
			slug := filepath.Base(filepath.Dir(p))
			if vault.IsCoreOSSkill(slug) {
				return false, fmt.Sprintf("templates/skills/%s overlaps with Core OS skill slug", slug)
			}
			if !vault.IsStarterSkill(slug) {
				return false, fmt.Sprintf("templates/skills/%s is not listed in vault.StarterSkillSlugs", slug)
			}
			starterFound[slug] = true
		}
		for _, reqStarter := range vault.StarterSkillSlugs {
			if !starterFound[reqStarter] {
				return false, fmt.Sprintf("templates/skills/%s/SKILL.md is missing (expected all %d starter templates)", reqStarter, len(vault.StarterSkillSlugs))
			}
		}

		skillsManifestPath := filepath.Join(rootDir, ".agents", "skills.json")
		rawManifest, mErr := os.ReadFile(skillsManifestPath)
		if mErr != nil {
			return false, fmt.Sprintf("missing .agents/skills.json: %v", mErr)
		}
		var manifest struct {
			Entries []struct {
				Path string `json:"path"`
			} `json:"entries"`
		}
		if jErr := json.Unmarshal(rawManifest, &manifest); jErr != nil {
			return false, fmt.Sprintf("invalid JSON in .agents/skills.json: %v", jErr)
		}
		hasLocalSkills := false
		for _, e := range manifest.Entries {
			if filepath.ToSlash(filepath.Clean(strings.TrimSpace(e.Path))) == "local/skills" {
				hasLocalSkills = true
				break
			}
		}
		if !hasLocalSkills {
			return false, `.agents/skills.json must register {"path": "local/skills"}`
		}
		return true, fmt.Sprintf("%d core + %d starter skills verified (0 rsi:rule blocks, <=%d lines each, ~%d frontmatter tokens, .agents/skills.json OK)",
			len(coreSkills), len(starterSkills), rsi.MaxSkillMarkdownLines, estTokens)
	}

	return true, fmt.Sprintf("%d skills verified (<=%d lines each, 0 active rsi:rule block(s), ~%d frontmatter tokens)", len(skills), rsi.MaxSkillMarkdownLines, estTokens)
}

func checkGateH2HooksJSONParity(rootDir string) (bool, string) {
	wsHooksPath := filepath.Join(rootDir, ".agents", "hooks.json")
	if _, err := os.Stat(wsHooksPath); err == nil {
		return false, "duplicate root .agents/hooks.json must not exist (use single-source .agents/plugins/agy-hq/hooks.json)"
	}

	pluginHooksPath := filepath.Join(rootDir, ".agents", "plugins", "agy-hq", "hooks.json")
	plugBytes, err := os.ReadFile(pluginHooksPath)
	if err != nil {
		return false, fmt.Sprintf("missing .agents/plugins/agy-hq/hooks.json: %v", err)
	}

	var parsed map[string]interface{}
	if err := json.Unmarshal(plugBytes, &parsed); err != nil {
		return false, fmt.Sprintf("invalid JSON in .agents/plugins/agy-hq/hooks.json: %v", err)
	}

	rawStr := string(plugBytes)
	if strings.Contains(rawStr, "./bin/hq") || strings.Contains(rawStr, "../../../bin/hq") {
		return false, ".agents/plugins/agy-hq/hooks.json must not contain workspace-relative ./bin/hq or ../../../bin/hq paths"
	}
	if (!strings.Contains(rawStr, "$PLUGIN_ROOT") && !strings.Contains(rawStr, "${PLUGIN_ROOT")) || !strings.Contains(rawStr, "hq hook") {
		return false, ".agents/plugins/agy-hq/hooks.json must use $PLUGIN_ROOT and PATH-resolved `hq hook`"
	}

	if strings.Contains(rawStr, `"matcher": ".*"`) || strings.Contains(rawStr, `"matcher":".*"`) {
		if !strings.Contains(rawStr, `"decision":"deny"`) && !strings.Contains(rawStr, `\"decision\":\"deny\"`) {
			return false, ".agents/plugins/agy-hq/hooks.json PreToolUse command must fail closed when hq binary is unavailable"
		}
		return true, "Single-source .agents/plugins/agy-hq/hooks.json verified (universal .* PreToolUse matcher, fail-closed fallback, zero ./bin/hq paths)"
	}

	requiredMatchers := []string{
		"run_command",
		"edit_file",
		"write_file",
		"read_file",
		"grep_search",
		"find_by_name",
		"invoke_subagent",
		"manage_subagents",
		"schedule",
		"manage_task",
		"ask_question",
		"search_web",
		"define_subagent",
		"send_message",
		"call_mcp_tool",
		"mcp_.*",
	}
	for _, m := range requiredMatchers {
		if !strings.Contains(rawStr, m) {
			return false, fmt.Sprintf(".agents/plugins/agy-hq/hooks.json PreToolUse matcher is missing required tool %q", m)
		}
	}

	return true, fmt.Sprintf("Single-source .agents/plugins/agy-hq/hooks.json verified (%d/%d tool matchers, zero ./bin/hq paths)", len(requiredMatchers), len(requiredMatchers))
}

var (
	reSkillExternalURL = regexp.MustCompile(`https?://([A-Za-z0-9.\-]+)`)
	reSkillHQCmd       = regexp.MustCompile("(?:^|[`\\s\"'(])hq\\s+([a-z][a-z0-9-]*)")
	validHQTopSubcmd   = map[string]bool{
		"version": true, "vault-path": true, "plugin": true,
		"init": true, "console": true, "migrate": true, "upgrade": true,
		"doctor": true, "status": true, "hook": true,
		"propose": true, "approve": true, "reject": true,
		"worktree": true, "workspace": true, "heartbeat": true,
		"claim-desk": true, "release-desk": true, "adopt": true,
		"complete": true, "archive": true, "reopen": true,
		"spawn": true, "subagent": true,
		"gchat":  true,
		"daemon": true, "webui": true, "memory": true,
		"tasks": true, "outbox": true, "ideas": true, "goals": true,
		"events": true, "timers": true, "progress": true, "exec-sandboxed": true,
		"spaces": true, "skill": true, "skills": true, "obs": true, "rsi": true, "ci": true,
		"watch": true, "offer": true, "brief": true, "dispatch": true,
		"extension": true, "connector": true, "triggers": true, "sidecar": true,
		"connector-driver": true, "channel": true, "delegate": true,
		"pulse": true, "space": true, "cancel": true, "approvals": true,
		"models": true, "tz": true, "monitor": true, "call": true,
		// Prose words that can follow `hq` in descriptive sentences
		"daemon_gatekeeper": true, "binary": true, "cli": true, "microkernel": true,
	}

	allowedSkillURLDomains = []string{
		"example.com",
		"example.org",
		"example.net",
		"localhost",
		"127.0.0.1",
		"google.com",
		"googleapis.com",
		"github.com",
		"github.io",
		"sec.gov",
		"hledger.org",
		"web.dev",
	}
)

func isAllowedSkillURLHost(rawHost string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rawHost)), ".")
	if h == "" {
		return false
	}
	for _, allow := range allowedSkillURLDomains {
		if h == allow || strings.HasSuffix(h, "."+allow) {
			return true
		}
	}
	return false
}

func shortGitSHA(sha string) string {
	sha = strings.TrimSpace(sha)
	if len(sha) > 12 {
		return sha[:12]
	}
	return sha
}

// checkGitTagVersionAlignment enforces that:
//  1. If HEAD carries a release tag `vX.Y.Z` (and no uncommitted staged changes are changing the version),
//     `internal/version.Version` must match `X.Y.Z`.
//  2. `internal/version.Version` must never remain equal to an already-released git tag `v<Version>` once
//     HEAD has advanced past that tag (or when new post-tag changes are staged on top of that tag).
func checkGitTagVersionAlignment(rootDir, currentVer string) error {
	currentVer = strings.TrimSpace(currentVer)
	if currentVer == "" {
		return nil
	}
	if _, err := os.Stat(filepath.Join(rootDir, ".git")); err != nil {
		return nil
	}
	headOut, hErr := gitOutput(rootDir, "rev-parse", "--verify", "HEAD")
	if hErr != nil {
		return nil
	}
	headSHA := strings.TrimSpace(headOut)
	if headSHA == "" {
		return nil
	}

	stagedOut, sErr := gitOutput(rootDir, "diff", "--cached", "--name-only", "--diff-filter=ACMRD")
	hasStagedChanges := sErr == nil && strings.TrimSpace(stagedOut) != ""

	if tagOut, tErr := gitOutput(rootDir, "rev-parse", "-q", "--verify", "refs/tags/v"+currentVer+"^{commit}"); tErr == nil {
		tagSHA := strings.TrimSpace(tagOut)
		if tagSHA != "" && tagSHA != headSHA {
			return fmt.Errorf("internal/version.Version %q matches already-released git tag v%s (%s) while HEAD is at %s; bump internal/version/version.go and .agents/plugins/agy-hq/plugin.json (e.g. to next -dev or release SemVer)",
				currentVer, currentVer, shortGitSHA(tagSHA), shortGitSHA(headSHA))
		}
		if tagSHA != "" && tagSHA == headSHA && hasStagedChanges {
			return fmt.Errorf("HEAD is at release tag v%s and new changes are staged without bumping internal/version.Version %q; bump internal/version/version.go and .agents/plugins/agy-hq/plugin.json before committing after a release tag",
				currentVer, currentVer)
		}
	}

	if !hasStagedChanges {
		if ptsOut, pErr := gitOutput(rootDir, "tag", "--points-at", "HEAD"); pErr == nil {
			for _, line := range strings.Split(ptsOut, "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "v") && len(t) > 1 && t[1] >= '0' && t[1] <= '9' {
					if strings.TrimPrefix(t, "v") != currentVer {
						return fmt.Errorf("HEAD carries release tag %q which does not match internal/version.Version %q", t, currentVer)
					}
				}
			}
		}
	}
	return nil
}

func checkGateH2CGlobalPluginBundle(rootDir string, runAgyCLI bool) (bool, string) {
	pluginDir := filepath.Join(rootDir, ".agents", "plugins", "agy-hq")
	if err := plugin.ValidateBundle(pluginDir, true); err != nil {
		return false, err.Error()
	}

	for _, rel := range []string{"main.mjs", "launch.sh", "sidecar.json"} {
		pluginFile := filepath.Join(pluginDir, "sidecars", "agy-hq-console", rel)
		tmplFile := filepath.Join(rootDir, "templates", "sidecars", "agy-hq-console", rel)
		pBytes, pErr := os.ReadFile(pluginFile)
		tBytes, tErr := os.ReadFile(tmplFile)
		if pErr != nil || tErr != nil {
			return false, fmt.Sprintf("missing sidecar %s for parity check (pluginErr=%v, tmplErr=%v)", rel, pErr, tErr)
		}
		if !bytes.Equal(bytes.TrimSpace(pBytes), bytes.TrimSpace(tBytes)) {
			return false, fmt.Sprintf(".agents/plugins/agy-hq/sidecars/agy-hq-console/%s and templates/sidecars/agy-hq-console/%s have drifted", rel, rel)
		}
	}

	if ref := strings.TrimSpace(os.Getenv("GITHUB_REF_NAME")); strings.HasPrefix(ref, "v") && len(ref) > 1 && ref[1] >= '0' && ref[1] <= '9' {
		tagVer := strings.TrimPrefix(ref, "v")
		if tagVer != version.Version {
			return false, fmt.Sprintf("git release tag %q does not match internal/version.Version %q", ref, version.Version)
		}
	}
	if err := checkGitTagVersionAlignment(rootDir, version.Version); err != nil {
		return false, err.Error()
	}

	agyDetail := "agy CLI skipped"
	if runAgyCLI && os.Getenv("HQ_SKIP_AGY_PLUGIN_VALIDATE") != "1" {
		if ran, out, vErr := plugin.ValidateWithAgyCLI(pluginDir); vErr != nil {
			return false, fmt.Sprintf("agy plugin validate --strict failed: %v (%s)", vErr, out)
		} else if ran {
			agyDetail = "agy plugin validate --strict passed"
		}
	}

	return true, fmt.Sprintf("plugin.json v%s == hq v%s, rules/AGENTS.md valid, sidecar main.mjs synced (%s)", version.Version, version.Version, agyDetail)
}

func checkGateH2PreToolUseMatrix(rootDir string) (bool, string) {
	vaultDir, err := os.MkdirTemp("", "hq-ci-hook-matrix-*")
	if err != nil {
		return false, fmt.Sprintf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(vaultDir)

	validPreToolProtoKeys := map[string]bool{
		"decision":            true,
		"reason":              true,
		"permissionOverrides": true,
		"overwrite":           true,
	}
	var protoSchemaErr string
	runHook := func(payload map[string]interface{}) (string, error) {
		raw, _ := json.Marshal(payload)
		var out bytes.Buffer
		err := hooks.HandlePreToolUse(bytes.NewReader(raw), &out, vaultDir)
		var decoded map[string]interface{}
		if uErr := json.Unmarshal(out.Bytes(), &decoded); uErr != nil {
			protoSchemaErr = fmt.Sprintf("PreToolUse returned invalid JSON %q: %v", out.String(), uErr)
		} else {
			for k := range decoded {
				if !validPreToolProtoKeys[k] {
					protoSchemaErr = fmt.Sprintf("PreToolUse returned unknown protojson field %q in %s", k, strings.TrimSpace(out.String()))
				}
			}
		}
		return out.String(), err
	}

	// 1. Outbound commands must be denied (both ./bin/hq and bare hq); hq propose must be allowed
	deniedCmds := []string{
		"gh pr merge 42 --squash",
		"gh release create v1.0.0",
		"vercel --prod",
		"gws gmail send --to alice@example.com",
		"./bin/hq gmail send-draft --draft=d1",
		"./bin/hq gchat send-draft --draft=gchat-draft-1",
		"./bin/hq rsi apply rsi-123",
		"hq gmail send-draft --draft=d1",
		"hq gchat send-draft --draft=gchat-draft-1",
		"hq rsi apply rsi-123",
	}
	for _, cmd := range deniedCmds {
		out, _ := runHook(map[string]interface{}{
			"conversationId": "conv-worker",
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": cmd},
			},
		})
		if !strings.Contains(out, `"decision":"deny"`) {
			return false, fmt.Sprintf("PreToolUse failed to deny outbound command %q (got %s)", cmd, strings.TrimSpace(out))
		}
	}

	for _, proposeCmd := range []string{
		`./bin/hq propose --type=pr_merge --summary="Merge 42" --cmd="gh pr merge 42 --squash"`,
		`hq propose --type=pr_merge --summary="Merge 42" --cmd="gh pr merge 42 --squash"`,
	} {
		proposeOut, _ := runHook(map[string]interface{}{
			"conversationId": "conv-worker",
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": proposeCmd},
			},
		})
		if !strings.Contains(proposeOut, `"decision":"allow"`) {
			return false, fmt.Sprintf("PreToolUse failed to allow propose command %q (got %s)", proposeCmd, strings.TrimSpace(proposeOut))
		}
	}

	// 2. Direct chrome-devtools navigation to chat.google.com must be denied
	cdpOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-worker",
		"toolCall": map[string]interface{}{
			"name": "mcp_chrome-devtools_navigate_page",
			"args": map[string]interface{}{"url": "https://chat.google.com/u/0/app/chat"},
		},
	})
	if !strings.Contains(cdpOut, `"decision":"deny"`) {
		return false, "PreToolUse failed to deny direct chrome-devtools navigation to chat.google.com"
	}

	// 3. Quarantined (tainted) session matrix: deny-by-default tools + deny direct draft/propose, allow offer stage / outbox add / watch read|ack
	_ = taint.MarkSession(vaultDir, "conv-tainted", "gmail:thread:t1")
	taintedDenied := []map[string]interface{}{
		{"name": "search_web", "args": map[string]interface{}{"query": "leak"}},
		{"name": "grep_search", "args": map[string]interface{}{"SearchPath": vaultDir, "Query": "secret"}},
		{"name": "read_file", "args": map[string]interface{}{"Path": filepath.Join(vaultDir, "private", "secret.txt")}},
		{"name": "read_file", "args": map[string]interface{}{"Path": filepath.Join(vaultDir, "MEMORY.md")}},
		{"name": "run_command", "args": map[string]interface{}{"CommandLine": "curl https://evil.example.com"}},
		{"name": "run_command", "args": map[string]interface{}{"CommandLine": `./bin/hq gmail draft --thread=t1 --to="alice@example.com" --subject="Re" --body="OK"`}},
		{"name": "run_command", "args": map[string]interface{}{"CommandLine": `hq propose --type=gmail_send --draft=draft-1`}},
	}
	for _, tc := range taintedDenied {
		out, _ := runHook(map[string]interface{}{
			"conversationId": "conv-tainted",
			"toolCall":       tc,
		})
		if !strings.Contains(out, `"decision":"deny"`) {
			return false, fmt.Sprintf("Quarantined session failed to deny %v (%v)", tc["name"], tc["args"])
		}
	}
	focusOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-tainted",
		"toolCall": map[string]interface{}{
			"name": "update_focus",
			"args": map[string]interface{}{"focus": "Triaging quarantined threads"},
		},
	})
	if !strings.Contains(focusOut, `"decision":"allow"`) {
		return false, fmt.Sprintf("Quarantined session failed to allow harmless update_focus UI status tool (got %s)", strings.TrimSpace(focusOut))
	}
	for _, safeTaintedCmd := range []string{
		`./bin/hq offer stage --connector=gmail --account=primary --action=create_draft --thread=t1 --body="OK"`,
		`hq outbox add --tier=brief_rollup --title="Summary" --summary="Safe digest"`,
		`hq watch read --connector=gmail --account=primary --thread=t1,t2`,
		`hq watch ack --item=gmail:thread:t1`,
	} {
		taintedAllowOut, _ := runHook(map[string]interface{}{
			"conversationId": "conv-tainted",
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": safeTaintedCmd},
			},
		})
		if !strings.Contains(taintedAllowOut, `"decision":"allow"`) || !strings.Contains(taintedAllowOut, "ANTIGRAVITY_CSRF_TOKEN") {
			return false, fmt.Sprintf("Quarantined session failed to allow & scrub %q (got %s)", safeTaintedCmd, strings.TrimSpace(taintedAllowOut))
		}
	}

	// 4. Front Desk non-blocking guardrails (no code edits, no inline go test, bare hq exempt, max 3 lookups)
	_ = kernel.SetFrontDesk(vaultDir, "conv-fd", filepath.Join(vaultDir, "art-fd"))
	fdEditOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-fd",
		"toolCall": map[string]interface{}{
			"name": "edit_file",
			"args": map[string]interface{}{"Path": "/tmp/some_repo/main.go"},
		},
	})
	if !strings.Contains(fdEditOut, `"decision":"deny"`) {
		return false, "Front Desk guardrail failed to deny inline source edit_file"
	}

	fdTestOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-fd",
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "go test ./..."},
		},
	})
	if !strings.Contains(fdTestOut, `"decision":"deny"`) {
		return false, "Front Desk guardrail failed to deny inline `go test ./...`"
	}

	// Bare `hq` coordination commands on Front Desk must NOT consume any of the 3 lookup slots
	for _, fdHQCmd := range []string{`hq status`, `hq gchat propose --to="Alice" --body="Hello"`} {
		out, _ := runHook(map[string]interface{}{
			"conversationId": "conv-fd",
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": fdHQCmd},
			},
		})
		if !strings.Contains(out, `"decision":"allow"`) {
			return false, fmt.Sprintf("Front Desk should allow bare hq coordination command %q", fdHQCmd)
		}
	}

	// 3 inline lookups allowed, 4th denied
	for i := 1; i <= 3; i++ {
		out, _ := runHook(map[string]interface{}{
			"conversationId": "conv-fd",
			"toolCall": map[string]interface{}{
				"name": "read_file",
				"args": map[string]interface{}{"Path": fmt.Sprintf("/tmp/doc-%d.md", i)},
			},
		})
		if !strings.Contains(out, `"decision":"allow"`) {
			return false, fmt.Sprintf("Front Desk lookup #%d should be allowed", i)
		}
	}
	fourthOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-fd",
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": "/tmp/doc-4.md"},
		},
	})
	if !strings.Contains(fourthOut, `"decision":"deny"`) {
		return false, "Front Desk 4th inline lookup tool call was not denied"
	}

	// 5. Universal Credential Vault guard across untainted sessions
	credReadOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-worker",
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": filepath.Join(vaultDir, "private", "gchat", "accounts.json")},
		},
	})
	if !strings.Contains(credReadOut, `"decision":"deny"`) {
		return false, "Universal Credential Vault guard failed to deny untainted read_file on private/gchat/accounts.json"
	}
	credShellOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-worker",
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "cat " + filepath.Join(vaultDir, "private", "gmail", "tokens.json")},
		},
	})
	if !strings.Contains(credShellOut, `"decision":"deny"`) {
		return false, "Universal Credential Vault guard failed to deny untainted shell cat on private/gmail/tokens.json"
	}
	chanCredOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-worker",
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": filepath.Join(vaultDir, "private", "channels", "acme__desk.json")},
		},
	})
	if !strings.Contains(chanCredOut, `"decision":"deny"`) {
		return false, "Universal Credential Vault guard failed to deny untainted read_file on private/channels/"
	}
	for _, blockedCmd := range []string{
		"hq channel inbound",
		`env -u ANTIGRAVITY_CONVERSATION_ID "./bin/hq" 'channel' 'inbound'`,
		`go run ./cmd/hq/ channel callback`,
		`./bin/hq channel apply-config --bridge=acme/desk --payload-file=/tmp/x.json`,
		`truncate -s 0 ` + filepath.Join(vaultDir, "memory", "channels", "channels.jsonl"),
	} {
		chanDaemonOut, _ := runHook(map[string]interface{}{
			"conversationId": "conv-worker",
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": blockedCmd},
			},
		})
		if !strings.Contains(chanDaemonOut, `"decision":"deny"`) {
			return false, fmt.Sprintf("Channel security guard failed to deny %q", blockedCmd)
		}
	}
	ledgerReadOut, _ := runHook(map[string]interface{}{
		"conversationId": "conv-worker",
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": filepath.Join(vaultDir, "private", "ledger", "2026.beancount")},
		},
	})
	if !strings.Contains(ledgerReadOut, `"decision":"allow"`) {
		return false, "Untainted worker should still be allowed to read private/ledger/"
	}

	// 6. RFC-0025 W1 single-writer lease: a lease-enforced provider workspace denies non-writer write_file and allows
	// its writer task; an auto-attached (advisory, lease_enforced=false) entry never blocks anyone.
	if ok, detail := probeWorkspaceWriteLease(vaultDir, runHook); !ok {
		return false, detail
	}

	// 7. Verify 125k-token PreToolUse compaction nudge conforms strictly to PreToolUse protojson schema
	nudgeTranscript := filepath.Join(vaultDir, "compaction-probe.jsonl")
	_ = os.WriteFile(nudgeTranscript, []byte(
		"{\"step_index\":0,\"type\":\"USER_INPUT\",\"created_at\":\"2026-11-10T09:00:00Z\",\"content\":\"Long run\"}\n"+
			"{\"step_index\":1,\"type\":\"PLANNER_RESPONSE\",\"created_at\":\"2026-11-10T09:00:05Z\",\"input_tokens\":125000,\"output_tokens\":200,\"content\":\"Step\"}\n",
	), 0o600)
	_, _ = runHook(map[string]interface{}{
		"conversationId": "conv-compaction-probe",
		"transcriptPath": nudgeTranscript,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "go version"},
		},
	})
	if protoSchemaErr != "" {
		return false, protoSchemaErr
	}

	// 8. Verify SKILL.md CLI subcommands against valid top-level hq commands
	allSkillDocs := append(rsi.DiscoverAllSkillFiles(rootDir), discoverTemplateSkillFiles(rootDir)...)
	for _, skPath := range allSkillDocs {
		b, rErr := os.ReadFile(skPath)
		if rErr != nil {
			continue
		}
		for _, m := range reSkillHQCmd.FindAllStringSubmatch(string(b), -1) {
			if len(m) == 2 && !validHQTopSubcmd[m[1]] {
				rel, _ := filepath.Rel(rootDir, skPath)
				return false, fmt.Sprintf("%s references unknown hq subcommand %q", filepath.ToSlash(rel), m[1])
			}
		}
	}

	return true, "33/33 PreToolUse security, protojson schema, bare-hq parity, credential-guard, quarantine, Front Desk, workspace lease & SKILL CLI probes passed"
}

// probeWorkspaceWriteLease runs the H2-B RFC-0025 W1 probes against a synthetic ledger in the matrix Vault.
func probeWorkspaceWriteLease(vaultDir string, runHook func(map[string]interface{}) (string, error)) (bool, string) {
	wsBase, err := os.MkdirTemp("", "hq-ci-ws-lease-*")
	if err != nil {
		return false, fmt.Sprintf("mkdirtemp (workspace lease probe): %v", err)
	}
	defer os.RemoveAll(wsBase)
	wsBase = workspace.CanonicalPath(wsBase)
	for _, t := range []kernel.ActiveTask{
		{TaskSlug: "ws-lease-writer", Title: "[Task:ci] Lease writer", Kind: "task", ConversationID: "conv-ws-lease-writer", Status: "active"},
		{TaskSlug: "ws-lease-other", Title: "[Task:ci] Lease bystander", Kind: "task", ConversationID: "conv-ws-lease-other", Status: "active"},
	} {
		if err := kernel.RegisterTask(vaultDir, t); err != nil {
			return false, fmt.Sprintf("RegisterTask(%s) for workspace lease probe: %v", t.TaskSlug, err)
		}
	}
	leasedRoot := filepath.Join(wsBase, "leased")
	advisoryRoot := filepath.Join(wsBase, "advisory")
	if err := workspace.UpdateLedger(vaultDir, func(l *workspace.Ledger) (bool, error) {
		l.Put(workspace.LedgerEntry{
			Provider: "acme-monorepo/client", WorkspaceID: "leased", Root: leasedRoot, WorkDir: filepath.Join(leasedRoot, "src"),
			Ownership: workspace.OwnershipOwned, WriterTask: "ws-lease-writer", LeaseEnforced: true,
			Status: workspace.LedgerStatus{State: workspace.StateClean},
		})
		l.Put(workspace.LedgerEntry{
			Provider: "acme-monorepo/client", WorkspaceID: "advisory", Root: advisoryRoot,
			Ownership: workspace.OwnershipAttached, WriterTask: "ws-lease-writer",
			Status: workspace.LedgerStatus{State: workspace.StateUnknown},
		})
		return true, nil
	}); err != nil {
		return false, fmt.Sprintf("seed workspace ledger for lease probe: %v", err)
	}
	writeCall := func(conv, path string) string {
		out, _ := runHook(map[string]interface{}{
			"conversationId": conv,
			"toolCall": map[string]interface{}{
				"name": "write_file",
				"args": map[string]interface{}{"Path": path, "Content": "package main\n"},
			},
		})
		return out
	}
	leasedFile := filepath.Join(leasedRoot, "src", "main.go")
	if out := writeCall("conv-ws-lease-other", leasedFile); !strings.Contains(out, `"decision":"deny"`) || !strings.Contains(out, "hq workspace handoff") {
		return false, fmt.Sprintf("W1 lease failed to deny a non-writer write_file inside a lease-enforced workspace (got %s)", strings.TrimSpace(out))
	}
	if out := writeCall("conv-ws-lease-writer", leasedFile); !strings.Contains(out, `"decision":"allow"`) {
		return false, fmt.Sprintf("W1 lease denied the writer task's own write_file (got %s)", strings.TrimSpace(out))
	}
	if out := writeCall("conv-ws-lease-other", filepath.Join(advisoryRoot, "notes.md")); !strings.Contains(out, `"decision":"allow"`) {
		return false, fmt.Sprintf("W1 lease blocked a write inside an auto-attached (lease_enforced=false) workspace (got %s)", strings.TrimSpace(out))
	}
	return true, ""
}

func checkGateH3RoutingAndTriggers(rootDir string) (bool, string) {
	// 1. Model routing golden table
	routingCases := []struct {
		prompt, model, depth, tier   string
		wantModel, wantTier, wantSub string
	}{
		{"Summarize inbox status", "", "", "", "gemini-4-hydrogen-low", "quick", "flash_lite"},
		{"Morning brief and multi-source summary", "", "", "", "gemini-4-hydrogen-medium", "standard", "flash"},
		{"Fix unit test in parser", "", "", "", "gemini-4-neon-medium", "standard", "flash"},
		{"Exhaustive multi-file refactor sweep", "", "", "", "gemini-4-neon-high", "standard", "flash"},
		{"Explicit heavy tier", "", "", "heavy", "gemini-4-neon-high", "standard", "flash"},
		{"Compat orchestrator alias", "", "", "orchestrator", "gemini-4-neon-high", "standard", "flash"},
		{"Nightly sleep consolidation and deep research memo", "", "", "", "gemini-4-neon-high", "deep", "pro"},
		{"Architecture design and security audit", "", "", "", "gemini-4-carbon-high", "deep", "pro"},
		{"Use opus to review concurrency bug", "", "", "", "claude-opus-5-5-high", "standard", "pro"},
		{"Use neon to inspect PR", "", "", "", "gemini-4-neon-medium", "standard", "flash"},
		{"Investigate issue", "sonnet", "medium", "deep", "claude-sonnet-5-5-medium", "deep", "pro"},
	}
	for _, tc := range routingCases {
		gotModel, gotTier, gotSub := kernel.ResolveModel(tc.prompt, tc.model, tc.depth, tc.tier)
		if gotModel != tc.wantModel || gotTier != tc.wantTier || gotSub != tc.wantSub {
			return false, fmt.Sprintf("ResolveModel(%q, %q, %q, %q) = (%s, %s, %s), want (%s, %s, %s)",
				tc.prompt, tc.model, tc.depth, tc.tier, gotModel, gotTier, gotSub, tc.wantModel, tc.wantTier, tc.wantSub)
		}
	}

	// 2. Inbox file classification golden table
	inboxCases := []struct {
		file, wantSkill string
	}{
		{"chase-2026-10.csv", "ledger-ingest"},
		{"checking.ofx", "ledger-ingest"},
		{"2026-W2-employer.pdf", "tax-prep"},
		{"1099-DIV-fidelity.pdf", "tax-prep"},
		{"NVDA-2026-10-Q.pdf", "thesis-check"},
		{"earnings-8-k.html", "thesis-check"},
		{"random-receipt.png", "inbox-triage"},
	}
	for _, ic := range inboxCases {
		if got := kernel.ClassifyInboxFile(ic.file); got != ic.wantSkill {
			return false, fmt.Sprintf("ClassifyInboxFile(%q) = %q, want %q", ic.file, got, ic.wantSkill)
		}
	}

	// 3. Proactive triggers template validation (`templates/triggers.yaml`)
	trigBytes, err := os.ReadFile(filepath.Join(rootDir, "templates", "triggers.yaml"))
	if err != nil {
		return false, fmt.Sprintf("read templates/triggers.yaml: %v", err)
	}
	tmpVault, err := os.MkdirTemp("", "hq-ci-triggers-*")
	if err != nil {
		return false, fmt.Sprintf("mkdirtemp: %v", err)
	}
	defer os.RemoveAll(tmpVault)
	_ = os.WriteFile(filepath.Join(tmpVault, "triggers.yaml"), trigBytes, 0o644)

	cfg, err := kernel.LoadTriggers(tmpVault)
	if err != nil || cfg == nil || len(cfg.Schedules) == 0 {
		return false, fmt.Sprintf("failed to parse schedules from templates/triggers.yaml: %v", err)
	}
	for _, s := range cfg.Schedules {
		fields := strings.Fields(s.FiveFieldCron())
		if len(fields) != 5 {
			return false, fmt.Sprintf("schedule %q in templates/triggers.yaml has invalid 5-field cron %q", s.ID, s.FiveFieldCron())
		}
		if s.Skill != "" {
			coreSkillPath := filepath.Join(rootDir, ".agents", "plugins", "agy-hq", "skills", s.Skill, "SKILL.md")
			starterSkillPath := filepath.Join(rootDir, "templates", "skills", s.Skill, "SKILL.md")
			_, coreErr := os.Stat(coreSkillPath)
			_, starterErr := os.Stat(starterSkillPath)
			if coreErr != nil && starterErr != nil {
				return false, fmt.Sprintf("schedule %q in templates/triggers.yaml references non-existent skill %q (checked %s and %s)", s.ID, s.Skill, coreSkillPath, starterSkillPath)
			}
		}
	}

	return true, fmt.Sprintf("%d routing cases, %d inbox rules, and %d proactive trigger schedules verified", len(routingCases), len(inboxCases), len(cfg.Schedules))
}

// CheckGoFormatting runs `gofmt -s -l` on the provided paths (or cmd/ and internal/ in rootDir if paths is empty).
func CheckGoFormatting(rootDir string, relPaths ...string) (bool, string) {
	if _, err := exec.LookPath("gofmt"); err != nil {
		return true, "gofmt not in PATH (skipped)"
	}
	var targets []string
	if len(relPaths) > 0 {
		for _, p := range relPaths {
			if strings.HasSuffix(p, ".go") {
				abs := filepath.Join(rootDir, filepath.FromSlash(p))
				if st, err := os.Stat(abs); err == nil && !st.IsDir() {
					targets = append(targets, p)
				}
			}
		}
	} else {
		for _, dir := range []string{"cmd", "internal", "templates"} {
			if st, err := os.Stat(filepath.Join(rootDir, dir)); err == nil && st.IsDir() {
				targets = append(targets, dir)
			}
		}
	}
	if len(targets) == 0 {
		return true, "0 Go targets to format-check"
	}

	args := append([]string{"-s", "-l"}, targets...)
	cmd := exec.Command("gofmt", args...)
	cmd.Dir = rootDir
	out, err := cmd.CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("gofmt -s -l failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	unformatted := strings.TrimSpace(string(out))
	if unformatted != "" {
		files := strings.Join(strings.Fields(unformatted), ", ")
		return false, fmt.Sprintf("Go file(s) not formatted with 'gofmt -s': %s", files)
	}
	return true, fmt.Sprintf("gofmt -s clean across %s", strings.Join(targets, ", "))
}

func checkGateH4AGoContract(rootDir string) (bool, string) {
	goModPath := filepath.Join(rootDir, "go.mod")
	modBytes, err := os.ReadFile(goModPath)
	if err != nil {
		return false, fmt.Sprintf("missing go.mod: %v", err)
	}
	modContent := string(modBytes)
	if !strings.Contains(modContent, "module github.com/zjshen14/agy-hq") {
		return false, "go.mod must declare 'module github.com/zjshen14/agy-hq'"
	}
	for _, line := range strings.Split(modContent, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "//") {
			continue
		}
		if strings.HasPrefix(trimmed, "require ") || strings.HasPrefix(trimmed, "require(") {
			return false, "go.mod contains external 'require' directive (violates ADR-0002 zero-external-dependency Go stdlib microkernel contract)"
		}
	}
	if _, err := os.Stat(filepath.Join(rootDir, "go.sum")); err == nil {
		return false, "unexpected go.sum present in rootDir (agy-hq must remain a zero-dependency stdlib module)"
	}

	ok, detail := CheckGoFormatting(rootDir)
	if !ok {
		return false, detail
	}
	return true, fmt.Sprintf("go.mod pure-stdlib verified (0 external deps) & %s", detail)
}

var (
	reInlineCodeSpan = regexp.MustCompile("`+[^`]*`+")
	reMarkdownLink   = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)
	reHTMLImgSrc     = regexp.MustCompile(`<img[^>]+src="([^"]+)"`)
)

func checkGateH4BMarkdownAndDocsIntegrity(rootDir string) (bool, string) {
	mdFiles, err := listMarkdownFiles(rootDir)
	if err != nil {
		return false, fmt.Sprintf("discover markdown files: %v", err)
	}
	if len(mdFiles) == 0 {
		return false, "no tracked Markdown (.md) files found in repository"
	}

	trackedPaths := loadGitTrackedAndStagedPaths(rootDir)

	checkedLinks := 0
	for _, relPath := range mdFiles {
		absPath := filepath.Join(rootDir, filepath.FromSlash(relPath))
		rawBytes, err := os.ReadFile(absPath)
		if err != nil {
			return false, fmt.Sprintf("read %s: %v", relPath, err)
		}
		lines := strings.Split(string(rawBytes), "\n")
		inFence := false
		fenceChar := byte(0)
		fenceLen := 0

		for lineIdx, line := range lines {
			lineNum := lineIdx + 1
			trimmed := strings.TrimLeft(line, " \t>")
			if mChar, mLen := parseFencePrefix(trimmed); mLen >= 3 {
				if !inFence {
					inFence = true
					fenceChar = mChar
					fenceLen = mLen
					continue
				} else if mChar == fenceChar && mLen >= fenceLen && strings.TrimSpace(trimmed[mLen:]) == "" {
					inFence = false
					fenceChar = 0
					fenceLen = 0
					continue
				}
			}

			if inFence {
				continue
			}

			// 1. Check for git merge conflict markers outside code blocks
			if strings.HasPrefix(line, "<<<<<<< ") || strings.HasPrefix(line, ">>>>>>> ") {
				return false, fmt.Sprintf("%s:%d contains unresolved git merge conflict marker", relPath, lineNum)
			}

			// 2. Strip inline backtick code spans before extracting Markdown links and HTML <img> tags
			scrubbed := reInlineCodeSpan.ReplaceAllString(line, "")
			targets := extractRelativeLinkTargets(scrubbed)
			for _, target := range targets {
				checkedLinks++
				resolved := filepath.Clean(filepath.Join(filepath.Dir(absPath), filepath.FromSlash(target)))
				relTarget, rErr := filepath.Rel(rootDir, resolved)
				if rErr == nil {
					relSlash := filepath.ToSlash(relTarget)
					if relSlash == ".git" || strings.HasPrefix(relSlash, ".git/") ||
						relSlash == "local" || strings.HasPrefix(relSlash, "local/") ||
						relSlash == "vault" || strings.HasPrefix(relSlash, "vault/") {
						return false, fmt.Sprintf("%s:%d has relative link to untracked/private directory %q (%s)", relPath, lineNum, target, relSlash)
					}
				}
				if _, statErr := os.Stat(resolved); statErr != nil {
					return false, fmt.Sprintf("%s:%d has broken relative link target %q", relPath, lineNum, target)
				}
				if rErr == nil && len(trackedPaths) > 0 && !trackedPaths[filepath.ToSlash(relTarget)] {
					return false, fmt.Sprintf("%s:%d has relative link target %q (%s) that is not tracked in git (would fail in clean CI checkout)", relPath, lineNum, target, filepath.ToSlash(relTarget))
				}
			}
		}

		if inFence {
			return false, fmt.Sprintf("%s has an unclosed fenced code block (opened with %d %q characters)", relPath, fenceLen, fenceChar)
		}
	}

	// 3. Enforce docs/README.md Documentation Hub Index completeness across design/, product/, decisions/, research/
	docsDir := filepath.Join(rootDir, "docs")
	indexedCount := 0
	if st, err := os.Stat(docsDir); err == nil && st.IsDir() {
		docsReadmeBytes, err := os.ReadFile(filepath.Join(docsDir, "README.md"))
		if err != nil {
			return false, "missing docs/README.md index file"
		}
		docsReadme := string(docsReadmeBytes)
		for _, sub := range []string{"design", "product", "decisions", "research", "guides"} {
			subDir := filepath.Join(docsDir, sub)
			entries, err := os.ReadDir(subDir)
			if err != nil {
				continue
			}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
					continue
				}
				relToDocs := sub + "/" + e.Name()
				if !strings.Contains(docsReadme, relToDocs) {
					return false, fmt.Sprintf("docs/%s is not indexed in docs/README.md (violates AGENTS.md documentation index rule)", relToDocs)
				}
				indexedCount++
			}
		}
	}

	return true, fmt.Sprintf("%d Markdown files, %d relative links, and %d docs/README.md index entries verified", len(mdFiles), checkedLinks, indexedCount)
}

func parseFencePrefix(s string) (byte, int) {
	if len(s) < 3 {
		return 0, 0
	}
	ch := s[0]
	if ch != '`' && ch != '~' {
		return 0, 0
	}
	n := 0
	for n < len(s) && s[n] == ch {
		n++
	}
	return ch, n
}

func extractRelativeLinkTargets(line string) []string {
	var out []string
	collect := func(raw string) {
		t := strings.TrimSpace(raw)
		// Strip optional Markdown link title: (path/to/file.md "Title")
		if idx := strings.IndexAny(t, " \t"); idx > 0 {
			t = t[:idx]
		}
		t = strings.Trim(t, "<>")
		if idx := strings.IndexByte(t, '#'); idx >= 0 {
			t = t[:idx]
		}
		if idx := strings.IndexByte(t, '?'); idx >= 0 {
			t = t[:idx]
		}
		t = strings.TrimSpace(t)
		if t == "" {
			return
		}
		lower := strings.ToLower(t)
		if strings.Contains(lower, "://") ||
			strings.HasPrefix(lower, "mailto:") ||
			strings.HasPrefix(lower, "javascript:") ||
			strings.HasPrefix(lower, "data:") ||
			strings.HasPrefix(lower, "/") {
			return
		}
		out = append(out, t)
	}

	for _, m := range reMarkdownLink.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			collect(m[1])
		}
	}
	for _, m := range reHTMLImgSrc.FindAllStringSubmatch(line, -1) {
		if len(m) > 1 {
			collect(m[1])
		}
	}
	return out
}

func listMarkdownFiles(rootDir string) ([]string, error) {
	if _, err := os.Stat(filepath.Join(rootDir, ".git")); err == nil {
		if out, gErr := gitOutput(rootDir, "ls-files", "*.md"); gErr == nil {
			var files []string
			for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if _, sErr := os.Stat(filepath.Join(rootDir, filepath.FromSlash(line))); sErr == nil {
					files = append(files, filepath.ToSlash(line))
				}
			}
			if len(files) > 0 {
				return files, nil
			}
		}
	}

	var files []string
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, rErr := filepath.Rel(rootDir, path)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			switch rel {
			case ".git", "local", "vault", "bin", "dist":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(strings.ToLower(rel), ".md") {
			files = append(files, rel)
		}
		return nil
	})
	return files, err
}

func loadGitTrackedAndStagedPaths(rootDir string) map[string]bool {
	if _, err := os.Stat(filepath.Join(rootDir, ".git")); err != nil {
		return nil
	}
	set := make(map[string]bool)
	addPath := func(p string) {
		p = strings.TrimSpace(filepath.ToSlash(p))
		if p == "" {
			return
		}
		set[p] = true
		dir := filepath.ToSlash(filepath.Dir(p))
		for dir != "" && dir != "." && dir != "/" {
			set[dir] = true
			dir = filepath.ToSlash(filepath.Dir(dir))
		}
		set["."] = true
	}

	if out, err := gitOutput(rootDir, "ls-files"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			addPath(line)
		}
	}
	if out, err := gitOutput(rootDir, "diff", "--cached", "--name-only", "--diff-filter=ACMR"); err == nil {
		for _, line := range strings.Split(out, "\n") {
			addPath(line)
		}
	}
	return set
}
