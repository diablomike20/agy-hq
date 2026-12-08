package vault

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

// CurrentSchemaVersion is the monotonic schema version for the private local/ Vault.
const CurrentSchemaVersion = 14

// SchemaState is persisted at local/memory/schema_version.json.
type SchemaState struct {
	Version           int      `json:"version"`
	UpdatedAt         string   `json:"updatedAt"`
	AppliedMigrations []string `json:"appliedMigrations"`
}

// MigrationReport summarizes what vault.Migrate changed.
type MigrationReport struct {
	PreviousVersion   int      `json:"previousVersion"`
	CurrentVersion    int      `json:"currentVersion"`
	SnapshotCommitted bool     `json:"snapshotCommitted"`
	CreatedItems      []string `json:"createdItems,omitempty"`
	AppliedSteps      []string `json:"appliedSteps,omitempty"`
	AddedConfigKeys   []string `json:"addedConfigKeys,omitempty"`
}

func schemaFilePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "schema_version.json")
}

// LoadSchemaState reads local/memory/schema_version.json (defaults to version 0 if missing).
func LoadSchemaState(vaultDir string) SchemaState {
	var st SchemaState
	data, err := os.ReadFile(schemaFilePath(vaultDir))
	if err == nil {
		_ = json.Unmarshal(data, &st)
	}
	return st
}

// CurrentSchemaStateVersion returns the persisted schema version for vaultDir, or CurrentSchemaVersion if unmigrated.
func CurrentSchemaStateVersion(vaultDir string) int {
	st := LoadSchemaState(vaultDir)
	if st.Version > 0 {
		return st.Version
	}
	return CurrentSchemaVersion
}

// SnapshotVault commits any uncommitted changes in local/.git as a restore point before migration/upgrade.
func SnapshotVault(vaultDir, reason string) bool {
	gitDir := filepath.Join(vaultDir, ".git")
	if _, err := os.Stat(gitDir); err != nil {
		return false
	}
	statusOut, err := SanitizedGitCommand(vaultDir, "status", "--porcelain").Output()
	if err != nil || len(strings.TrimSpace(string(statusOut))) == 0 {
		return false
	}
	_ = SanitizedGitCommand(vaultDir, "add", "-A").Run()
	msg := fmt.Sprintf("chore(vault): pre-upgrade snapshot (%s)", reason)
	if err := SanitizedGitCommand(vaultDir, "commit", "-m", msg).Run(); err != nil {
		return false
	}
	return true
}

// Migrate performs idempotent, non-destructive schema and template migrations on local/.
func Migrate(vaultDir, templateDir string) (*MigrationReport, error) {
	prev := LoadSchemaState(vaultDir)
	report := &MigrationReport{
		PreviousVersion: prev.Version,
		CurrentVersion:  CurrentSchemaVersion,
	}
	if prev.Version > CurrentSchemaVersion {
		return report, fmt.Errorf("vault schema version v%d is newer than this hq binary (supports up to v%d); run 'hq upgrade' or install a newer hq binary", prev.Version, CurrentSchemaVersion)
	}

	// 1. If the Vault already exists and has uncommitted changes, create a restore-point commit in local/.git
	if prev.Version < CurrentSchemaVersion {
		report.SnapshotCommitted = SnapshotVault(vaultDir, fmt.Sprintf("v%d->v%d", prev.Version, CurrentSchemaVersion))
	}

	// 2. Run Init to scaffold any new directories, missing template files, or .git/hooks/pre-commit
	created, err := Init(vaultDir, templateDir)
	if err != nil {
		return report, err
	}
	report.CreatedItems = created

	appliedSet := make(map[string]bool)
	for _, m := range prev.AppliedMigrations {
		appliedSet[m] = true
	}
	appliedList := append([]string(nil), prev.AppliedMigrations...)
	recordStep := func(id, desc string) {
		if !appliedSet[id] {
			appliedSet[id] = true
			appliedList = append(appliedList, id)
		}
		report.AppliedSteps = append(report.AppliedSteps, desc)
	}

	// Migration v1 -> v2: Additive .gitignore merge & notes/briefs directory
	if prev.Version < 2 {
		mergedLines := mergeGitignoreAdditiveFromTemplate(
			templateDir,
			"gitignore.tmpl",
			filepath.Join(vaultDir, ".gitignore"),
		)
		if mergedLines > 0 {
			recordStep("v2_gitignore_merge", fmt.Sprintf("Merged %d new ignore rules into local/.gitignore", mergedLines))
		} else {
			recordStep("v2_gitignore_merge", "Verified local/.gitignore rules and local/notes/briefs directory")
		}
	}

	// Migration v2 -> v3: Normalize tasks.json titles to [Task:<scope>] convention & remove legacy hq_console_mobile.md
	if prev.Version < 3 {
		normalized := normalizeLegacyTaskTitles(vaultDir)
		removedLegacy := removeLegacyMobileConsole(vaultDir)
		recordStep("v3_task_titles_and_console", fmt.Sprintf("Normalized %d task title(s) to [Task:<scope>] convention; cleaned legacy mobile console=%v", normalized, removedLegacy))
	}

	// Migration v3 -> v4: Seed Knowledge Wiki topic page, append Knowledge Map section to MEMORY.md, upgrade sleep-consolidate to gemini-4-carbon-high, and deduplicate facts.jsonl
	if prev.Version < 4 {
		seededTopic := ensureStarterTopicPage(vaultDir)
		addedMap := ensureMemoryKnowledgeMapSection(vaultDir)
		upgradedTrigger := upgradeSleepConsolidateTriggerModel(vaultDir)
		beforeFacts, afterFacts, _ := CompactFacts(vaultDir)
		recordStep("v4_memory_wiki_and_fact_dedup", fmt.Sprintf("Upgraded 4-layer Memory Engine (seededTopic=%v, addedKnowledgeMap=%v, sleepModelCarbon=%v, compactedFacts=%d->%d)", seededTopic, addedMap, upgradedTrigger, beforeFacts, afterFacts))
	}

	// Migration v4 -> v5: Backfill task hierarchy (kind, scope) in tasks.json and compact historical subagents/archived tasks into tasks_archive.jsonl
	if prev.Version < 5 {
		backfilled, rotated := migrateV5TaskBoardHierarchy(vaultDir)
		recordStep("v5_taskboard_hierarchy_and_archive", fmt.Sprintf("Backfilled kind/scope on %d task(s) and rotated %d completed/archived item(s) to tasks_archive.jsonl", backfilled, rotated))
	}

	// Migration v5 -> v6: Clean up nested descendant subagents from tasks.json (enforce Layer-1 Task Board & Quota invariant)
	if prev.Version < 6 {
		removedSlugs, _ := kernel.CleanNestedTasks(vaultDir)
		recordStep("v6_layer1_taskboard_cleanup", fmt.Sprintf("Cleaned %d nested child subagent(s) from tasks.json to enforce Layer-1 task invariant", len(removedSlugs)))
	}

	// Migration v6 -> v7: Proactive Engine v2 (RFC-0014) — credential gitignore rules, trigger modes/delivery, entities & console_spaces dirs
	if prev.Version < 7 {
		mergedIgnore := mergeGitignoreAdditiveFromTemplate(
			templateDir,
			"gitignore.tmpl",
			filepath.Join(vaultDir, ".gitignore"),
		)
		upgradedTriggers := upgradeV7ProactiveTriggers(vaultDir)
		recordStep("v7_proactive_engine_v2", fmt.Sprintf("Upgraded Proactive Engine v2 (gitignoreRulesAdded=%d, triggersUpgraded=%v, entitiesAndSpacesReady=true)", mergedIgnore, upgradedTriggers))
	}

	// Migration v7 -> v8: Global Plugin Packaging (RFC-0015) — workspace-agnostic PATH trigger precheck_cmd ("hq")
	if prev.Version < 8 {
		rewrittenTriggers := upgradeV8GlobalPluginTriggers(vaultDir)
		mergedIgnore := mergeGitignoreAdditiveFromTemplate(
			templateDir,
			"gitignore.tmpl",
			filepath.Join(vaultDir, ".gitignore"),
		)
		recordStep("v8_global_plugin_packaging", fmt.Sprintf("Upgraded triggers for standalone global plugin PATH execution (rewrittenPrecheck=%v, gitignoreRulesAdded=%d)", rewrittenTriggers, mergedIgnore))
	}

	// Migration v8 -> v9: Two-Tier RSI & Vault Skill Overlay (RFC-0019) — auto-seed starter skills
	// ONLY for existing pre-v9 Vaults that already contain domain state (never bloat brand-new Vaults).
	if prev.Version > 0 && prev.Version < 9 {
		seededStarters := seedActiveExistingVaultStarters(vaultDir, templateDir)
		recordStep("v9_vault_skill_overlay", fmt.Sprintf("Initialized Vault skill user space & auto-seeded %d active domain starter skill(s): %s", len(seededStarters), strings.Join(seededStarters, ", ")))
	}

	// Migration v9 -> v10: Memory v2 Orthogonal Vault & Lifecycle (RFC-0024) —
	// archive subdirs (0700), compact facts.jsonl (0600), strip redundant ## Knowledge Map from MEMORY.md
	// when all slugs exist on disk in memory/topics/, sweep orphan progress files, and upgrade unmodified
	// sleep-consolidate trigger to daemon_gatekeeper with dream-plan --precheck.
	if prev.Version < 10 {
		v10Summary := migrateV10MemoryV2(vaultDir)
		recordStep("v10_memory_v2_orthogonal_vault", v10Summary)
	}

	// Migration v10 -> v11: Reconcile subagent/workflow/agentapi parent attribution & clean leaked nested tasks
	if prev.Version < 11 {
		reconciled, _ := obs.ReconcileSubagentAttribution(vaultDir)
		removedSlugs, _ := kernel.CleanNestedTasks(vaultDir)
		recordStep("v11_layer1_taskboard_cleanup", fmt.Sprintf("Reconciled %d subagent/worker attribution(s) and cleaned %d leaked nested/workflow entry(s) from tasks.json", reconciled, len(removedSlugs)))
	}

	// Migration v11 -> v12: Opt unmodified morning-brief front_desk_cron trigger into gated compact_before_run
	if prev.Version < 12 {
		upgradedMorningBrief := upgradeV12MorningBriefCompactTrigger(vaultDir)
		recordStep("v12_morning_brief_compact_before_run", fmt.Sprintf("Enabled gated compact_before_run on morning-brief trigger=%v", upgradedMorningBrief))
	}

	// Migration v12 -> v13: Nightly Consolidation Hardening (RFC-0033) — gitignore dream packets
	// and ensure memory/dream/ dir (0700) without mutating triggers.yaml or dream_cursor.json.
	if prev.Version < 13 {
		_ = os.MkdirAll(DreamDir(vaultDir), 0o700)
		mergedIgnore := mergeGitignoreAdditiveFromTemplate(templateDir, "gitignore.tmpl", filepath.Join(vaultDir, ".gitignore"))
		recordStep("v13_nightly_consolidation_hardening", fmt.Sprintf("Merged %d gitignore rule(s) and ensured memory/dream/", mergedIgnore))
	}

	// Migration v13 -> v14: Watcher Daemon Pre-Staging (RFC-0036) — gitignore private/watch_stage/
	// and ensure private/watch_stage/{threads,queries} (0700) with a self-contained .gitignore (*).
	if prev.Version < 14 {
		stageRoot := filepath.Join(vaultDir, "private", "watch_stage")
		_ = os.MkdirAll(filepath.Join(stageRoot, "threads"), 0o700)
		_ = os.MkdirAll(filepath.Join(stageRoot, "queries"), 0o700)
		_ = store.WriteAtomic(filepath.Join(stageRoot, ".gitignore"), []byte("*\n"), 0o600)
		mergedIgnore := mergeGitignoreAdditiveFromTemplate(templateDir, "gitignore.tmpl", filepath.Join(vaultDir, ".gitignore"))
		recordStep("v14_watcher_daemon_prestaging", fmt.Sprintf("Merged %d gitignore rule(s) and ensured private/watch_stage/{threads,queries}", mergedIgnore))
	}

	// 3. Synchronize unedited installed starter templates (dpkg-style, preserving RSI rule blocks)
	if synced, preserved, sErr := SyncStarterSkills(vaultDir, templateDir); sErr == nil && (len(synced) > 0 || len(preserved) > 0) {
		recordStep("sync_starter_skills", fmt.Sprintf("Starter skill templates synced=%d (%s), customized-preserved=%d (%s)", len(synced), strings.Join(synced, ","), len(preserved), strings.Join(preserved, ",")))
	}

	// 3. Additive top-level key synchronization for config.yaml and triggers.yaml
	for _, fname := range []string{"config.yaml", "triggers.yaml"} {
		added := mergeMissingTopLevelYAMLBlocksFromTemplate(
			templateDir,
			fname,
			filepath.Join(vaultDir, fname),
		)
		for _, k := range added {
			report.AddedConfigKeys = append(report.AddedConfigKeys, fname+":"+k)
		}
	}

	// 4. Persist updated schema_version.json
	newState := SchemaState{
		Version:           CurrentSchemaVersion,
		UpdatedAt:         time.Now().Format(time.RFC3339),
		AppliedMigrations: appliedList,
	}
	if b, err := json.MarshalIndent(newState, "", "  "); err == nil {
		_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
		_ = store.WriteAtomic(schemaFilePath(vaultDir), b, 0o644)
	}

	return report, nil
}

func mergeGitignoreAdditiveFromTemplate(templateDir, tmplName, dstPath string) int {
	tmplBytes, err1 := ReadTemplateFile(templateDir, tmplName)
	dstBytes, err2 := os.ReadFile(dstPath)
	if err1 != nil || err2 != nil {
		return 0
	}
	return mergeGitignoreAdditiveBytes(tmplBytes, dstBytes, dstPath)
}

func mergeGitignoreAdditiveBytes(tmplBytes, dstBytes []byte, dstPath string) int {
	existing := make(map[string]bool)
	for _, line := range strings.Split(string(dstBytes), "\n") {
		existing[strings.TrimSpace(line)] = true
	}
	var toAppend []string
	for _, line := range strings.Split(string(tmplBytes), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !existing[trimmed] {
			toAppend = append(toAppend, trimmed)
			existing[trimmed] = true
		}
	}
	if len(toAppend) == 0 {
		return 0
	}
	updated := strings.TrimRight(string(dstBytes), "\n") + "\n" + strings.Join(toAppend, "\n") + "\n"
	_ = os.WriteFile(dstPath, []byte(updated), 0o644)
	return len(toAppend)
}

func normalizeLegacyTaskTitles(vaultDir string) int {
	tasksPath := filepath.Join(vaultDir, "memory", "tasks.json")
	if _, err := os.Stat(tasksPath); err != nil {
		return 0
	}
	count := 0
	lockPath := filepath.Join(vaultDir, "memory", ".tasks.lock")
	_ = store.With(context.Background(), store.RankTasks, lockPath, func(context.Context) error {
		data, err := os.ReadFile(tasksPath)
		if err != nil {
			return nil
		}
		var raw []map[string]interface{}
		if err := json.Unmarshal(data, &raw); err != nil {
			return nil
		}
		for _, item := range raw {
			title, _ := item["title"].(string)
			slug, _ := item["taskSlug"].(string)
			if title == "" {
				continue
			}
			sanitized := kernel.SanitizeTaskTitle(title, slug)
			if sanitized != title {
				item["title"] = sanitized
				count++
			}
		}
		if count > 0 {
			if b, err := json.MarshalIndent(raw, "", "  "); err == nil {
				return store.WriteAtomic(tasksPath, b, 0o644)
			}
		}
		return nil
	})
	return count
}

func removeLegacyMobileConsole(vaultDir string) bool {
	removed := false
	if b, err := os.ReadFile(filepath.Join(vaultDir, "memory", "active_artifact_dir.txt")); err == nil {
		artDir := strings.TrimSpace(string(b))
		if artDir != "" {
			legacyPath := filepath.Join(artDir, "hq_console_mobile.md")
			if err := os.Remove(legacyPath); err == nil {
				removed = true
			}
		}
	}
	return removed
}

func ensureStarterTopicPage(vaultDir string) bool {
	topicsDir := filepath.Join(vaultDir, "memory", "topics")
	_ = os.MkdirAll(topicsDir, 0o755)
	entries, err := os.ReadDir(topicsDir)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".md") {
				return false // user already has topic pages
			}
		}
	}
	starterPath := filepath.Join(topicsDir, "agy-hq-architecture.md")
	content := "# agy-hq Architecture & Harness Invariants\n" +
		"> **Summary:** Two-Layer Vault boundaries, Front Desk non-blocking rules, and 4-layer memory engine.\n\n" +
		"## Core Invariants\n" +
		"- **Two-Layer Vault Split:** Never commit PII or `local/` files to the public root repository; store personal notes in `local/notes/` and financial/tax records in `local/private/`.\n" +
		"- **Non-Blocking Front Desk:** The single Front Desk thread is strictly for coordination and quick answers (<= 3 lookup tool calls). Delegate coding, debugging, and open-ended research to background subagents (`invoke_subagent`) or dedicated task conversations (`hq spawn`).\n" +
		"- **Four-Layer Memory Engine (RFC-0006 / RFC-0024):** Keep `local/MEMORY.md` as a compact Active Priorities index (<= 40 lines & <= 2,200 bytes); distill deep technical or domain lessons into `local/memory/topics/<slug>.md` and verify turn claims via `hq memory verify-transcript` during `/sleep-consolidate`.\n"
	if err := os.WriteFile(starterPath, []byte(content), 0o644); err != nil {
		return false
	}
	return true
}

func ensureMemoryKnowledgeMapSection(vaultDir string) bool {
	memPath := filepath.Join(vaultDir, "MEMORY.md")
	b, err := os.ReadFile(memPath)
	if err != nil {
		return false
	}
	s := string(b)
	if strings.Contains(s, "## Knowledge Map") {
		return false
	}
	addition := "\n\n## Knowledge Map (Topic Wiki)\n" +
		"- `agy-hq-architecture` (`local/memory/topics/agy-hq-architecture.md`): Two-Layer Vault boundaries, Front Desk non-blocking rules, and 4-layer memory architecture.\n"
	updated := strings.TrimRight(s, "\n") + addition
	if err := os.WriteFile(memPath, []byte(updated), 0o644); err != nil {
		return false
	}
	return true
}

func upgradeSleepConsolidateTriggerModel(vaultDir string) bool {
	trigPath := filepath.Join(vaultDir, "triggers.yaml")
	b, err := os.ReadFile(trigPath)
	if err != nil {
		return false
	}
	s := string(b)
	newBlock := "  - id: sleep-consolidate\n    cron: \"CRON_TZ=America/Los_Angeles 30 23 * * *\"\n    model: gemini-4-carbon-high\n    skill: sleep-consolidate"
	for _, oldModel := range []string{"flash", "gemini-4-argon-high"} {
		oldBlock := "  - id: sleep-consolidate\n    cron: \"CRON_TZ=America/Los_Angeles 30 23 * * *\"\n    model: " + oldModel + "\n    skill: sleep-consolidate"
		if strings.Contains(s, oldBlock) {
			updated := strings.Replace(s, oldBlock, newBlock, 1)
			if err := os.WriteFile(trigPath, []byte(updated), 0o644); err == nil {
				return true
			}
		}
	}
	return false
}

func upgradeV7ProactiveTriggers(vaultDir string) bool {
	trigPath := filepath.Join(vaultDir, "triggers.yaml")
	b, err := os.ReadFile(trigPath)
	if err != nil {
		return false
	}
	s := string(b)
	if strings.Contains(s, "mode: daemon_gatekeeper") || strings.Contains(s, "dedup_mode:") {
		return false
	}
	updated := s
	oldEdgar := "  - id: edgar-close-watch\n    cron: \"CRON_TZ=America/Los_Angeles 30 13 * * 1-5\"\n    model: flash\n    precheck_cmd: [\"./bin/hq\", \"status\", \"--quiet\"]\n    skill: thesis-check"
	newEdgar := "  - id: edgar-close-watch\n    cron: \"CRON_TZ=America/Los_Angeles 30 13 * * 1-5\"\n    mode: daemon_gatekeeper\n    model: flash\n    precheck_cmd: [\"./bin/hq\", \"status\", \"--quiet\"]\n    dedup_mode: stdout_sha256\n    delivery: interrupt_on_breach\n    skill: thesis-check"
	if strings.Contains(updated, oldEdgar) {
		updated = strings.Replace(updated, oldEdgar, newEdgar, 1)
	}
	oldMorning := "  - id: morning-brief\n    cron: \"CRON_TZ=America/Los_Angeles 30 7 * * *\"\n    model: flash\n    skill: morning-brief"
	newMorning := "  - id: morning-brief\n    cron: \"CRON_TZ=America/Los_Angeles 30 7 * * *\"\n    mode: front_desk_cron\n    model: flash\n    delivery: interrupt\n    skill: morning-brief"
	if strings.Contains(updated, oldMorning) {
		updated = strings.Replace(updated, oldMorning, newMorning, 1)
	}
	oldSleep := "  - id: sleep-consolidate\n    cron: \"CRON_TZ=America/Los_Angeles 30 23 * * *\"\n    model: gemini-4-carbon-high\n    skill: sleep-consolidate"
	newSleep := "  - id: sleep-consolidate\n    cron: \"CRON_TZ=America/Los_Angeles 30 23 * * *\"\n    mode: isolated_worker\n    model: gemini-4-carbon-high\n    delivery: silent_ledger\n    skill: sleep-consolidate"
	if strings.Contains(updated, oldSleep) {
		updated = strings.Replace(updated, oldSleep, newSleep, 1)
	}
	if updated == s {
		return false
	}
	return os.WriteFile(trigPath, []byte(updated), 0o600) == nil
}

func migrateV5TaskBoardHierarchy(vaultDir string) (int, int) {
	backfilled := 0
	if err := kernel.UpdateTasks(vaultDir, func(tasks []kernel.ActiveTask) ([]kernel.ActiveTask, bool, error) {
		for i := range tasks {
			ek := tasks[i].EffectiveKind()
			es := tasks[i].EffectiveScope()
			if tasks[i].Kind != ek || tasks[i].Scope != es {
				tasks[i].Kind = ek
				tasks[i].Scope = es
				backfilled++
			}
		}
		return tasks, backfilled > 0, nil
	}); err != nil {
		return 0, 0
	}
	rep, err := kernel.CompactTasks(vaultDir, kernel.CompactTasksOptions{
		IdleDormantArchiveAfter: 365 * 24 * time.Hour,
	})
	if err != nil || rep == nil {
		return backfilled, 0
	}
	return backfilled, len(rep.RotatedColdSlugs)
}

func upgradeV8GlobalPluginTriggers(vaultDir string) bool {
	trigPath := filepath.Join(vaultDir, "triggers.yaml")
	b, err := os.ReadFile(trigPath)
	if err != nil {
		return false
	}
	s := string(b)
	updated := strings.ReplaceAll(s, `"./bin/hq"`, `"hq"`)
	updated = strings.ReplaceAll(updated, `'./bin/hq'`, `'hq'`)
	if updated == s {
		return false
	}
	return os.WriteFile(trigPath, []byte(updated), 0o600) == nil
}

func dirHasEntries(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".") {
			return true
		}
	}
	return false
}

func seedActiveExistingVaultStarters(vaultDir, templateDir string) []string {
	var seeded []string
	trySeed := func(slug string) {
		if changed, _, err := AddStarterSkill(vaultDir, templateDir, slug, false); err == nil && changed {
			seeded = append(seeded, slug)
		}
	}

	if _, err := os.Stat(filepath.Join(vaultDir, "private", "gchat")); err == nil || dirHasEntries(filepath.Join(vaultDir, "connectors", "gchat")) {
		trySeed("gchat")
	}
	if _, err := os.Stat(filepath.Join(vaultDir, "memory", "tasks.json")); err == nil || dirHasEntries(filepath.Join(vaultDir, "worktrees")) {
		trySeed("swe-pulse")
	}
	if dirHasEntries(filepath.Join(vaultDir, "private", "ledger")) {
		trySeed("ledger-ingest")
	}
	if dirHasEntries(filepath.Join(vaultDir, "private", "taxes")) {
		trySeed("tax-prep")
	}
	if dirHasEntries(filepath.Join(vaultDir, "notes", "investing")) {
		trySeed("thesis-check")
		trySeed("filing-diff")
	}
	return seeded
}

var reTopicSlugRef = regexp.MustCompile(`topics/([a-z0-9][a-z0-9\-_]*)\.md`)

func migrateV10MemoryV2(vaultDir string) string {
	for _, rel := range []string{
		filepath.Join("memory", "journal", "archive"),
		filepath.Join("memory", "progress", "archived"),
		filepath.Join("memory", "topics", "archived"),
		filepath.Join("memory", "entities", "archived"),
		filepath.Join("notes", "briefs", "archive"),
	} {
		_ = os.MkdirAll(filepath.Join(vaultDir, rel), 0o700)
	}

	beforeFacts, afterFacts, _ := CompactFacts(vaultDir)
	strippedMap := stripRedundantKnowledgeMapFromMemoryMD(vaultDir)

	activeSlugs := make(map[string]bool)
	if tasks, err := kernel.ListTasks(vaultDir); err == nil {
		for _, t := range tasks {
			st := strings.ToLower(strings.TrimSpace(t.Status))
			if st != "done" && st != "archived" && strings.TrimSpace(t.TaskSlug) != "" {
				activeSlugs[strings.ToLower(strings.TrimSpace(t.TaskSlug))] = true
			}
		}
	}
	archivedProgress := SweepOrphanProgress(vaultDir, activeSlugs, time.Now().UTC())
	upgradedTrigger := upgradeV10SleepConsolidateTrigger(vaultDir)

	return fmt.Sprintf("Upgraded Memory v2 (facts=%d->%d, strippedKnowledgeMap=%v, orphanProgressArchived=%d, sleepGatekeeper=%v)",
		beforeFacts, afterFacts, strippedMap, len(archivedProgress), upgradedTrigger)
}

func stripRedundantKnowledgeMapFromMemoryMD(vaultDir string) bool {
	memPath := filepath.Join(vaultDir, "MEMORY.md")
	if !isRegularNonSymlinkFile(memPath) {
		return false
	}
	b, err := os.ReadFile(memPath)
	if err != nil {
		return false
	}
	content := strings.ReplaceAll(string(b), "\r\n", "\n")
	lines := strings.Split(content, "\n")

	startIdx := -1
	endIdx := len(lines)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if startIdx == -1 {
			if strings.HasPrefix(trimmed, "## Knowledge Map") {
				startIdx = i
			}
		} else if strings.HasPrefix(trimmed, "## ") {
			endIdx = i
			break
		}
	}
	if startIdx == -1 {
		return false
	}

	// Verify every topic slug referenced in ## Knowledge Map already exists on disk before stripping.
	topicsDir := filepath.Join(vaultDir, "memory", "topics")
	sectionText := strings.Join(lines[startIdx:endIdx], "\n")
	matches := reTopicSlugRef.FindAllStringSubmatch(sectionText, -1)
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tp := filepath.Join(topicsDir, m[1]+".md")
		if _, err := os.Stat(tp); err != nil {
			return false
		}
	}

	var kept []string
	kept = append(kept, lines[:startIdx]...)
	kept = append(kept, lines[endIdx:]...)
	updated := strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n"
	if updated == content {
		return false
	}
	err = withMemoryLock(vaultDir, func() error {
		return store.WriteAtomic(memPath, []byte(updated), 0o600)
	})
	return err == nil
}

func upgradeV10SleepConsolidateTrigger(vaultDir string) bool {
	trigPath := filepath.Join(vaultDir, "triggers.yaml")
	if !isRegularNonSymlinkFile(trigPath) {
		return false
	}
	b, err := os.ReadFile(trigPath)
	if err != nil {
		return false
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	if strings.Contains(s, "dream-plan") {
		return false
	}

	lines := strings.Split(s, "\n")
	startIdx := -1
	endIdx := len(lines)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if startIdx == -1 {
			if trimmed == "- id: sleep-consolidate" {
				startIdx = i
			}
		} else {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "- id:") || (len(line) > 0 && line[0] != ' ' && line[0] != '\t') {
				endIdx = i
				break
			}
		}
	}
	if startIdx == -1 {
		return false
	}

	block := lines[startIdx:endIdx]
	hasIsolatedMode := false
	hasPrecheck := false
	for _, l := range block {
		t := strings.TrimSpace(l)
		if t == "mode: isolated_worker" {
			hasIsolatedMode = true
		}
		if strings.HasPrefix(t, "precheck_cmd:") {
			hasPrecheck = true
		}
	}
	if !hasIsolatedMode || hasPrecheck {
		return false
	}

	var updatedBlock []string
	insertedPrecheck := false
	for _, l := range block {
		t := strings.TrimSpace(l)
		if t == "mode: isolated_worker" {
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			updatedBlock = append(updatedBlock, indent+"mode: daemon_gatekeeper")
			continue
		}
		if strings.HasPrefix(t, "delivery:") && !insertedPrecheck {
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			updatedBlock = append(updatedBlock,
				indent+`precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]`,
				indent+"dedup_mode: exit_zero_nonempty",
			)
			insertedPrecheck = true
		}
		updatedBlock = append(updatedBlock, l)
	}
	if !insertedPrecheck {
		updatedBlock = append(updatedBlock,
			`    precheck_cmd: ["hq", "memory", "dream-plan", "--precheck"]`,
			"    dedup_mode: exit_zero_nonempty",
		)
	}

	var outLines []string
	outLines = append(outLines, lines[:startIdx]...)
	outLines = append(outLines, updatedBlock...)
	outLines = append(outLines, lines[endIdx:]...)
	updated := strings.Join(outLines, "\n")
	if updated == s {
		return false
	}
	return store.WriteAtomic(trigPath, []byte(updated), 0o600) == nil
}

func upgradeV12MorningBriefCompactTrigger(vaultDir string) bool {
	trigPath := filepath.Join(vaultDir, "triggers.yaml")
	if !isRegularNonSymlinkFile(trigPath) {
		return false
	}
	b, err := os.ReadFile(trigPath)
	if err != nil {
		return false
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	startIdx := -1
	endIdx := len(lines)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if startIdx == -1 {
			if trimmed == "- id: morning-brief" {
				startIdx = i
			}
		} else {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "- id:") || (len(line) > 0 && line[0] != ' ' && line[0] != '\t') {
				endIdx = i
				break
			}
		}
	}
	if startIdx == -1 {
		return false
	}

	block := lines[startIdx:endIdx]
	hasFrontDeskMode := false
	hasCompactField := false
	for _, l := range block {
		t := strings.TrimSpace(l)
		if t == "mode: front_desk_cron" {
			hasFrontDeskMode = true
		}
		if strings.HasPrefix(t, "compact_before_run:") {
			hasCompactField = true
		}
	}
	if !hasFrontDeskMode || hasCompactField {
		return false
	}

	var updatedBlock []string
	inserted := false
	for _, l := range block {
		updatedBlock = append(updatedBlock, l)
		t := strings.TrimSpace(l)
		if !inserted && strings.HasPrefix(t, "tier:") {
			indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
			updatedBlock = append(updatedBlock, indent+"compact_before_run: true")
			inserted = true
		}
	}
	if !inserted {
		for idx, l := range updatedBlock {
			t := strings.TrimSpace(l)
			if t == "mode: front_desk_cron" {
				indent := l[:len(l)-len(strings.TrimLeft(l, " \t"))]
				tail := append([]string{indent + "compact_before_run: true"}, updatedBlock[idx+1:]...)
				updatedBlock = append(updatedBlock[:idx+1], tail...)
				break
			}
		}
	}

	var outLines []string
	outLines = append(outLines, lines[:startIdx]...)
	outLines = append(outLines, updatedBlock...)
	outLines = append(outLines, lines[endIdx:]...)
	updated := strings.Join(outLines, "\n")
	if updated == s {
		return false
	}
	return store.WriteAtomic(trigPath, []byte(updated), 0o600) == nil
}

// mergeMissingTopLevelYAMLBlocksFromTemplate checks if template YAML (from disk or embedded FS)
// has top-level keys ("key:") absent from the user's local YAML, and appends their block non-destructively.
func mergeMissingTopLevelYAMLBlocksFromTemplate(templateDir, tmplName, dstPath string) []string {
	tmplBytes, err1 := ReadTemplateFile(templateDir, tmplName)
	dstBytes, err2 := os.ReadFile(dstPath)
	if err1 != nil || err2 != nil {
		return nil
	}
	return mergeMissingTopLevelYAMLBlocksBytes(tmplBytes, dstBytes, dstPath)
}

func mergeMissingTopLevelYAMLBlocksBytes(tmplBytes, dstBytes []byte, dstPath string) []string {
	dstKeys := make(map[string]bool)
	for _, blk := range yamlmini.SplitTopLevelBlocks(string(dstBytes)) {
		dstKeys[blk.Key] = true
	}
	blocks := yamlmini.SplitTopLevelBlocks(string(tmplBytes))

	var addedKeys []string
	var appendedBlocks []string
	for _, blk := range blocks {
		if blk.Key != "" && !dstKeys[blk.Key] {
			addedKeys = append(addedKeys, blk.Key)
			appendedBlocks = append(appendedBlocks, blk.Content)
			dstKeys[blk.Key] = true
		}
	}
	if len(appendedBlocks) > 0 {
		updated := strings.TrimRight(string(dstBytes), "\n") +
			"\n\n# --- Added by hq migrate ---\n" +
			strings.Join(appendedBlocks, "\n") + "\n"
		_ = os.WriteFile(dstPath, []byte(updated), 0o644)
	}
	return addedKeys
}
