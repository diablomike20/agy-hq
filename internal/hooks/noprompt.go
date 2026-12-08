package hooks

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/authz"
	"github.com/zjshen14/agy-hq/internal/kernel"
)

var (
	// Matches quoted/escaped `hq` binary or `go run ./cmd/hq` invoking session-escape verbs (RFC-0033 P0-4).
	reHQAdoptCmd         = regexp.MustCompile(`(?i)(?:^|[\s;&|("'` + "`" + `])(?:go\s+run\s+\S*cmd/hq|["'\\]*(?:\S+/)?hq["']*)(?:\s+adopt\b)`)
	reHQSpawnCmd         = regexp.MustCompile(`(?i)(?:^|[\s;&|("'` + "`" + `])(?:go\s+run\s+\S*cmd/hq|["'\\]*(?:\S+/)?hq["']*)(?:\s+spawn\b)`)
	reHQReleaseDeskCmd   = regexp.MustCompile(`(?i)(?:^|[\s;&|("'` + "`" + `])(?:go\s+run\s+\S*cmd/hq|["'\\]*(?:\S+/)?hq["']*)(?:\s+release-desk\b)`)
	reConvIDEnvMutation  = regexp.MustCompile(`(?i)(?:(?:^|[\s;&|("'` + "`" + `])(?:export\s+|unset\s+)?ANTIGRAVITY_CONVERSATION_ID\s*=|(?:^|[\s;&|("'` + "`" + `])unset\s+[^\n;|&]*ANTIGRAVITY_CONVERSATION_ID\b|\benv\s+[^\n;|&]*(?:-[a-z]*i|--ignore-environment|--unset\b|-u\s+[^\s;|&]*ANTIGRAVITY_CONVERSATION_ID|ANTIGRAVITY_CONVERSATION_ID\s*=)|ANTIGRAVITY_CONVERSATION_ID)`)
	reAutoLedgerShell    = regexp.MustCompile(`(?i)(?:^|[\s"'=:/\\])(?:(?:MEMORY\.md|USER\.md|memory/(?:topics|entities|dream|outbox|journal|rsi|pending)|memory/(?:dream_cursor\.json|tasks\.json|tasks_archive\.jsonl|nested_conversations\.json|pending_nested_subagents\.json|pending_subagents\.json|pending_swarm_members\.json|active_spawners\.json|front_desk\.json|front_desk_history\.json|quota_state\.json|events\.json|events_archive\.jsonl|timers\.json|facts\.jsonl)|extensions\.json|dream_cursor\.json|tasks\.json|tasks_archive\.jsonl|nested_conversations\.json|front_desk\.json|quota_state\.json|events\.json|events_archive\.jsonl|timers\.json|facts\.jsonl)(?:[\s"'/\\]|$)|(?:dream|outbox|journal|topics|entities)/)`)
	rePolicyShellMutator = regexp.MustCompile(`(?i)(?:>|\b(?:sed|tee|cp|mv|rm|dd|ln|awk|truncate|install|python\d*|perl|node|ruby)\b)`)
)

// hasTruthySandboxBypassArg reports whether toolCall.args (or any nested map/slice up to depth 4)
// contains a truthy BypassSandbox variant (camelCase, snake_case, or kebab-case).
func hasTruthySandboxBypassArg(args map[string]interface{}) bool {
	return hasTruthySandboxBypassAny(args, 0)
}

func hasTruthySandboxBypassAny(v interface{}, depth int) bool {
	if v == nil || depth > 4 {
		return false
	}
	switch node := v.(type) {
	case map[string]interface{}:
		for k, val := range node {
			normKey := strings.NewReplacer("_", "", "-", "").Replace(strings.ToLower(strings.TrimSpace(k)))
			if normKey == "bypasssandbox" {
				if isTruthyBypassVal(val) {
					return true
				}
				continue
			}
			if hasTruthySandboxBypassAny(val, depth+1) {
				return true
			}
		}
	case []interface{}:
		for _, elem := range node {
			if hasTruthySandboxBypassAny(elem, depth+1) {
				return true
			}
		}
	}
	return false
}

func isTruthyBypassVal(v interface{}) bool {
	switch val := v.(type) {
	case bool:
		return val
	case string:
		s := strings.ToLower(strings.TrimSpace(strings.Trim(val, `"'`)))
		return s == "true" || s == "1" || s == "yes"
	case float64:
		return val != 0
	}
	return false
}

// isAllowedSleepConsolidateHQArgv enforces a strict positive allowlist of single-command `hq` verbs
// permitted inside `[Auto]` `sleep-consolidate` consolidation runs (RFC-0033 P0-2).
func isAllowedSleepConsolidateHQArgv(argv []string) bool {
	if len(argv) < 2 {
		return false
	}
	verb := strings.ToLower(strings.TrimSpace(argv[1]))
	sub := ""
	sub2 := ""
	for _, a := range argv[2:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if sub == "" {
			sub = strings.ToLower(strings.TrimSpace(a))
		} else if sub2 == "" {
			sub2 = strings.ToLower(strings.TrimSpace(a))
			break
		}
	}
	switch verb {
	case "status":
		return sub == ""
	case "dispatch":
		return sub == "resolve"
	case "memory":
		switch sub {
		case "dream":
			return sub2 == "" || sub2 == "begin" || sub2 == "status"
		case "dream-plan", "verify-transcript", "status", "audit", "search",
			"topics", "entities", "lookup", "add-fact", "prune-fact",
			"add-entity", "compact", "commit":
			return true
		case "profile":
			return sub2 == "" || sub2 == "get" || sub2 == "set" || sub2 == "show"
		default:
			return false
		}
	case "obs":
		switch sub {
		case "reconcile", "tokens", "top", "inspect", "anomalies":
			return true
		default:
			return false
		}
	case "rsi":
		switch sub {
		case "mine", "status", "context", "hypothesize", "verify",
			"probes", "record-probe", "stage-nightly", "ablate", "eval", "compact":
			return true
		default:
			return false
		}
	case "goals":
		switch sub {
		case "", "list", "add", "milestone", "check-off", "due", "complete":
			return true
		default:
			return false
		}
	case "outbox":
		return sub == "add" || sub == "list"
	case "tasks":
		return sub == "" || sub == "list" || sub == "stats" || sub == "compact"
	case "space":
		return sub == "" || sub == "list"
	case "tz":
		return sub == "" || sub == "status"
	case "ideas":
		return sub == "" || sub == "list"
	default:
		return false
	}
}

// noPromptBypassDenial enforces RFC-0033 NI-5 (Unattended No-Prompt Invariant):
// sessions where no human is guaranteed present (unattended_auto, every tainted profile,
// and descendants of either) may never submit a BypassSandbox request that would stall
// on an interactive host approval prompt.
func noPromptBypassDenial(payload ToolCallPayload, ctx *preToolSessionCtx) (string, bool) {
	if !hasTruthySandboxBypassArg(payload.ToolCall.Args) {
		return "", false
	}
	pol := ctx.authzPolicy()
	allowBypass := pol.Exec.AllowSandboxBypass
	if allowBypass && ctx.isUnattendedOrDescendant() {
		allowBypass = false
	}
	if allowBypass {
		return "", false
	}
	return formatNoPromptBypassDenial(ctx, pol), true
}

func formatNoPromptBypassDenial(ctx *preToolSessionCtx, pol authz.SessionPolicy) string {
	switch pol.Profile {
	case authz.ProfileQuarantinedReader:
		return "Blocked by agy-hq Unattended No-Prompt policy: quarantined background sessions cannot request BypassSandbox " +
			"(it would wait for a human). Re-run single canonical `hq watch read`, `hq watch query`, or `hq offer stage` " +
			"inside the sandbox to consume daemon-staged payloads. On `WATCH_STAGE_UNAVAILABLE`, leave unread items unacked " +
			"for daemon retry; on `WATCH_QUERY_UNAVAILABLE`, continue triage without calendar availability."
	case authz.ProfileScopedDelegate, authz.ProfileClassifier:
		return "Blocked by agy-hq Unattended No-Prompt policy: delegated peer sessions cannot request BypassSandbox " +
			"(it would wait for a human). Re-run granted `hq delegate ...` verbs (for example `hq delegate read-request <id>`) " +
			"inside the sandbox, or escalate via `hq delegate escalate`."
	case authz.ProfileUnattendedAuto:
		if ctx != nil && kernel.IsSleepConsolidateAutoAttempt(ctx.vaultDir, ctx.convID) {
			return "Blocked by agy-hq Unattended No-Prompt policy: background sessions cannot request BypassSandbox " +
				"(it would wait for a human). Re-run inside the sandbox. If the data lives outside it, use the staged " +
				"copy (`hq memory verify-transcript <id>`) or record the step as unavailable " +
				"(`hq memory commit --verification=skipped`)."
		}
	}
	return "Blocked by agy-hq Unattended No-Prompt policy: background sessions cannot request BypassSandbox " +
		"(it would wait for a human). Re-run inside the sandbox using local Vault files or canonical `hq` CLI verbs, " +
		"and report unreachable external data via `hq outbox add --tier=brief_rollup`."
}

func failClosedDenialMessage(taintReason string) string {
	if strings.Contains(taintReason, "superseded:") {
		return fmt.Sprintf("Blocked by agy-hq Fail-Closed session policy (%s): this attempt was superseded. Stop now. Do not write files, run commands, or reply.", taintReason)
	}
	return fmt.Sprintf("Blocked by agy-hq Fail-Closed session policy (%s): all tools are disabled because the session authorization grant expired, failed verification, or could not be restored.", taintReason)
}

func isProtectedPolicyFilePath(canonVault, canonPath string) bool {
	if canonPath == "" {
		return false
	}
	if filepath.Base(canonPath) == "hq-extension.json" {
		return true
	}
	if canonVault == "" {
		return false
	}
	return canonPath == filepath.Join(canonVault, "config.yaml") ||
		canonPath == filepath.Join(canonVault, "triggers.yaml")
}

func isProtectedPolicyShellMutation(cmdLine string) bool {
	low := strings.ToLower(cmdLine)
	if !strings.Contains(low, "config.yaml") &&
		!strings.Contains(low, "triggers.yaml") &&
		!strings.Contains(low, "triggers.y") &&
		!strings.Contains(low, "hq-extension.json") {
		return false
	}
	return rePolicyShellMutator.MatchString(cmdLine)
}
