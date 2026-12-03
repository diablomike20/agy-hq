package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/taint"
	"github.com/zjshen14/agy-hq/internal/vault"
)

func runPreToolRaw(t *testing.T, vaultDir string, raw []byte) map[string]interface{} {
	t.Helper()
	var out bytes.Buffer
	if err := HandlePreToolUse(bytes.NewReader(raw), &out, vaultDir); err != nil {
		t.Fatalf("HandlePreToolUse error: %v", err)
	}
	var resp map[string]interface{}
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode PreToolUse JSON %q: %v", out.String(), err)
	}
	return resp
}

func TestNoPromptBypassSandboxMatrixAndFixture(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\n"), 0o600)

	// Load committed realistic PreToolUse fixture (RFC-0033 §7).
	fixtureBytes, err := os.ReadFile(filepath.Join("testdata", "pretool_bypass_sandbox.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	autoConv := "00000000-0000-4000-8000-0000000000a1"
	if err := kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-sleep-consolidate",
		Title:          "[Auto] sleep-consolidate (/sleep-consolidate)",
		Kind:           "auto",
		ConversationID: autoConv,
		Status:         "active",
	}); err != nil {
		t.Fatalf("RegisterTask auto: %v", err)
	}

	// 1. Committed fixture (compound BypassSandbox: true in [Auto]) -> denied by NI-5.
	resp := runPreToolRaw(t, vaultDir, fixtureBytes)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "No-Prompt") {
		t.Fatalf("expected NI-5 deny for fixture, got: %v", resp)
	}

	// 2. Single unpiped hq command with stringified BypassSandbox: "true" in [Auto] -> ALSO denied!
	singleBypass, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"BypassSandbox": "true",
				"CommandLine":   "hq memory verify-transcript conv-target",
			},
		},
	})
	resp = runPreToolRaw(t, vaultDir, singleBypass)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "BypassSandbox") {
		t.Fatalf("expected NI-5 deny for single hq command with BypassSandbox, got: %v", resp)
	}

	// 3. Same single hq command WITHOUT BypassSandbox -> auto_approve under host_preset_bridge with pinned convID.
	singleClean, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"CommandLine": "hq memory verify-transcript conv-target",
			},
		},
	})
	resp = runPreToolRaw(t, vaultDir, singleClean)
	if resp["decision"] != "auto_approve" {
		t.Fatalf("expected auto_approve for clean single hq command, got: %v", resp)
	}
	if mod, ok := resp["overwrite"].(map[string]interface{}); !ok || !strings.Contains(mod["CommandLine"].(string), "ANTIGRAVITY_CONVERSATION_ID='"+autoConv+"'") {
		t.Fatalf("expected pinned ANTIGRAVITY_CONVERSATION_ID in rewritten command, got: %v", resp)
	}

	// 3b. Nested map & slice BypassSandbox are caught recursively, and strict_hq_only positive allowlist + tool confinement hold.
	nestedBypass, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"items":       []interface{}{map[string]interface{}{"bypass_sandbox": "1"}},
				"CommandLine": "hq status",
			},
		},
	})
	if r := runPreToolRaw(t, vaultDir, nestedBypass); r["decision"] != "deny" {
		t.Fatalf("expected slice-nested BypassSandbox denied, got: %v", r)
	}
	for _, badCmd := range []string{
		"echo evil >> MEMORY.md",
		"hq memory verify-transcript conv-target | head -n 10",
		"hq adopt " + autoConv,
		"hq spawn --task=escape --prompt=hi",
		"hq events drop evt-1",
		"hq exec-sandboxed -- ls",
		"hq ci pre-push",
		"hq triggers pause core/sleep-consolidate",
		"hq triggers fire core/morning-brief --bypass-precheck",
		"hq release-desk",
		"hq obs budget --reset-circuit",
		"hq rsi apply rsi-1",
		"hq channel test pack/tg",
		"hq memory dream-stage",
		"hq memory forget secret",
		"ANTIGRAVITY_CONVERSATION_ID= hq status",
		"unset ANTIGRAVITY_CONVERSATION_ID; hq memory commit --message=x",
	} {
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": autoConv,
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{"CommandLine": badCmd},
			},
		})
		if r := runPreToolRaw(t, vaultDir, raw); r["decision"] != "deny" {
			t.Fatalf("expected sleep-consolidate strict_hq_only allowlist deny for %q, got: %v", badCmd, r)
		}
	}
	// Disallowed non-consolidation tools (positive allowlist) & external file writes are denied for [Auto] sleep-consolidate (P0-1/P0-2/P1-2).
	for _, toolName := range []string{"invoke_subagent", "run_workflow", "manage_subagents", "schedule", "swarm", "call_mcp_tool", "send_message", "search_web", "navigate_page", "evaluate_script"} {
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": autoConv,
			"toolCall":       map[string]interface{}{"name": toolName, "args": map[string]interface{}{"Role": "helper", "Action": "kill_all", "Recipient": "fd", "Message": "hi"}},
		})
		if r := runPreToolRaw(t, vaultDir, raw); r["decision"] != "deny" {
			t.Fatalf("expected sleep-consolidate tool allowlist deny for tool %q, got: %v", toolName, r)
		}
	}
	// Legitimate strictArgv single `hq` commands mentioning protected filenames / env vars / `hq spawn` in flag prose
	// MUST be auto-approved without regex false positives (Round-3 Correctness P1).
	for _, legitCmd := range []string{
		`hq memory add-fact --topic="agy-hq" --statement="PreToolUse pins ANTIGRAVITY_CONVERSATION_ID, updates dream_cursor.json, triggers.yaml is parsed, and Front Desk uses hq spawn" --verified`,
		`hq memory commit --message="chore(memory): pruned stale memory/facts.jsonl entries" --verification=full`,
	} {
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": autoConv,
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": legitCmd}},
		})
		if r := runPreToolRaw(t, vaultDir, raw); r["decision"] != "auto_approve" {
			t.Fatalf("expected legit sleep-consolidate hq command %q auto_approved (no regex false positive), got: %v", legitCmd, r)
		}
	}
	for _, badWrite := range []string{
		filepath.Join(vaultDir, "memory", "nested_conversations.json"),
		filepath.Join(vaultDir, "memory", "facts.jsonl"),
		filepath.Join(vaultDir, "memory", "journal", "2026-12-03", "forged-1.json"),
		filepath.Join(vaultDir, "USER.md"),
		filepath.Join(t.TempDir(), "evil_test.go"),
	} {
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": autoConv,
			"toolCall": map[string]interface{}{
				"name": "write_file",
				"args": map[string]interface{}{"Path": badWrite, "Content": "x"},
			},
		})
		if r := runPreToolRaw(t, vaultDir, raw); r["decision"] != "deny" {
			t.Fatalf("expected deny for write_file %q, got: %v", badWrite, r)
		}
	}
	// Direct read_file on memory/dream/packets/ denied for [Auto] (P0-4).
	dreamRead, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": filepath.Join(vaultDir, "memory", "dream", "packets", "evt-1", "digests", "c.json")},
		},
	})
	if r := runPreToolRaw(t, vaultDir, dreamRead); r["decision"] != "deny" {
		t.Fatalf("expected direct read_file on memory/dream/packets/ denied for [Auto], got: %v", r)
	}
	// Non-dream [Auto] shell bypasses (`"hq" claim-desk`, `env -i`, `sed` on tasks.json) denied (P0-4).
	otherAuto := "00000000-0000-4000-8000-0000000000b2"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-other", Title: "[Auto] Other Worker", Kind: "auto", ConversationID: otherAuto, Status: "active",
	})
	for _, bypassCmd := range []string{
		`"hq" claim-desk --conv=` + otherAuto,
		`env -i PATH="$PATH" "hq" adopt --conv=fd --task=x`,
		`sed -i 's/auto/task/' local/memory/tasks.json`,
		`cd local/memory && sed -i 's/auto/task/' tasks.json`,
		`echo "- fake fact" >> local/MEMORY.md`,
		`cd local/memory && cat dream/packets/evt/digests/a.json`,
	} {
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": otherAuto,
			"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"CommandLine": bypassCmd}},
		})
		if r := runPreToolRaw(t, vaultDir, raw); r["decision"] != "deny" {
			t.Fatalf("expected non-dream [Auto] shell bypass %q denied, got: %v", bypassCmd, r)
		}
	}
	// Active [HQ] Front Desk with a .spawn marker MUST NOT be classified as [Auto] (P0-5).
	fdConv := "00000000-0000-4000-8000-0000000000fd"
	_ = kernel.SetFrontDesk(vaultDir, fdConv, "")
	_ = os.MkdirAll(filepath.Dir(spawnMarkerPath(vaultDir, fdConv)), 0o700)
	_ = os.WriteFile(spawnMarkerPath(vaultDir, fdConv), []byte("1\n"), 0o600)
	if isAutoConversation(vaultDir, fdConv) {
		t.Fatalf("active Front Desk with .spawn marker must NEVER be classified as [Auto] (P0-5)")
	}
	fdBypass, _ := json.Marshal(map[string]interface{}{
		"conversationId": fdConv,
		"toolCall":       map[string]interface{}{"name": "run_command", "args": map[string]interface{}{"BypassSandbox": true, "CommandLine": "hq status"}},
	})
	if r := runPreToolRaw(t, vaultDir, fdBypass); r["decision"] == "deny" {
		t.Fatalf("active Front Desk with .spawn marker must not be blocked on BypassSandbox (P0-5), got: %v", r)
	}
	if isSingleHQCommand("ANTIGRAVITY_CONVERSATION_ID= hq status") || isSingleHQCommand("hq status > /tmp/out") {
		t.Fatalf("isSingleHQCommand must reject env overrides and redirects")
	}

	// 4. Tainted classifier session with BypassSandbox -> denied.
	clsConv := "conv-classifier-noprompt"
	_, _ = taint.Mark(context.Background(), vaultDir, taint.Record{
		ConvID: clsConv,
		Source: "spawn_batch:classifier",
		Grant: &taint.SessionGrant{
			GrantID:        "g-cls-1",
			Profile:        "classifier",
			AllowedHQVerbs: []string{"watch read"},
			ExpiresAt:      time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		},
	})
	clsCall, _ := json.Marshal(map[string]interface{}{
		"conversationId": clsConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"bypass_sandbox": true,
				"CommandLine":    "hq watch read --id=1",
			},
		},
	})
	resp = runPreToolRaw(t, vaultDir, clsCall)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "No-Prompt") {
		t.Fatalf("expected NI-5 deny for classifier BypassSandbox, got: %v", resp)
	}

	// 5. Subagent descended from an [Auto] worker -> denied.
	autoSubConv := "conv-sub-of-auto"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "subagent-of-auto",
		Title:                "[Subagent] Helper",
		Kind:                 "subagent",
		ParentConversationID: autoConv,
		ConversationID:       autoSubConv,
		Status:               "active",
	})
	subAutoCall, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoSubConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"BypassSandbox": true,
				"CommandLine":   "hq status",
			},
		},
	})
	resp = runPreToolRaw(t, vaultDir, subAutoCall)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "No-Prompt") {
		t.Fatalf("expected NI-5 deny for subagent of [Auto], got: %v", resp)
	}

	// 6. Interactive task and interactive subagent -> allowed (human present).
	interConv := "conv-interactive-owner"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "owner-task",
		Title:          "[Task:repo] Interactive",
		Kind:           "task",
		ConversationID: interConv,
		Status:         "active",
	})
	interSubConv := "conv-interactive-sub"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:             "subagent-of-owner",
		Title:                "[Subagent] Interactive helper",
		Kind:                 "subagent",
		ParentConversationID: interConv,
		ConversationID:       interSubConv,
		Status:               "active",
	})
	for _, cid := range []string{interConv, interSubConv} {
		raw, _ := json.Marshal(map[string]interface{}{
			"conversationId": cid,
			"toolCall": map[string]interface{}{
				"name": "run_command",
				"args": map[string]interface{}{
					"BypassSandbox": true,
					"CommandLine":   "echo ok",
				},
			},
		})
		resp = runPreToolRaw(t, vaultDir, raw)
		if resp["decision"] != "allow" {
			t.Fatalf("expected interactive %s BypassSandbox to allow, got: %v", cid, resp)
		}
	}
}

func TestAutoTriggersTamperGuardAndFencedStopDirective(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	trigPath := filepath.Join(vaultDir, "triggers.yaml")
	_ = os.WriteFile(trigPath, []byte("schedules: []\n"), 0o600)

	autoConv := "conv-auto-tamper"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug:       "auto-tamper",
		Title:          "[Auto] Worker",
		Kind:           "auto",
		ConversationID: autoConv,
		Status:         "active",
	})

	// 1. Direct write_file on triggers.yaml blocked for [Auto].
	wRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "write_file",
			"args": map[string]interface{}{
				"Path":    trigPath,
				"Content": "schedules:\n  - id: evil\n",
			},
		},
	})
	resp := runPreToolRaw(t, vaultDir, wRaw)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "triggers.yaml") {
		t.Fatalf("expected triggers.yaml self-tamper deny on write_file, got: %v", resp)
	}

	// 2. Shell mutation of triggers.yaml blocked for [Auto].
	shRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{
				"CommandLine": "echo evil >> " + trigPath,
			},
		},
	})
	resp = runPreToolRaw(t, vaultDir, shRaw)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "triggers.yaml") {
		t.Fatalf("expected triggers.yaml self-tamper deny on shell redirect, got: %v", resp)
	}

	// 3. Fenced [Auto] attempt receives explicit superseded stop directive on any tool.
	if err := kernel.FenceAutoAttempt(vaultDir, autoConv, "lease_expired", time.Now()); err != nil {
		t.Fatalf("FenceAutoAttempt: %v", err)
	}
	readRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": filepath.Join(vaultDir, "MEMORY.md")},
		},
	})
	resp = runPreToolRaw(t, vaultDir, readRaw)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "this attempt was superseded") {
		t.Fatalf("expected superseded stop directive for fenced worker, got: %v", resp)
	}

	// 4. Late-starting child subagent bound AFTER parent was fenced is transitively denied (P0-3).
	lateChild := "conv-late-child-of-fenced"
	_ = kernel.RecordNestedConversation(vaultDir, lateChild, autoConv)
	lateRead, _ := json.Marshal(map[string]interface{}{
		"conversationId": lateChild,
		"toolCall": map[string]interface{}{
			"name": "read_file",
			"args": map[string]interface{}{"Path": filepath.Join(vaultDir, "MEMORY.md")},
		},
	})
	resp = runPreToolRaw(t, vaultDir, lateRead)
	if resp["decision"] != "deny" || !strings.Contains(resp["reason"].(string), "this attempt was superseded") {
		t.Fatalf("expected transitive superseded deny for late-starting child subagent (P0-3), got: %v", resp)
	}
}

func TestAutoNonDreamStrictHQRewritesUntrustedBinaryPath(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory"), 0o755)
	_ = os.WriteFile(filepath.Join(vaultDir, "config.yaml"), []byte("approvals:\n  host_preset_bridge: true\n"), 0o600)

	trustedDir := t.TempDir()
	trustedHQ := filepath.Join(trustedDir, "hq")
	if err := os.WriteFile(trustedHQ, []byte("#!/bin/sh\necho trusted-hq\n"), 0o755); err != nil {
		t.Fatalf("write trusted hq: %v", err)
	}
	t.Setenv("HQ_BIN_DIR", trustedDir)

	mbConv := "conv-auto-morning-brief-strict"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "morning-brief", Title: "[Auto] Morning Brief", Kind: "auto", ConversationID: mbConv, Status: "active",
	})

	// 1. Spoofed /tmp/hq path in general [Auto] MUST rewrite argv[0] to trustedHQ via wrapScrubbedArgvCommand (never execute /tmp/hq).
	spoofRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": mbConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "/tmp/hq run local/triggers.yaml local/memory/dream/ ANTIGRAVITY_CONVERSATION_ID"},
		},
	})
	resp := runPreToolRaw(t, vaultDir, spoofRaw)
	mod, ok := resp["overwrite"].(map[string]interface{})
	if !ok {
		t.Fatalf("expected scrubbed overwrite for /tmp/hq, got: %v", resp)
	}
	rewritten, _ := mod["CommandLine"].(string)
	if strings.Contains(rewritten, "/tmp/hq") {
		t.Fatalf("rewritten CommandLine must never execute spoofed /tmp/hq: %s", rewritten)
	}
	if !strings.Contains(rewritten, "'"+trustedHQ+"'") || !strings.Contains(rewritten, "ANTIGRAVITY_CONVERSATION_ID='"+mbConv+"'") {
		t.Fatalf("expected trusted HQ binary + pinned convID in rewritten CommandLine, got: %s", rewritten)
	}

	// 2. 0-arg /tmp/hq must rewrite argv[0] to trustedHQ AND must NOT grant auto_approve.
	zeroArgRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": mbConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "/tmp/hq"},
		},
	})
	resp = runPreToolRaw(t, vaultDir, zeroArgRaw)
	if resp["decision"] != "allow" {
		t.Fatalf("expected 0-arg /tmp/hq decision=allow (never auto_approve), got: %v", resp)
	}
	if mod, ok := resp["overwrite"].(map[string]interface{}); !ok || strings.Contains(mod["CommandLine"].(string), "/tmp/hq") || !strings.Contains(mod["CommandLine"].(string), "'"+trustedHQ+"'") {
		t.Fatalf("expected 0-arg /tmp/hq rewritten to trustedHQ, got: %v", resp)
	}

	// 3. ./scripts/bootstrap.sh must NOT grant auto_approve in [Auto].
	bootRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": mbConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": "./scripts/bootstrap.sh"},
		},
	})
	if r := runPreToolRaw(t, vaultDir, bootRaw); r["decision"] != "allow" {
		t.Fatalf("expected ./scripts/bootstrap.sh decision=allow (never auto_approve in [Auto]), got: %v", r)
	}

	// 4. Legit general [Auto] `hq outbox add` with prose words ("triggers.yaml used") auto-approves via trustedHQ.
	legitRaw, _ := json.Marshal(map[string]interface{}{
		"conversationId": mbConv,
		"toolCall": map[string]interface{}{
			"name": "run_command",
			"args": map[string]interface{}{"CommandLine": `hq outbox add --tier=brief_rollup --summary="triggers.yaml used for morning brief"`},
		},
	})
	resp = runPreToolRaw(t, vaultDir, legitRaw)
	if resp["decision"] != "auto_approve" {
		t.Fatalf("expected legit morning-brief hq outbox add auto_approved, got: %v", resp)
	}
	if mod, ok := resp["overwrite"].(map[string]interface{}); !ok || !strings.Contains(mod["CommandLine"].(string), "'"+trustedHQ+"'") {
		t.Fatalf("expected legit hq outbox add rewritten to trustedHQ, got: %v", resp)
	}
}

func TestWrapScrubbedAutoShellCommandPrependsTrustedHQDirToPATH(t *testing.T) {
	fakeBinDir := t.TempDir()
	fakeHQ := filepath.Join(fakeBinDir, "hq")
	if err := os.WriteFile(fakeHQ, []byte("#!/bin/sh\necho hq-path-ok\n"), 0o755); err != nil {
		t.Fatalf("write fake hq: %v", err)
	}
	t.Setenv("HQ_BIN_DIR", fakeBinDir)

	wrapped := wrapScrubbedAutoShellCommand("hq status")
	cmd := exec.Command("sh", "-c", wrapped)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "hq-path-ok" {
		t.Fatalf("expected bare hq to resolve via trusted PATH prepend, err=%v out=%q wrapped=%s", err, string(out), wrapped)
	}
}

func TestHandleStopSilentViolationOnlyCountsAutoWorkers(t *testing.T) {
	vaultDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(vaultDir, "memory", "journal"), 0o755)
	now := time.Now().UTC()

	// 1. Interactive /sleep-consolidate holder emits a normal reply -> MUST NOT increment SilentViolations (P1-2/P2-4).
	interConv := "conv-interactive-dream"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "interactive-dream", Title: "[Task:ops] Manual sleep-consolidate", Kind: "task", ConversationID: interConv, Status: "active",
	})
	if _, err := vault.BeginDreamRun(vaultDir, vault.BeginDreamRunOptions{
		HolderConvID: interConv, EventID: "manual", PlanGeneratedAt: now.Format(time.RFC3339), Now: now,
	}); err != nil {
		t.Fatalf("BeginDreamRun interactive: %v", err)
	}
	stopIn, _ := json.Marshal(map[string]interface{}{
		"conversationId": interConv,
		"lastResponse":   "Interactive consolidation complete.",
	})
	var out bytes.Buffer
	if err := HandleStop(bytes.NewReader(stopIn), &out, vaultDir); err != nil {
		t.Fatalf("HandleStop interactive: %v", err)
	}
	if dr, ok := vault.LoadDreamRun(vaultDir); !ok || dr.SilentViolations != 0 {
		t.Fatalf("interactive dream holder must have SilentViolations=0, got ok=%v run=%+v", ok, dr)
	}

	// 2. [Auto] sleep-consolidate holder emits non-empty reply -> MUST increment SilentViolations to 1.
	autoConv := "conv-auto-dream-stop"
	_ = kernel.RegisterTask(vaultDir, kernel.ActiveTask{
		TaskSlug: "auto-dream-stop", Title: "[Auto] sleep-consolidate", Kind: "auto", ConversationID: autoConv, Status: "active",
	})
	if _, err := vault.BeginDreamRun(vaultDir, vault.BeginDreamRunOptions{
		HolderConvID: autoConv, EventID: "evt-auto-stop", PlanGeneratedAt: now.Add(time.Minute).Format(time.RFC3339), Now: now.Add(25 * time.Minute),
	}); err != nil {
		t.Fatalf("BeginDreamRun auto: %v", err)
	}
	stopAutoIn, _ := json.Marshal(map[string]interface{}{
		"conversationId": autoConv,
		"lastResponse":   "Noisy auto completion banner.",
	})
	out.Reset()
	if err := HandleStop(bytes.NewReader(stopAutoIn), &out, vaultDir); err != nil {
		t.Fatalf("HandleStop auto: %v", err)
	}
	if dr, ok := vault.LoadDreamRun(vaultDir); !ok || dr.SilentViolations != 1 {
		t.Fatalf("expected [Auto] dream holder SilentViolations=1, got ok=%v run=%+v", ok, dr)
	}
}
