package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompletionCommandsCoverDispatchableTopLevelVerbs(t *testing.T) {
	cmds := completionCommands()
	seen := make(map[string]bool, len(cmds))
	for _, c := range cmds {
		seen[c] = true
	}
	for _, want := range []string{
		"version", "vault-path", "plugin", "channel", "init", "doctor", "status",
		"hook", "propose", "approve", "reject", "worktree", "heartbeat", "workspace",
		"spawn", "subagent", "gchat", "call", "daemon", "webui", "memory", "tasks",
		"outbox", "events", "timers", "progress", "ideas", "goals", "spaces", "obs",
		"rsi", "ci", "triggers", "dispatch", "extension", "connector", "connector-driver",
		"watch", "offer", "brief", "sidecar", "delegate", "pulse", "space", "cancel",
		"approvals", "tz", "monitor", "models", "completion",
	} {
		if !seen[want] {
			t.Errorf("completionCommands() missing top-level verb %q", want)
		}
	}
	if len(cmds) < 50 {
		t.Errorf("completionCommands() returned only %d verbs; expected the full top-level verb set", len(cmds))
	}
}

func TestCompletionScriptsCoverAllTopLevelCommands(t *testing.T) {
	cmds := completionCommands()
	scripts := map[string]string{
		"bash": bashCompletionScript(cmds),
		"zsh":  zshCompletionScript(cmds),
		"fish": fishCompletionScript(cmds),
	}
	for shell, script := range scripts {
		if strings.TrimSpace(script) == "" {
			t.Fatalf("%s completion script is empty", shell)
		}
		for _, cmd := range cmds {
			if !strings.Contains(script, cmd) {
				t.Errorf("%s completion script missing verb %q", shell, cmd)
			}
		}
	}
	if !strings.Contains(scripts["bash"], "complete -F _hq_complete hq") {
		t.Error("bash completion script does not register _hq_complete via complete -F")
	}
	if !strings.Contains(scripts["bash"], `compgen -W "bash zsh fish"`) {
		t.Error("bash completion script does not complete shells after `hq completion`")
	}
	if !strings.Contains(scripts["zsh"], "compdef _hq hq") {
		t.Error("zsh completion script does not register _hq via compdef")
	}
	if !strings.Contains(scripts["zsh"], "_describe -t shells 'shell' hq_shells") {
		t.Error("zsh completion script does not complete shells after `hq completion`")
	}
	if !strings.Contains(scripts["fish"], "complete -c hq") {
		t.Error("fish completion script does not register via complete -c hq")
	}
	if !strings.Contains(scripts["fish"], "bash zsh fish") {
		t.Error("fish completion script does not complete shells after `hq completion`")
	}
}

func TestHQCompletionCLI(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "hq-completion-test-bin")
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build cmd/hq failed: %v (%s)", err, string(out))
	}

	run := func(args ...string) (string, error) {
		cmd := exec.Command(binPath, args...)
		cmd.Env = append(os.Environ(),
			"HQ_VAULT_DIR="+t.TempDir(),
			"HQ_DISABLE_LS=1",
			"HQ_BRAIN_DIR="+filepath.Join(t.TempDir(), "brain"),
		)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		return stdout.String() + stderr.String(), err
	}

	for _, shell := range completionShells {
		out, err := run("completion", shell)
		if err != nil {
			t.Fatalf("hq completion %s failed: %v\n%s", shell, err, out)
		}
		for _, want := range []string{"vault-path", "completion", shell} {
			if !strings.Contains(out, want) {
				t.Errorf("hq completion %s output missing %q", shell, want)
			}
		}
	}

	if out, err := run("completion", "powershell"); err == nil {
		t.Errorf("hq completion powershell unexpectedly succeeded:\n%s", out)
	} else if !strings.Contains(out, "unsupported shell") {
		t.Errorf("hq completion powershell error message does not mention unsupported shell:\n%s", out)
	}

	if out, err := run("completion"); err == nil {
		t.Errorf("hq completion without a shell unexpectedly succeeded:\n%s", out)
	} else if !strings.Contains(out, "Usage: hq completion <shell>") {
		t.Errorf("hq completion without a shell does not print usage:\n%s", out)
	}

	if out, err := run("completion", "bash", "zsh"); err == nil {
		t.Errorf("hq completion with extra args unexpectedly succeeded:\n%s", out)
	}
}
