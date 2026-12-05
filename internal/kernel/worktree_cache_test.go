package kernel

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func runGitOrFail(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestWorktreeStatusCacheRemotePushInvalidationAndNoCachePruneSafety(t *testing.T) {
	forceWorktreeCacheForTest.Store(true)
	defer forceWorktreeCacheForTest.Store(false)

	tmp := t.TempDir()
	originDir := filepath.Join(tmp, "origin.git")
	repoDir := filepath.Join(tmp, "repo")
	vaultDir := filepath.Join(tmp, "vault")
	wtDir := filepath.Join(vaultDir, "worktrees", "repo-demo")

	if err := os.MkdirAll(originDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "nested"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(wtDir), 0o700); err != nil {
		t.Fatal(err)
	}

	runGitOrFail(t, originDir, "init", "--bare")
	runGitOrFail(t, repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "nested", "data.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGitOrFail(t, repoDir, "add", ".")
	runGitOrFail(t, repoDir, "commit", "-m", "init")
	runGitOrFail(t, repoDir, "remote", "add", "origin", originDir)
	runGitOrFail(t, repoDir, "push", "-u", "origin", "main")
	runGitOrFail(t, repoDir, "worktree", "add", "-b", "hq/demo", wtDir, "main")

	// 1. Initial inspection populates worktree_status_cache.json with mode 0600 and PushedToOrigin=false.
	now := time.Now()
	st1, err := InspectWorktrees(vaultDir, now)
	if err != nil || len(st1) != 1 {
		t.Fatalf("expected 1 worktree status, got err=%v st=%+v", err, st1)
	}
	if !st1[0].Clean || st1[0].PushedToOrigin {
		t.Fatalf("expected Clean=true, PushedToOrigin=false before push, got %+v", st1[0])
	}
	cacheFile := worktreeStatusCachePath(vaultDir)
	info, err := os.Stat(cacheFile)
	if err != nil {
		t.Fatalf("expected worktree_status_cache.json: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected worktree_status_cache.json mode 0600, got %04o", info.Mode().Perm())
	}

	// 2. Pushing hq/demo updates refs/remotes/origin/hq/demo; fingerprint must invalidate immediately.
	runGitOrFail(t, wtDir, "push", "-u", "origin", "hq/demo")
	st2, err := InspectWorktrees(vaultDir, now.Add(time.Second))
	if err != nil || len(st2) != 1 {
		t.Fatalf("expected 1 worktree status after push, got err=%v st=%+v", err, st2)
	}
	if !st2[0].PushedToOrigin {
		t.Fatalf("expected PushedToOrigin=true immediately after push via RemoteBranchRefMod invalidation, got %+v", st2[0])
	}

	// 3. Edit a tracked file in a nested subdirectory (does not bump root wtDir mtime).
	// NoCache: true (used by PruneOrphanWorktrees) must always see Clean=false.
	if err := os.WriteFile(filepath.Join(wtDir, "nested", "data.txt"), []byte("v2-dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stNoCache, err := InspectWorktreesWithOptions(vaultDir, now.Add(2*time.Second), InspectWorktreesOptions{NoCache: true})
	if err != nil || len(stNoCache) != 1 {
		t.Fatalf("expected 1 worktree status with NoCache, got err=%v", err)
	}
	if stNoCache[0].Clean {
		t.Fatalf("expected InspectWorktreesWithOptions(NoCache:true) to detect nested dirty edit, got Clean=true")
	}

	// PruneOrphanWorktrees (non-force) must keep the dirty worktree.
	rep, err := PruneOrphanWorktrees(vaultDir, PruneWorktreesOptions{Now: now.Add(2 * time.Second), DryRun: true})
	if err != nil {
		t.Fatalf("PruneOrphanWorktrees failed: %v", err)
	}
	if len(rep.WouldPrune) != 0 || len(rep.Kept) != 1 || rep.Kept[0].PruneAction != "keep:dirty" {
		t.Fatalf("expected dirty nested worktree to be kept as keep:dirty, got %+v", rep)
	}
}
