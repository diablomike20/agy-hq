package kernel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	worktreeStatusCacheVersion = 2
	worktreeStatusCacheTTL     = 10 * time.Second
	maxWorktreeInspectWorkers  = 4
)

var forceWorktreeCacheForTest atomic.Bool

func worktreeDiskCacheEnabled() bool {
	return !store.InGoTest() || forceWorktreeCacheForTest.Load()
}

type worktreeGitFingerprint struct {
	GitDir             string `json:"gitDir,omitempty"`
	CommonDir          string `json:"commonDir,omitempty"`
	WorktreeDirMod     int64  `json:"wtMod"`
	HeadMod            int64  `json:"headMod"`
	HeadSize           int64  `json:"headSz"`
	IndexMod           int64  `json:"idxMod"`
	IndexSize          int64  `json:"idxSz"`
	PackedRefsMod      int64  `json:"prMod"`
	PackedRefsSize     int64  `json:"prSz"`
	HeadsDirMod        int64  `json:"hdMod"`
	RemotesDirMod      int64  `json:"rmMod"`
	BranchRefMod       int64  `json:"brMod"`
	RemoteBranchRefMod int64  `json:"rbrMod"`
}

type worktreeStatusCacheEntry struct {
	Fingerprint    worktreeGitFingerprint `json:"fp"`
	CachedAt       string                 `json:"cachedAt"`
	RepoRoot       string                 `json:"repoRoot,omitempty"`
	Branch         string                 `json:"branch,omitempty"`
	Clean          bool                   `json:"clean"`
	MergedIntoMain bool                   `json:"mergedIntoMain"`
	PushedToOrigin bool                   `json:"pushedToOrigin"`
}

type worktreeStatusCacheFile struct {
	Version int                                 `json:"version"`
	Entries map[string]worktreeStatusCacheEntry `json:"entries,omitempty"`
}

func worktreeStatusCachePath(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "obs", "worktree_status_cache.json")
}

func statModSize(path string) (int64, int64) {
	if path == "" {
		return 0, 0
	}
	st, err := os.Stat(path)
	if err != nil {
		return -1, -1
	}
	return st.ModTime().UnixNano(), st.Size()
}

// resolveWorktreeGitDirsPure reads `<wtPath>/.git` in pure Go (0 subprocesses) to find the
// worktree gitdir, common `.git` dir, and parent repo root.
func resolveWorktreeGitDirsPure(wtPath string) (gitDir, commonDir, repoRoot string) {
	dotGit := filepath.Join(wtPath, ".git")
	st, err := os.Stat(dotGit)
	if err != nil {
		return "", "", ""
	}
	if st.IsDir() {
		return dotGit, dotGit, wtPath
	}
	raw, err := os.ReadFile(dotGit)
	if err != nil {
		return "", "", ""
	}
	line := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(line, "gitdir:") {
		return "", "", ""
	}
	gd := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
	if gd == "" {
		return "", "", ""
	}
	if !filepath.IsAbs(gd) {
		gd = filepath.Clean(filepath.Join(wtPath, gd))
	} else {
		gd = filepath.Clean(gd)
	}
	gitDir = gd
	// Resolve commondir file inside linked worktree gitdir if present.
	if cdRaw, cdErr := os.ReadFile(filepath.Join(gitDir, "commondir")); cdErr == nil {
		cd := strings.TrimSpace(string(cdRaw))
		if cd != "" {
			if !filepath.IsAbs(cd) {
				cd = filepath.Clean(filepath.Join(gitDir, cd))
			} else {
				cd = filepath.Clean(cd)
			}
			commonDir = cd
		}
	}
	if commonDir == "" {
		commonDir = gitDir
	}
	if filepath.Base(commonDir) == ".git" {
		repoRoot = filepath.Dir(commonDir)
	} else {
		repoRoot = commonDir
	}
	return gitDir, commonDir, repoRoot
}

func computeWorktreeFingerprint(wtPath string) (worktreeGitFingerprint, string, bool) {
	gitDir, commonDir, repoRoot := resolveWorktreeGitDirsPure(wtPath)
	if gitDir == "" || commonDir == "" {
		return worktreeGitFingerprint{}, "", false
	}
	wtMod, _ := statModSize(wtPath)
	headMod, headSz := statModSize(filepath.Join(gitDir, "HEAD"))
	idxMod, idxSz := statModSize(filepath.Join(gitDir, "index"))
	prMod, prSz := statModSize(filepath.Join(commonDir, "packed-refs"))
	hdMod, _ := statModSize(filepath.Join(commonDir, "refs", "heads"))
	rmMod, _ := statModSize(filepath.Join(commonDir, "refs", "remotes", "origin"))
	var brMod int64
	var rbrMod int64
	if headRaw, err := os.ReadFile(filepath.Join(gitDir, "HEAD")); err == nil {
		hline := strings.TrimSpace(string(headRaw))
		if strings.HasPrefix(hline, "ref:") {
			refRel := strings.TrimSpace(strings.TrimPrefix(hline, "ref:"))
			if refRel != "" {
				brMod, _ = statModSize(filepath.Join(commonDir, filepath.FromSlash(refRel)))
				if strings.HasPrefix(refRel, "refs/heads/") {
					branchName := strings.TrimPrefix(refRel, "refs/heads/")
					if branchName != "" {
						rbrMod, _ = statModSize(filepath.Join(commonDir, "refs", "remotes", "origin", filepath.FromSlash(branchName)))
					}
				}
			}
		}
	}
	return worktreeGitFingerprint{
		GitDir:             gitDir,
		CommonDir:          commonDir,
		WorktreeDirMod:     wtMod,
		HeadMod:            headMod,
		HeadSize:           headSz,
		IndexMod:           idxMod,
		IndexSize:          idxSz,
		PackedRefsMod:      prMod,
		PackedRefsSize:     prSz,
		HeadsDirMod:        hdMod,
		RemotesDirMod:      rmMod,
		BranchRefMod:       brMod,
		RemoteBranchRefMod: rbrMod,
	}, repoRoot, true
}

func loadWorktreeStatusCache(vaultDir string) map[string]worktreeStatusCacheEntry {
	if vaultDir == "" || !worktreeDiskCacheEnabled() {
		return nil
	}
	data, err := os.ReadFile(worktreeStatusCachePath(vaultDir))
	if err != nil {
		return nil
	}
	var cf worktreeStatusCacheFile
	if json.Unmarshal(data, &cf) != nil || cf.Version != worktreeStatusCacheVersion || cf.Entries == nil {
		return nil
	}
	return cf.Entries
}

func saveWorktreeStatusCache(vaultDir string, entries map[string]worktreeStatusCacheEntry) {
	if vaultDir == "" || !worktreeDiskCacheEnabled() {
		return
	}
	cf := worktreeStatusCacheFile{
		Version: worktreeStatusCacheVersion,
		Entries: entries,
	}
	raw, err := json.Marshal(cf)
	if err != nil {
		return
	}
	_ = store.WriteAtomic(worktreeStatusCachePath(vaultDir), append(raw, '\n'), 0o600)
}

func worktreeHeadAndBranch(wtDir string) (branch, headSHA string) {
	out, err := sanitizedGitCmd("-C", wtDir, "rev-parse", "--abbrev-ref", "HEAD", "HEAD").Output()
	if err != nil {
		return worktreeBranchName(wtDir), worktreeHeadSHA(wtDir)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) >= 2 {
		b := strings.TrimSpace(lines[0])
		if b != "HEAD" {
			branch = b
		}
		headSHA = strings.TrimSpace(lines[1])
		return branch, headSHA
	}
	return worktreeBranchName(wtDir), worktreeHeadSHA(wtDir)
}

func inspectSingleWorktreeFast(vaultDir, wtPath, repoRootHint string, defaultRefsCache *sync.Map) (repoRoot, branch string, clean, merged, pushed bool) {
	clean = isWorktreeCleanOrAbsent(wtPath)
	branch, headSHA := worktreeHeadAndBranch(wtPath)
	repoRoot = repoRootHint
	if repoRoot == "" {
		repoRoot = resolveRepoRootForWorktree(vaultDir, wtPath)
	}
	if headSHA == "" || repoRoot == "" {
		return repoRoot, branch, clean, false, false
	}

	// Cache candidateDefaultBranchRefs per repoRoot across concurrent worktree workers.
	var defaultRefs []string
	if defaultRefsCache != nil {
		if v, ok := defaultRefsCache.Load(repoRoot); ok {
			defaultRefs = v.([]string)
		} else {
			defaultRefs = candidateDefaultBranchRefs(repoRoot)
			defaultRefsCache.Store(repoRoot, defaultRefs)
		}
	} else {
		defaultRefs = candidateDefaultBranchRefs(repoRoot)
	}

	merged = isHeadMergedIntoRefs(repoRoot, headSHA, defaultRefs)
	if branch != "" {
		remoteRef := "refs/remotes/origin/" + branch
		if sanitizedGitCmd("-C", repoRoot, "rev-parse", "--verify", "--quiet", remoteRef).Run() == nil {
			pushed = sanitizedGitCmd("-C", repoRoot, "merge-base", "--is-ancestor", headSHA, remoteRef).Run() == nil
		}
	}
	return repoRoot, branch, clean, merged, pushed
}

func isHeadMergedIntoRefs(repoRoot, headSHA string, defaultRefs []string) bool {
	if repoRoot == "" || headSHA == "" || len(defaultRefs) == 0 {
		return false
	}
	for _, ref := range defaultRefs {
		if sanitizedGitCmd("-C", repoRoot, "merge-base", "--is-ancestor", headSHA, ref).Run() == nil {
			return true
		}
		if cherryOut, cErr := sanitizedGitCmd("-C", repoRoot, "cherry", ref, headSHA).Output(); cErr == nil {
			lines := strings.Split(strings.TrimSpace(string(cherryOut)), "\n")
			hasMinus := false
			hasPlus := false
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if strings.HasPrefix(line, "+") {
					hasPlus = true
					break
				}
				if strings.HasPrefix(line, "-") {
					hasMinus = true
				}
			}
			if hasMinus && !hasPlus {
				return true
			}
		}
	}
	return false
}

func recordWorktreeInspectTelemetry(vaultDir string, span *metrics.Span, total, cacheHits int) {
	if span != nil {
		if total > 0 && cacheHits == total {
			span.Attr("cache", "hit")
		} else if cacheHits > 0 {
			span.Attr("cache", "partial")
		} else {
			span.Attr("cache", "miss")
		}
		span.End(nil)
	}
	metrics.Gauge(vaultDir, "worktree.count", float64(total), "count")
}
