package store

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/zjshen14/agy-hq/internal/obs/metrics"
)

// Rank defines the strict increasing lock acquisition order across Vault stores.
// Acquiring a lock with Rank <= any Rank already held on ctx violates lock hierarchy.
type Rank int

const (
	RankExtensions    Rank = 10 // <vault>/extensions.json & <vault>/private/trust.json
	RankTriggerCur    Rank = 20 // <vault>/memory/trigger_cursors.json
	RankWatcher       Rank = 30 // <vault>/memory/watchers/<id>/<acct>.json
	RankMonitors      Rank = 31 // <vault>/memory/monitors/state.json (RFC-0031 ephemeral live monitors)
	RankPulse         Rank = 32 // <vault>/memory/pulse/state.json (RFC-0027 look-ahead engine)
	RankTimers        Rank = 35 // <vault>/memory/timers.json (EvaluateDue -> events.Enqueue)
	RankCalls         Rank = 38 // <vault>/memory/calls.json (RFC-0034 active call leases; < RankEvents)
	RankEvents        Rank = 40 // <vault>/memory/events.json
	RankGoals         Rank = 50 // <vault>/memory/goals.json
	RankOutbox        Rank = 60 // <vault>/memory/outbox/items.jsonl
	RankChannels      Rank = 65 // <vault>/memory/channels/<bridge>.json
	RankDelegates     Rank = 66 // <vault>/memory/delegates_state.json & memory/delegates_queues/*.jsonl
	RankTaint         Rank = 70 // <vault>/private/taint/*.json
	RankTasks         Rank = 75 // <vault>/memory/tasks.json & tasks_archive.jsonl
	RankWorkspaces    Rank = 76 // <vault>/memory/workspaces.json (RFC-0025 ledger; pure leaf callbacks, distinct from RankMemory)
	RankLivingSpaces  Rank = 77 // <vault>/living_spaces/<slug>/space.json (RFC-0027 leaf store)
	RankMemory        Rank = 78 // <vault>/memory/{facts.jsonl,entities,progress,topics} (leaf writes only)
	RankSubagentQueue Rank = 80 // <vault>/memory/pending_*_subagents.json & nested_conversations.json
	RankQuota         Rank = 85 // <vault>/memory/quota*.json (leaf store)
)

// ErrLockOrderViolation is returned (or panicked in tests) when a nested store call
// attempts to acquire a Rank <= an already held Rank.
var ErrLockOrderViolation = errors.New("store: lock acquisition rank violation")

type ctxKeyHeldRanks struct{}

type heldRank struct {
	Rank Rank
	Path string
}

var (
	pathMuMap      sync.Map // map[string]*sync.Mutex
	goroutineRanks sync.Map // map[uint64][]heldRank (active in tests / HQ_STRICT_LOCK_RANK=1)

	inGoTestOnce = sync.OnceValue(func() bool {
		if len(os.Args) == 0 {
			return false
		}
		base := strings.ToLower(filepath.Base(os.Args[0]))
		if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") {
			return true
		}
		for _, arg := range os.Args[1:] {
			if arg == "--" {
				break
			}
			if strings.HasPrefix(arg, "-test.") {
				return true
			}
		}
		return false
	})
)

// InGoTest reports whether the current process is executing under `go test` without
// linking the standard library `testing` package into production `hq` binaries.
func InGoTest() bool {
	return inGoTestOnce()
}

func currentGoroutineID() uint64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	line := bytes.TrimPrefix(buf[:n], []byte("goroutine "))
	idx := bytes.IndexByte(line, ' ')
	if idx <= 0 {
		return 0
	}
	gid, _ := strconv.ParseUint(string(line[:idx]), 10, 64)
	return gid
}

func pushGoroutineRank(rank Rank, lockKey string) (func(), error) {
	if !InGoTest() && os.Getenv("HQ_STRICT_LOCK_RANK") != "1" {
		return func() {}, nil
	}
	gid := currentGoroutineID()
	if gid == 0 {
		return func() {}, nil
	}
	var existing []heldRank
	if raw, ok := goroutineRanks.Load(gid); ok {
		existing = raw.([]heldRank)
	}
	for _, h := range existing {
		if rank <= h.Rank {
			err := fmt.Errorf("%w: attempted rank %d (%s) while holding rank %d (%s) on goroutine %d", ErrLockOrderViolation, rank, lockKey, h.Rank, h.Path, gid)
			panic(err)
		}
	}
	next := make([]heldRank, len(existing)+1)
	copy(next, existing)
	next[len(existing)] = heldRank{Rank: rank, Path: lockKey}
	goroutineRanks.Store(gid, next)
	return func() {
		if len(existing) == 0 {
			goroutineRanks.Delete(gid)
		} else {
			goroutineRanks.Store(gid, existing)
		}
	}, nil
}

func mutexForPath(cleanLockPath string) *sync.Mutex {
	if v, ok := pathMuMap.Load(cleanLockPath); ok {
		return v.(*sync.Mutex)
	}
	m := &sync.Mutex{}
	actual, _ := pathMuMap.LoadOrStore(cleanLockPath, m)
	return actual.(*sync.Mutex)
}

func canonicalLockKey(lockPath string) string {
	abs, err := filepath.Abs(lockPath)
	if err != nil {
		return filepath.Clean(lockPath)
	}
	parent := filepath.Dir(abs)
	if resolvedParent, rErr := filepath.EvalSymlinks(parent); rErr == nil && resolvedParent != "" {
		return filepath.Join(filepath.Clean(resolvedParent), filepath.Base(abs))
	}
	return filepath.Clean(abs)
}

func checkAndPushRank(ctx context.Context, rank Rank, lockKey string) (context.Context, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var existing []heldRank
	if raw := ctx.Value(ctxKeyHeldRanks{}); raw != nil {
		if slice, ok := raw.([]heldRank); ok {
			existing = slice
		}
	}
	for _, h := range existing {
		if rank <= h.Rank {
			err := fmt.Errorf("%w: attempted rank %d (%s) while holding rank %d (%s)", ErrLockOrderViolation, rank, lockKey, h.Rank, h.Path)
			if InGoTest() || os.Getenv("HQ_STRICT_LOCK_RANK") == "1" {
				panic(err)
			}
			return ctx, err
		}
	}
	next := make([]heldRank, len(existing)+1)
	copy(next, existing)
	next[len(existing)] = heldRank{Rank: rank, Path: lockKey}
	return context.WithValue(ctx, ctxKeyHeldRanks{}, next), nil
}

func inferVaultDirFromLockPath(lockKey string) string {
	slash := filepath.ToSlash(lockKey)
	best := -1
	for _, marker := range []string{"/memory/", "/private/", "/living_spaces/"} {
		if idx := strings.LastIndex(slash, marker); idx > best {
			best = idx
		}
	}
	if best > 0 {
		return filepath.FromSlash(slash[:best])
	}
	return ""
}

// With acquires both the per-path in-process mutex and an exclusive OS file lock (flock)
// at lockPath under the declared Rank, then invokes fn with the updated context.
func With(ctx context.Context, rank Rank, lockPath string, fn func(context.Context) error) error {
	lockKey := canonicalLockKey(lockPath)
	nextCtx, err := checkAndPushRank(ctx, rank, lockKey)
	if err != nil {
		return err
	}
	popGID, gErr := pushGoroutineRank(rank, lockKey)
	if gErr != nil {
		return gErr
	}
	defer popGID()

	var slowWaitMs float64
	// Defer BEFORE mu.Lock so metric emission (and any auto-flush disk I/O) runs strictly
	// AFTER both flockUnlock and mu.Unlock complete.
	defer func() {
		if slowWaitMs >= 5.0 {
			if vd := inferVaultDirFromLockPath(lockKey); vd != "" {
				metrics.Observe(vd, "store.lock_wait", slowWaitMs, true, metrics.Attr("rank", strconv.Itoa(int(rank))))
			}
		}
	}()

	tWait := time.Now()
	mu := mutexForPath(lockKey)
	mu.Lock()
	defer mu.Unlock()

	if err := os.MkdirAll(filepath.Dir(lockKey), 0o700); err != nil {
		return err
	}
	lf, err := openNoFollowLockFile(lockKey)
	if err != nil {
		return err
	}
	defer lf.Close()

	if err := flockExclusive(lf, false); err != nil {
		return err
	}
	defer func() {
		_ = flockUnlock(lf)
	}()
	slowWaitMs = float64(time.Since(tWait).Microseconds()) / 1000.0

	return fn(nextCtx)
}

// TryWith attempts a non-blocking lock acquisition (TryLock + LOCK_EX|LOCK_NB).
// If another goroutine or process currently holds lockPath, it returns (false, nil) immediately.
func TryWith(ctx context.Context, rank Rank, lockPath string, fn func(context.Context) error) (bool, error) {
	lockKey := canonicalLockKey(lockPath)
	nextCtx, err := checkAndPushRank(ctx, rank, lockKey)
	if err != nil {
		return false, err
	}

	mu := mutexForPath(lockKey)
	if !mu.TryLock() {
		return false, nil
	}
	defer mu.Unlock()

	popGID, gErr := pushGoroutineRank(rank, lockKey)
	if gErr != nil {
		return false, gErr
	}
	defer popGID()

	if err := os.MkdirAll(filepath.Dir(lockKey), 0o700); err != nil {
		return false, err
	}
	lf, err := openNoFollowLockFile(lockKey)
	if err != nil {
		return false, err
	}
	defer lf.Close()

	if err := flockExclusive(lf, true); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return false, nil
		}
		return false, err
	}
	defer func() {
		_ = flockUnlock(lf)
	}()

	if err := fn(nextCtx); err != nil {
		return true, err
	}
	return true, nil
}

// RandomHex returns a lowercase hex-encoded string of nBytes cryptographically random bytes.
func RandomHex(nBytes int) string {
	if nBytes <= 0 {
		return ""
	}
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// WriteAtomic writes data to path atomically via same-directory temp file + fsync + rename + dir fsync.
// If path already exists as a symlink, WriteAtomic refuses to overwrite it.
func WriteAtomic(path string, data []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	if st, err := os.Lstat(clean); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("store: refusing to overwrite symlink at %s", clean)
	}
	dir := filepath.Dir(clean)
	dirPerm := os.FileMode(0o700)
	if perm&0o077 != 0 {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return err
	}

	tmpName := filepath.Join(dir, fmt.Sprintf(".tmp-%s-%s", filepath.Base(clean), RandomHex(6)))
	f, err := os.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFlag, perm)
	if err != nil {
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, clean); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if df, dErr := os.Open(dir); dErr == nil {
		_ = df.Sync()
		_ = df.Close()
	}
	return nil
}

// OpenCreateExclNoFollow creates a brand-new file with O_CREATE|O_EXCL|O_WRONLY|O_NOFOLLOW
// and ensures parent directories exist (0700 when perm restricts group/other).
func OpenCreateExclNoFollow(path string, perm os.FileMode) (*os.File, error) {
	clean := filepath.Clean(path)
	if st, err := os.Lstat(clean); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("store: refusing symlink at %s", clean)
	}
	dir := filepath.Dir(clean)
	dirPerm := os.FileMode(0o700)
	if perm&0o077 != 0 {
		dirPerm = 0o755
	}
	if err := os.MkdirAll(dir, dirPerm); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollowFlag, perm)
	if err != nil {
		return nil, err
	}
	if cErr := f.Chmod(perm); cErr != nil {
		_ = f.Close()
		_ = os.Remove(clean)
		return nil, cErr
	}
	return f, nil
}

// AppendLineNoFollow appends a single line (ensuring trailing '\n') to path using O_APPEND|O_NOFOLLOW and fsync.
func AppendLineNoFollow(path string, line []byte, perm os.FileMode) error {
	clean := filepath.Clean(path)
	if st, err := os.Lstat(clean); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("store: refusing to append to symlink at %s", clean)
	}
	dir := filepath.Dir(clean)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(clean, os.O_CREATE|os.O_WRONLY|os.O_APPEND|noFollowFlag, perm)
	if err != nil {
		return err
	}
	payload := line
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		payload = append(append([]byte(nil), line...), '\n')
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// WriteJSONAtomic marshals v as indented JSON (with trailing newline) and writes it atomically via WriteAtomic.
func WriteJSONAtomic(path string, v any, perm os.FileMode) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path, append(raw, '\n'), perm)
}

// ReadJSONFile reads path and unmarshals its JSON contents into T.
func ReadJSONFile[T any](path string) (T, error) {
	var out T
	raw, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, nil
}

// ReadJSONOrDefault reads path into the value initialized by def (if non-nil).
// Missing or whitespace-only files return def() with a nil error.
func ReadJSONOrDefault[T any](path string, def func() T) (T, error) {
	var out T
	if def != nil {
		out = def()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return out, err
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, err
	}
	return out, nil
}

// ScanJSONL streams a JSONL file line by line, skipping blank or malformed lines.
// Missing files return nil. Returning false from fn stops scanning early.
func ScanJSONL[T any](path string, maxLineBytes int, fn func(T) bool) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	if maxLineBytes <= 0 {
		maxLineBytes = 1024 * 1024
	}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var item T
		if json.Unmarshal(line, &item) != nil {
			continue
		}
		if !fn(item) {
			break
		}
	}
	return scanner.Err()
}

// ReadJSONL loads all valid JSONL records from path (missing file returns nil, nil).
func ReadJSONL[T any](path string) ([]T, error) {
	var items []T
	err := ScanJSONL[T](path, 1024*1024, func(item T) bool {
		items = append(items, item)
		return true
	})
	return items, err
}

// WriteJSONLAtomic encodes items as newline-delimited JSON and writes them atomically via WriteAtomic.
func WriteJSONLAtomic[T any](path string, items []T, perm os.FileMode) error {
	var buf bytes.Buffer
	for _, item := range items {
		b, err := json.Marshal(item)
		if err != nil {
			return err
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return WriteAtomic(path, buf.Bytes(), perm)
}

// SanitizedGitEnv returns os.Environ() with git repository override variables stripped
// so subprocess git commands inside worktrees or hooks cannot inherit hook-injected GIT_DIR/GIT_INDEX_FILE.
func SanitizedGitEnv(extra ...string) []string {
	raw := os.Environ()
	out := make([]string, 0, len(raw)+len(extra))
	for _, kv := range raw {
		if strings.HasPrefix(kv, "GIT_DIR=") ||
			strings.HasPrefix(kv, "GIT_WORK_TREE=") ||
			strings.HasPrefix(kv, "GIT_INDEX_FILE=") ||
			strings.HasPrefix(kv, "GIT_OBJECT_DIRECTORY=") ||
			strings.HasPrefix(kv, "GIT_ALTERNATE_OBJECT_DIRECTORIES=") ||
			strings.HasPrefix(kv, "GIT_COMMON_DIR=") ||
			strings.HasPrefix(kv, "GIT_PREFIX=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, extra...)
	return out
}

// WriteArtifact atomically writes an Antigravity artifact file and its companion `.metadata.json`
// with consistent schema and permissions.
func WriteArtifact(path string, content []byte, summary string, now time.Time, perm os.FileMode) error {
	if now.IsZero() {
		now = time.Now()
	}
	dirPerm := os.FileMode(0o755)
	if perm&0o077 == 0 {
		dirPerm = 0o700
	}
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return err
	}
	if err := WriteAtomic(path, content, perm); err != nil {
		return err
	}
	meta := map[string]interface{}{
		"artifactType":    "ARTIFACT_TYPE_OTHER",
		"summary":         summary,
		"updatedAt":       now.UTC().Format(time.RFC3339Nano),
		"requestFeedback": false,
		"userFacing":      true,
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return WriteAtomic(path+".metadata.json", append(metaBytes, '\n'), perm)
}
