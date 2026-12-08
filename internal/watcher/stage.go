package watcher

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
)

const (
	// WatchStageSchemaVersion is the on-disk envelope schema version under private/watch_stage/.
	WatchStageSchemaVersion = 1

	// MinVaultSchemaVersionForWatchStage refuses writing staged payloads to unmigrated pre-v14 Vaults
	// so SnapshotVault's `git add -A` cannot commit staged payloads before .gitignore is migrated.
	MinVaultSchemaVersionForWatchStage = 14

	MaxStagedThreadBytes       = 256 * 1024       // 256 KiB per staged thread JSON (unescaped)
	MaxStagedQueryBytes        = 64 * 1024        // 64 KiB per staged query JSON
	MaxStagedTotalBytes        = 16 * 1024 * 1024 // 16 MiB soft cap across private/watch_stage/
	DefaultStagedThreadTTL     = 72 * time.Hour   // 3 days (covers weekends + circuit holds)
	StagedThreadReuseWindow    = 30 * time.Minute // skip refetch across retries/piggyback if fresher
	DesktopDeferredMaxAge      = 7 * 24 * time.Hour
	TaintedLiveFallbackTimeout = 5 * time.Second
	DefaultStagedQueryTTL      = 20 * time.Minute
	DefaultFreebusyLookahead   = 7 * 24 * time.Hour
	MaxPollPrestageThreads     = 16
	BatchPrestageTimeout       = 15 * time.Second
	DesktopDeferDelay          = 2 * time.Minute
	OutageDeferDelay           = 2 * time.Minute

	corruptQueryRetention = 2 * time.Hour
	staleTempFileMaxAge   = 1 * time.Hour
	minTruncateBodyBytes  = 128
	stageTruncateMarker   = "\n[truncated by watch_stage: exceeded 256 KiB budget]"
	maxStageErrorSummary  = 180
)

var (
	// ErrStageBudgetExceeded is returned when active unacked staged payloads alone fill MaxStagedTotalBytes.
	ErrStageBudgetExceeded = errors.New("watch_stage total byte budget exceeded")
	// ErrWatchStageSchemaRequired is returned when persisted memory/schema_version.json is older than v14.
	ErrWatchStageSchemaRequired = errors.New("vault schema v14 required for watch_stage; run `hq migrate`")
	// ErrThreadExceedsStageCap is returned when even a single trimmed message exceeds MaxStagedThreadBytes.
	ErrThreadExceedsStageCap = errors.New("thread exceeds 256 KiB watch_stage cap after trimming")
	// ErrEmptyThread is returned when a connector returns zero messages or an empty head_item_id.
	ErrEmptyThread = errors.New("connector returned empty thread or missing head_item_id")
)

// WatchStageUnavailableError signals `hq watch read` exit code 3 when a quarantined/tainted caller
// has no fresh staged thread and the bounded live read fails with a sandbox/network/desktop error.
type WatchStageUnavailableError struct {
	Connector string
	Account   string
	ThreadKey string
	Reason    string
}

func (e *WatchStageUnavailableError) Error() string {
	return fmt.Sprintf("WATCH_STAGE_UNAVAILABLE: thread %s on %s:%s has no staged payload and live read failed inside sandbox (%s); do not retry with BypassSandbox; leave this item unacked for daemon retry.",
		e.ThreadKey, e.Connector, e.Account, e.Reason)
}

// StagedThreadEnvelope persists a daemon- or piggyback-fetched QuarantinedThread strictly inside
// LLM-invisible `<vault>/private/watch_stage/threads/<hash>.json` (0600).
// ThreadGzipB64 stores stdlib gzip+base64 JSON of connector.QuarantinedThread (single source of truth
// for HeadItemID/AuthenticatedParticipants; opaque to broad workspace/local grep scans).
type StagedThreadEnvelope struct {
	SchemaVersion     int    `json:"schema_version"`
	Connector         string `json:"connector"`
	Account           string `json:"account"`
	ThreadKey         string `json:"thread_key"`
	FetchStartedAt    string `json:"fetch_started_at"`
	StagedAt          string `json:"staged_at"`
	StagedBy          string `json:"staged_by"`
	BodyTruncated     bool   `json:"body_truncated,omitempty"`
	TruncatedMessages int    `json:"truncated_messages,omitempty"`
	RawBytes          int    `json:"raw_bytes"`
	ThreadGzipB64     string `json:"thread_gzip_b64"`
}

// FreebusySlot is a strictly typed low-sensitivity busy interval (zero titles/locations/attendees).
type FreebusySlot struct {
	Start string `json:"start"` // RFC3339 UTC
	End   string `json:"end"`   // RFC3339 UTC
}

// StagedQueryEnvelope persists a strictly typed, pre-projected low-sensitivity query snapshot
// (e.g., gcalendar freebusy) inside `<vault>/private/watch_stage/queries/<hash>.json` (0600).
type StagedQueryEnvelope struct {
	SchemaVersion int            `json:"schema_version"`
	Connector     string         `json:"connector"`
	Account       string         `json:"account"`
	QueryName     string         `json:"query_name"`
	Sensitivity   string         `json:"sensitivity"` // MUST be "low"
	WindowStart   string         `json:"window_start"`
	WindowEnd     string         `json:"window_end"`
	StagedAt      string         `json:"staged_at"`
	StagedBy      string         `json:"staged_by"`
	Busy          []FreebusySlot `json:"busy"`
}

// BatchPrestageStatus classifies the outcome of PrestageBatch for a leased connector batch.
type BatchPrestageStatus string

const (
	PrestageStatusStaged          BatchPrestageStatus = "staged"
	PrestageStatusPartial         BatchPrestageStatus = "partial"
	PrestageStatusUnavailable     BatchPrestageStatus = "unavailable"
	PrestageStatusDesktopDeferred BatchPrestageStatus = "desktop_deferred"
)

// BatchPrestageReport summarizes opaque thread/query pre-staging outcomes for a leased batch.
type BatchPrestageReport struct {
	Status            BatchPrestageStatus `json:"status"`
	TotalThreads      int                 `json:"total_threads"`
	StagedThreads     int                 `json:"staged_threads"`
	ReusedThreads     int                 `json:"reused_threads"`
	MissingThreads    []string            `json:"missing_threads,omitempty"`
	MissingErrorCodes map[string]string   `json:"missing_error_codes,omitempty"`
	ErrorCode         string              `json:"error_code,omitempty"`
	PermanentOnly     bool                `json:"permanent_only,omitempty"`
	QueryStaged       bool                `json:"query_staged,omitempty"`
	ErrorSummary      string              `json:"error_summary,omitempty"`
	StagedAt          string              `json:"staged_at,omitempty"`
}

// ThreadRef uniquely identifies a staged watcher thread file.
type ThreadRef struct {
	Connector string `json:"connector"`
	Account   string `json:"account"`
	ThreadKey string `json:"thread_key"`
}

// WatchStageRoot returns `<vault>/private/watch_stage`.
func WatchStageRoot(vaultDir string) string {
	return filepath.Join(vaultDir, "private", "watch_stage")
}

func watchStageThreadsDir(vaultDir string) string {
	return filepath.Join(WatchStageRoot(vaultDir), "threads")
}

func watchStageQueriesDir(vaultDir string) string {
	return filepath.Join(WatchStageRoot(vaultDir), "queries")
}

func stageKeyHex(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:16])
}

// StagedThreadPath returns the content-addressed path for a staged thread envelope.
func StagedThreadPath(vaultDir, connID, account, threadKey string) string {
	return filepath.Join(watchStageThreadsDir(vaultDir), stageKeyHex(connID, account, threadKey)+".json")
}

// StagedQueryPath returns the content-addressed path for a staged query envelope.
func StagedQueryPath(vaultDir, connID, account, queryName string) string {
	return filepath.Join(watchStageQueriesDir(vaultDir), stageKeyHex(connID, account, queryName)+".json")
}

func parseStageTime(raw string) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func checkVaultSchemaForStage(vaultDir string) error {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "memory", "schema_version.json"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return nil
	}
	var st struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(raw, &st) == nil && st.Version > 0 && st.Version < MinVaultSchemaVersionForWatchStage {
		return fmt.Errorf("%w (current: v%d)", ErrWatchStageSchemaRequired, st.Version)
	}
	return nil
}

func checkDirNotSymlinkIfExists(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		return fmt.Errorf("watch_stage: refusing symlink or non-directory %s", path)
	}
	return nil
}

// EnsureWatchStageDirs creates `<vault>/private/watch_stage/{threads,queries}` (0700)
// and a self-contained `.gitignore` containing `*\n` (0600), refusing symlinked ancestors.
func EnsureWatchStageDirs(vaultDir string) error {
	if strings.TrimSpace(vaultDir) == "" {
		return errors.New("vaultDir is required")
	}
	privDir := filepath.Join(vaultDir, "private")
	rootDir := WatchStageRoot(vaultDir)
	threadsDir := watchStageThreadsDir(vaultDir)
	queriesDir := watchStageQueriesDir(vaultDir)
	for _, d := range []string{privDir, rootDir, threadsDir, queriesDir} {
		if err := checkDirNotSymlinkIfExists(d); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(privDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(rootDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(threadsDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(queriesDir, 0o700); err != nil {
		return err
	}
	giPath := filepath.Join(rootDir, ".gitignore")
	if fi, err := os.Lstat(giPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("watch_stage: refusing non-regular .gitignore at %s", giPath)
		}
		if existing, rErr := os.ReadFile(giPath); rErr == nil && string(existing) == "*\n" {
			return nil
		}
	}
	return store.WriteAtomic(giPath, []byte("*\n"), 0o600)
}

func verifyNoSymlinkAncestry(vaultDir, subDir string) (string, error) {
	privDir := filepath.Join(vaultDir, "private")
	rootDir := WatchStageRoot(vaultDir)
	subPath := filepath.Join(rootDir, subDir)
	for _, d := range []string{privDir, rootDir, subPath} {
		fi, err := os.Lstat(d)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return "", fmt.Errorf("watch_stage: symlink or non-directory ancestor %s", d)
		}
	}
	canonRoot, err := filepath.EvalSymlinks(rootDir)
	if err != nil {
		return "", err
	}
	canonSub, err := filepath.EvalSymlinks(subPath)
	if err != nil {
		return "", err
	}
	wantSub := filepath.Join(canonRoot, subDir)
	if canonSub != wantSub {
		return "", fmt.Errorf("watch_stage: subdir escaped root (%s != %s)", canonSub, wantSub)
	}
	return canonSub, nil
}

func readStagedFileSafe(vaultDir, subDir, targetPath string, maxBytes int64) ([]byte, os.FileInfo, error) {
	canonSub, err := verifyNoSymlinkAncestry(vaultDir, subDir)
	if err != nil {
		return nil, nil, err
	}
	lfi, err := os.Lstat(targetPath)
	if err != nil {
		return nil, nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("watch_stage: refusing symlink or non-regular file %s", targetPath)
	}
	canonTarget, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		return nil, nil, err
	}
	prefix := canonSub + string(os.PathSeparator)
	if !strings.HasPrefix(canonTarget, prefix) {
		return nil, nil, fmt.Errorf("watch_stage: target escaped %s", canonSub)
	}
	f, err := store.OpenReadNoFollow(targetPath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !store.VerifyOwnedPrivateFile(fi) {
		return nil, nil, fmt.Errorf("watch_stage: unsafe permissions or ownership on %s", targetPath)
	}
	if fi.Size() > maxBytes {
		return nil, nil, fmt.Errorf("watch_stage: file exceeds max %d bytes", maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, nil, fmt.Errorf("watch_stage: stream exceeds max %d bytes", maxBytes)
	}
	return data, fi, nil
}

func removeStagedFileSafe(vaultDir, subDir, targetPath string) bool {
	canonSub, err := verifyNoSymlinkAncestry(vaultDir, subDir)
	if err != nil {
		return false
	}
	lfi, err := os.Lstat(targetPath)
	if err != nil {
		return false
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return false
	}
	canonTarget, err := filepath.EvalSymlinks(targetPath)
	if err != nil {
		return false
	}
	if !strings.HasPrefix(canonTarget, canonSub+string(os.PathSeparator)) {
		return false
	}
	return os.Remove(targetPath) == nil
}

func marshalNoEscapeHTML(v interface{}) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func stripTruncMarker(body string) string {
	return strings.TrimSuffix(body, stageTruncateMarker)
}

func halveBodyUTF8(body string) (string, bool) {
	base := stripTruncMarker(body)
	if len(base) <= minTruncateBodyBytes {
		return body, false
	}
	half := len(base) / 2
	if half < minTruncateBodyBytes {
		half = minTruncateBodyBytes
	}
	for half > 0 && half < len(base) && !utf8.RuneStart(base[half]) {
		half--
	}
	if half >= len(base) {
		_, sz := utf8.DecodeLastRuneInString(base)
		if sz <= 0 || sz >= len(base) {
			return body, false
		}
		half = len(base) - sz
	}
	return base[:half] + stageTruncateMarker, true
}

func trimThreadToMaxBytes(qt connector.QuarantinedThread, maxBytes int) (connector.QuarantinedThread, []byte, bool, int, error) {
	if len(qt.Messages) == 0 || strings.TrimSpace(qt.HeadItemID) == "" {
		return connector.QuarantinedThread{}, nil, false, 0, ErrEmptyThread
	}
	cp := qt
	cp.Messages = append([]connector.QuarantinedMessage(nil), qt.Messages...)
	cp.AuthenticatedParticipants = append([]string(nil), qt.AuthenticatedParticipants...)

	raw, err := marshalNoEscapeHTML(cp)
	if err != nil {
		return connector.QuarantinedThread{}, nil, false, 0, err
	}
	if len(raw) <= maxBytes {
		return cp, raw, false, 0, nil
	}

	msgTrunc := make([]bool, len(cp.Messages))
	droppedMsgs := 0
	bodyTruncated := false

	for len(raw) > maxBytes {
		// Pick oldest message (index < len-1) above minTruncateBodyBytes, breaking equal-timestamp ties by longest body.
		pickIdx := -1
		var pickTS time.Time
		pickHasTS := false
		pickLen := -1
		for i := 0; i < len(cp.Messages)-1; i++ {
			bl := len(stripTruncMarker(cp.Messages[i].Body))
			if bl <= minTruncateBodyBytes {
				continue
			}
			ts, tErr := parseStageTime(cp.Messages[i].Timestamp)
			hasTS := tErr == nil
			if pickIdx == -1 {
				pickIdx, pickTS, pickHasTS, pickLen = i, ts, hasTS, bl
				continue
			}
			if hasTS && pickHasTS {
				if ts.Before(pickTS) || (ts.Equal(pickTS) && bl > pickLen) {
					pickIdx, pickTS, pickHasTS, pickLen = i, ts, hasTS, bl
				}
			}
		}
		if pickIdx >= 0 {
			if next, ok := halveBodyUTF8(cp.Messages[pickIdx].Body); ok {
				cp.Messages[pickIdx].Body = next
				msgTrunc[pickIdx] = true
				bodyTruncated = true
				raw, err = marshalNoEscapeHTML(cp)
				if err != nil {
					return connector.QuarantinedThread{}, nil, false, 0, err
				}
				continue
			}
		}

		// Halve newest message body last.
		lastIdx := len(cp.Messages) - 1
		if next, ok := halveBodyUTF8(cp.Messages[lastIdx].Body); ok {
			cp.Messages[lastIdx].Body = next
			msgTrunc[lastIdx] = true
			bodyTruncated = true
			raw, err = marshalNoEscapeHTML(cp)
			if err != nil {
				return connector.QuarantinedThread{}, nil, false, 0, err
			}
			continue
		}

		// Drop oldest messages while preserving the newest message, HeadItemID, and full AuthenticatedParticipants.
		if len(cp.Messages) > 1 {
			cp.Messages = cp.Messages[1:]
			msgTrunc = msgTrunc[1:]
			droppedMsgs++
			bodyTruncated = true
			raw, err = marshalNoEscapeHTML(cp)
			if err != nil {
				return connector.QuarantinedThread{}, nil, false, 0, err
			}
			continue
		}

		return connector.QuarantinedThread{}, nil, false, 0, ErrThreadExceedsStageCap
	}

	truncCount := droppedMsgs
	for _, t := range msgTrunc {
		if t {
			truncCount++
		}
	}
	return cp, raw, bodyTruncated, truncCount, nil
}

func encodeThreadGzipB64(rawJSON []byte) (string, error) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(rawJSON); err != nil {
		_ = gw.Close()
		return "", err
	}
	if err := gw.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

func decodeThreadGzipB64(encoded string) (connector.QuarantinedThread, error) {
	if encoded == "" || len(encoded) > MaxStagedThreadBytes*2 {
		return connector.QuarantinedThread{}, errors.New("watch_stage: invalid encoded thread size")
	}
	gzBytes, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return connector.QuarantinedThread{}, err
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return connector.QuarantinedThread{}, err
	}
	defer gr.Close()
	raw, err := io.ReadAll(io.LimitReader(gr, MaxStagedThreadBytes+1))
	if err != nil {
		return connector.QuarantinedThread{}, err
	}
	if len(raw) > MaxStagedThreadBytes {
		return connector.QuarantinedThread{}, errors.New("watch_stage: decompressed thread exceeds cap")
	}
	var qt connector.QuarantinedThread
	if err := json.Unmarshal(raw, &qt); err != nil {
		return connector.QuarantinedThread{}, err
	}
	return qt, nil
}

func activeUnackedThreadSet(active []events.Event) map[ThreadRef]bool {
	inUse := make(map[ThreadRef]bool)
	for _, ev := range active {
		if !strings.HasPrefix(ev.Source, "connector:") {
			continue
		}
		if ev.Status == events.StatusPending || (ev.Status == events.StatusLeased && (ev.Metadata == nil || ev.Metadata["acked"] != "1")) {
			if ref, ok := threadRefFromEvent(ev); ok {
				inUse[ref] = true
			}
		}
	}
	return inUse
}

func threadRefFromEvent(ev events.Event) (ThreadRef, bool) {
	if !strings.HasPrefix(ev.Source, "connector:") {
		return ThreadRef{}, false
	}
	rest := strings.TrimPrefix(ev.Source, "connector:")
	cPart, aPart, hasColon := strings.Cut(rest, ":")
	connID := strings.TrimSpace(cPart)
	acct := "default"
	if hasColon && strings.TrimSpace(aPart) != "" {
		acct = strings.TrimSpace(aPart)
	}
	tk := ""
	if ev.Metadata != nil {
		if c := strings.TrimSpace(ev.Metadata["connector"]); c != "" {
			connID = c
		}
		if a := strings.TrimSpace(ev.Metadata["account"]); a != "" {
			acct = a
		}
		tk = strings.TrimSpace(ev.Metadata["thread_key"])
	}
	if connID == "" || tk == "" {
		return ThreadRef{}, false
	}
	return ThreadRef{Connector: connID, Account: acct, ThreadKey: tk}, true
}

// ThreadRefsFromEvents extracts unique `(connector, account, thread_key)` triples from connector events.
func ThreadRefsFromEvents(evs []events.Event) []ThreadRef {
	seen := make(map[ThreadRef]bool, len(evs))
	var out []ThreadRef
	for _, ev := range evs {
		if ref, ok := threadRefFromEvent(ev); ok && !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	return out
}

func totalStageBytesExcluding(vaultDir, excludePath string) int64 {
	var total int64
	for _, dir := range []string{watchStageThreadsDir(vaultDir), watchStageQueriesDir(vaultDir)} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			full := filepath.Join(dir, e.Name())
			if excludePath != "" && full == excludePath {
				continue
			}
			fi, sErr := os.Lstat(full)
			if sErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			total += fi.Size()
		}
	}
	return total
}

func ensureStageByteBudget(vaultDir string, incomingBytes int, targetPath string, now time.Time) error {
	total := totalStageBytesExcluding(vaultDir, targetPath)
	if total+int64(incomingBytes) <= MaxStagedTotalBytes {
		return nil
	}
	PruneStagedPayloads(vaultDir, now)
	total = totalStageBytesExcluding(vaultDir, targetPath)
	if total+int64(incomingBytes) <= MaxStagedTotalBytes {
		return nil
	}

	type evictCand struct {
		path    string
		size    int64
		modTime time.Time
		ref     ThreadRef
		hasRef  bool
	}
	threadsDir := watchStageThreadsDir(vaultDir)
	entries, err := os.ReadDir(threadsDir)
	if err == nil {
		var cands []evictCand
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			full := filepath.Join(threadsDir, e.Name())
			if full == targetPath {
				continue
			}
			data, fi, rErr := readStagedFileSafe(vaultDir, "threads", full, MaxStagedThreadBytes*2)
			if rErr != nil {
				continue
			}
			c := evictCand{path: full, size: fi.Size(), modTime: fi.ModTime()}
			var hdr struct {
				Connector string `json:"connector"`
				Account   string `json:"account"`
				ThreadKey string `json:"thread_key"`
			}
			if json.Unmarshal(data, &hdr) == nil && hdr.Connector != "" && hdr.ThreadKey != "" {
				c.ref = ThreadRef{Connector: hdr.Connector, Account: hdr.Account, ThreadKey: hdr.ThreadKey}
				c.hasRef = true
			}
			cands = append(cands, c)
		}
		sort.Slice(cands, func(i, j int) bool {
			return cands[i].modTime.Before(cands[j].modTime)
		})
		_ = events.WithActiveEventsLock(vaultDir, func(active []events.Event) error {
			inUse := activeUnackedThreadSet(active)
			for _, c := range cands {
				if total+int64(incomingBytes) <= MaxStagedTotalBytes {
					break
				}
				if c.hasRef && inUse[c.ref] {
					continue
				}
				if removeStagedFileSafe(vaultDir, "threads", c.path) {
					total -= c.size
				}
			}
			return nil
		})
	}
	if total+int64(incomingBytes) > MaxStagedTotalBytes {
		return ErrStageBudgetExceeded
	}
	return nil
}

// SaveStagedThread trims, gzip+base64 encodes, checks monotonic fetch_started_at, enforces the 16 MiB
// store cap and v14 schema gate, and atomically persists a StagedThreadEnvelope (0600).
func SaveStagedThread(vaultDir, connID, account, threadKey string, qt connector.QuarantinedThread, fetchStartedAt, now time.Time, stagedBy string) (StagedThreadEnvelope, error) {
	connID = strings.TrimSpace(connID)
	account = strings.TrimSpace(account)
	threadKey = strings.TrimSpace(threadKey)
	if connID == "" || account == "" || threadKey == "" {
		return StagedThreadEnvelope{}, errors.New("watch_stage: connector, account, and thread_key are required")
	}
	if err := checkVaultSchemaForStage(vaultDir); err != nil {
		return StagedThreadEnvelope{}, err
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if fetchStartedAt.IsZero() {
		fetchStartedAt = now
	} else {
		fetchStartedAt = fetchStartedAt.UTC()
	}
	if strings.TrimSpace(stagedBy) == "" {
		stagedBy = "daemon_dispatch"
	}

	qt.Connector = connID
	qt.Account = account
	qt.ThreadKey = threadKey
	_, rawJSON, truncated, truncCount, err := trimThreadToMaxBytes(qt, MaxStagedThreadBytes)
	if err != nil {
		return StagedThreadEnvelope{}, err
	}
	encoded, err := encodeThreadGzipB64(rawJSON)
	if err != nil {
		return StagedThreadEnvelope{}, err
	}
	env := StagedThreadEnvelope{
		SchemaVersion:     WatchStageSchemaVersion,
		Connector:         connID,
		Account:           account,
		ThreadKey:         threadKey,
		FetchStartedAt:    fetchStartedAt.Format(time.RFC3339Nano),
		StagedAt:          now.Format(time.RFC3339Nano),
		StagedBy:          stagedBy,
		BodyTruncated:     truncated,
		TruncatedMessages: truncCount,
		RawBytes:          len(rawJSON),
		ThreadGzipB64:     encoded,
	}
	envBytes, err := marshalNoEscapeHTML(env)
	if err != nil {
		return StagedThreadEnvelope{}, err
	}
	envBytes = append(envBytes, '\n')

	if err := EnsureWatchStageDirs(vaultDir); err != nil {
		return StagedThreadEnvelope{}, err
	}

	// Monotonic fetch_started_at guard (RFC-0036 P1-1): never let an older fetch overwrite a newer valid snapshot.
	if existing, _, ok := LoadStagedThread(vaultDir, connID, account, threadKey, now); ok {
		if exFetch, pErr := parseStageTime(existing.FetchStartedAt); pErr == nil && exFetch.After(fetchStartedAt) {
			return existing, nil
		}
	}

	targetPath := StagedThreadPath(vaultDir, connID, account, threadKey)
	if err := ensureStageByteBudget(vaultDir, len(envBytes), targetPath, now); err != nil {
		return StagedThreadEnvelope{}, err
	}
	if err := store.WriteAtomic(targetPath, envBytes, 0o600); err != nil {
		return StagedThreadEnvelope{}, err
	}
	return env, nil
}

// LoadStagedThread verifies non-symlink containment, opens via store.OpenReadNoFollow + fstat,
// checks schema/TTL/identity equality, and decodes the opaque gzip+base64 QuarantinedThread.
func LoadStagedThread(vaultDir, connID, account, threadKey string, now time.Time) (StagedThreadEnvelope, connector.QuarantinedThread, bool) {
	connID = strings.TrimSpace(connID)
	account = strings.TrimSpace(account)
	threadKey = strings.TrimSpace(threadKey)
	if vaultDir == "" || connID == "" || account == "" || threadKey == "" {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	targetPath := StagedThreadPath(vaultDir, connID, account, threadKey)
	data, _, err := readStagedFileSafe(vaultDir, "threads", targetPath, MaxStagedThreadBytes*2)
	if err != nil {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	var env StagedThreadEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	if env.SchemaVersion != WatchStageSchemaVersion {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	if env.Connector != connID || env.Account != account || env.ThreadKey != threadKey {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	stagedAt, err := parseStageTime(env.StagedAt)
	if err != nil || !now.Before(stagedAt.Add(DefaultStagedThreadTTL)) {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	if _, err := parseStageTime(env.FetchStartedAt); err != nil {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	qt, err := decodeThreadGzipB64(env.ThreadGzipB64)
	if err != nil {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	if len(qt.Messages) == 0 || strings.TrimSpace(qt.HeadItemID) == "" {
		return StagedThreadEnvelope{}, connector.QuarantinedThread{}, false
	}
	qt.Connector = connID
	qt.Account = account
	qt.ThreadKey = threadKey
	return env, qt, true
}

// RemoveStagedThread unlinks the staged file for (connID, account, threadKey) if it is a regular
// non-symlink file contained inside private/watch_stage/threads/.
func RemoveStagedThread(vaultDir, connID, account, threadKey string) bool {
	if vaultDir == "" || connID == "" || account == "" || threadKey == "" {
		return false
	}
	return removeStagedFileSafe(vaultDir, "threads", StagedThreadPath(vaultDir, connID, account, threadKey))
}

// IsStagedThreadFreshForEvents reports whether env.FetchStartedAt >= max(ev.CreatedAt) for matching events.
func IsStagedThreadFreshForEvents(env StagedThreadEnvelope, maxEvCreated time.Time) bool {
	if maxEvCreated.IsZero() {
		return true
	}
	fetchAt, err := parseStageTime(env.FetchStartedAt)
	if err != nil {
		return false
	}
	return !fetchAt.Before(maxEvCreated.UTC())
}

// MaxEventCreatedAtForThread returns the maximum CreatedAt timestamp across events matching (connID, acct, threadKey).
func MaxEventCreatedAtForThread(evs []events.Event, connID, account, threadKey string) time.Time {
	var maxTS time.Time
	for _, ev := range evs {
		ref, ok := threadRefFromEvent(ev)
		if !ok || ref.Connector != connID || ref.ThreadKey != threadKey {
			continue
		}
		if account != "" && ref.Account != "" && ref.Account != account {
			continue
		}
		if ts, err := parseStageTime(ev.CreatedAt); err == nil && ts.After(maxTS) {
			maxTS = ts
		}
	}
	return maxTS
}

// CleanupUnreferencedStagedThreads atomically checks active unacked events and removes unreferenced
// candidate thread files inside a single RankEvents (40) critical section (RFC-0036 P1-6).
func CleanupUnreferencedStagedThreads(vaultDir string, refs []ThreadRef) int {
	if vaultDir == "" || len(refs) == 0 {
		return 0
	}
	seen := make(map[ThreadRef]bool, len(refs))
	var unique []ThreadRef
	for _, r := range refs {
		r.Connector = strings.TrimSpace(r.Connector)
		r.Account = strings.TrimSpace(r.Account)
		r.ThreadKey = strings.TrimSpace(r.ThreadKey)
		if r.Connector == "" || r.Account == "" || r.ThreadKey == "" || seen[r] {
			continue
		}
		seen[r] = true
		unique = append(unique, r)
	}
	if len(unique) == 0 {
		return 0
	}
	removed := 0
	_ = events.WithActiveEventsLock(vaultDir, func(active []events.Event) error {
		inUse := activeUnackedThreadSet(active)
		for _, r := range unique {
			if inUse[r] {
				continue
			}
			if RemoveStagedThread(vaultDir, r.Connector, r.Account, r.ThreadKey) {
				removed++
			}
		}
		return nil
	})
	return removed
}

// CleanupUnreferencedStagedThreadsByFilter removes only unreferenced staged thread files matching
// optional (connFilter, acctFilter), preserving healthy active threads and query snapshots (RFC-0036 P2-13).
func CleanupUnreferencedStagedThreadsByFilter(vaultDir, connFilter, acctFilter string) int {
	connFilter = strings.TrimPrefix(strings.TrimSpace(connFilter), "core/")
	acctFilter = strings.TrimSpace(acctFilter)
	threadsDir := watchStageThreadsDir(vaultDir)
	entries, err := os.ReadDir(threadsDir)
	if err != nil {
		return 0
	}
	var cands []ThreadRef
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		data, _, rErr := readStagedFileSafe(vaultDir, "threads", filepath.Join(threadsDir, e.Name()), MaxStagedThreadBytes*2)
		if rErr != nil {
			continue
		}
		var hdr struct {
			Connector string `json:"connector"`
			Account   string `json:"account"`
			ThreadKey string `json:"thread_key"`
		}
		if json.Unmarshal(data, &hdr) != nil || hdr.Connector == "" || hdr.ThreadKey == "" {
			continue
		}
		if connFilter != "" && hdr.Connector != connFilter {
			continue
		}
		if acctFilter != "" && hdr.Account != acctFilter {
			continue
		}
		cands = append(cands, ThreadRef{Connector: hdr.Connector, Account: hdr.Account, ThreadKey: hdr.ThreadKey})
	}
	return CleanupUnreferencedStagedThreads(vaultDir, cands)
}

// PruneStagedPayloads sweeps expired thread snapshots (>72h), expired query snapshots (>20m, corrupt >2h),
// and orphaned store.WriteAtomic temp files (`.tmp-*` >1h) under `<vault>/private/watch_stage/`.
func PruneStagedPayloads(vaultDir string, now time.Time) int {
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	removed := 0

	sweepDir := func(subDir string, ttl, corruptTTL time.Duration) {
		dir := filepath.Join(WatchStageRoot(vaultDir), subDir)
		entries, err := os.ReadDir(dir)
		if err != nil {
			return
		}
		for _, e := range entries {
			name := e.Name()
			full := filepath.Join(dir, name)
			fi, sErr := os.Lstat(full)
			if sErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			if strings.HasPrefix(name, ".tmp-") {
				if !now.Before(fi.ModTime().Add(staleTempFileMaxAge)) && removeStagedFileSafe(vaultDir, subDir, full) {
					removed++
				}
				continue
			}
			if !strings.HasSuffix(name, ".json") {
				continue
			}
			data, _, rErr := readStagedFileSafe(vaultDir, subDir, full, MaxStagedThreadBytes*2)
			if rErr != nil {
				if !now.Before(fi.ModTime().Add(corruptTTL)) && removeStagedFileSafe(vaultDir, subDir, full) {
					removed++
				}
				continue
			}
			var hdr struct {
				SchemaVersion int    `json:"schema_version"`
				StagedAt      string `json:"staged_at"`
			}
			if json.Unmarshal(data, &hdr) == nil && hdr.SchemaVersion == WatchStageSchemaVersion {
				if stagedAt, pErr := parseStageTime(hdr.StagedAt); pErr == nil {
					if !now.Before(stagedAt.Add(ttl)) && removeStagedFileSafe(vaultDir, subDir, full) {
						removed++
					}
					continue
				}
			}
			if !now.Before(fi.ModTime().Add(corruptTTL)) && removeStagedFileSafe(vaultDir, subDir, full) {
				removed++
			}
		}
	}

	sweepDir("threads", DefaultStagedThreadTTL, DefaultStagedThreadTTL)
	sweepDir("queries", DefaultStagedQueryTTL, corruptQueryRetention)

	// Sweep stale `.tmp-*` directly inside WatchStageRoot (e.g., interrupted .gitignore write).
	rootDir := WatchStageRoot(vaultDir)
	if entries, err := os.ReadDir(rootDir); err == nil {
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), ".tmp-") {
				continue
			}
			full := filepath.Join(rootDir, e.Name())
			fi, sErr := os.Lstat(full)
			if sErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			if !now.Before(fi.ModTime().Add(staleTempFileMaxAge)) {
				if os.Remove(full) == nil {
					removed++
				}
			}
		}
	}
	return removed
}

// InspectStageStats returns zero-PII counts and byte totals across `<vault>/private/watch_stage/`.
func InspectStageStats(vaultDir string) (threads int, queries int, totalBytes int64) {
	countDir := func(dir string) (int, int64) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return 0, 0
		}
		var n int
		var sz int64
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			fi, sErr := os.Lstat(filepath.Join(dir, e.Name()))
			if sErr != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			n++
			sz += fi.Size()
		}
		return n, sz
	}
	tN, tB := countDir(watchStageThreadsDir(vaultDir))
	qN, qB := countDir(watchStageQueriesDir(vaultDir))
	return tN, qN, tB + qB
}

// ShouldPrestageQuery reports whether a declared connector query is opted into background low-sensitivity pre-staging.
func ShouldPrestageQuery(connID, queryName string, qSpec connector.QuerySpec) bool {
	if !strings.EqualFold(strings.TrimSpace(qSpec.Sensitivity), "low") {
		return false
	}
	return qSpec.Prestage || (connID == "gcalendar" && queryName == "freebusy")
}

func parseFreebusyBound(raw string) (t time.Time, dateOnly bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false, errors.New("empty freebusy timestamp")
	}
	if parsed, pErr := time.Parse(time.RFC3339Nano, s); pErr == nil {
		return parsed.UTC(), false, nil
	}
	if parsed, pErr := time.Parse(time.RFC3339, s); pErr == nil {
		return parsed.UTC(), false, nil
	}
	if len(s) == 10 {
		if parsed, pErr := time.Parse("2006-01-02", s); pErr == nil {
			return parsed.UTC(), true, nil
		}
	}
	return time.Time{}, false, fmt.Errorf("malformed freebusy timestamp %q", s)
}

func extractTypedFreebusySlots(data map[string]interface{}) ([]FreebusySlot, error) {
	rawBusy, exists := data["busy"]
	if !exists || rawBusy == nil {
		return []FreebusySlot{}, nil
	}
	list, ok := rawBusy.([]interface{})
	if !ok {
		return nil, fmt.Errorf("watch_stage: freebusy.busy must be an array (got %T)", rawBusy)
	}
	slots := make([]FreebusySlot, 0, len(list))
	for idx, elem := range list {
		obj, ok := elem.(map[string]interface{})
		if !ok {
			return nil, fmt.Errorf("watch_stage: freebusy.busy[%d] must be an object", idx)
		}
		rawStart, okS := obj["start"].(string)
		rawEnd, okE := obj["end"].(string)
		if !okS || !okE {
			return nil, fmt.Errorf("watch_stage: freebusy.busy[%d] missing string start/end", idx)
		}
		startT, startDateOnly, err := parseFreebusyBound(rawStart)
		if err != nil {
			return nil, fmt.Errorf("watch_stage: freebusy.busy[%d].start: %w", idx, err)
		}
		endT, endDateOnly, err := parseFreebusyBound(rawEnd)
		if err != nil {
			return nil, fmt.Errorf("watch_stage: freebusy.busy[%d].end: %w", idx, err)
		}
		if endT.Before(startT) {
			return nil, fmt.Errorf("watch_stage: freebusy.busy[%d] end before start", idx)
		}
		if (startDateOnly || endDateOnly) && !endT.After(startT) {
			endT = startT.Add(24 * time.Hour)
		}
		slots = append(slots, FreebusySlot{
			Start: startT.UTC().Format(time.RFC3339),
			End:   endT.UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(slots, func(i, j int) bool {
		if slots[i].Start != slots[j].Start {
			return slots[i].Start < slots[j].Start
		}
		return slots[i].End < slots[j].End
	})
	return slots, nil
}

func resolveConnectorDefaultAccount(rc connector.ResolvedConnector, requested string) string {
	acct := strings.TrimSpace(requested)
	if acct != "" {
		return acct
	}
	if strings.TrimSpace(rc.Instance.DefaultAccount) != "" {
		return strings.TrimSpace(rc.Instance.DefaultAccount)
	}
	if len(rc.Instance.Accounts) == 1 {
		for k := range rc.Instance.Accounts {
			return k
		}
	}
	return "default"
}

func resolveQueryAccounts(vaultDir string, rc connector.ResolvedConnector) []string {
	if accts := resolveAccountsToPoll(vaultDir, rc, ""); len(accts) > 0 {
		return accts
	}
	if rc.SourceID == "builtin" {
		if rc.ID == "gcalendar" && strings.TrimSpace(os.Getenv("HQ_GCAL_MOCK_DIR")) != "" {
			return []string{"default"}
		}
		if fi, err := os.Stat(filepath.Join(vaultDir, "memory", rc.ID, "mock")); err == nil && fi.IsDir() {
			return []string{"default"}
		}
	}
	return nil
}

// StageLowSensitivityQuery queries a `sensitivity == "low"` freebusy query over a rolling 7-day window,
// strictly re-projects nested `busy[]` elements into typed RFC3339 UTC FreebusySlot structs (expanding
// all-day YYYY-MM-DD bounds conservatively and failing closed on malformed slots), and saves it atomically.
func StageLowSensitivityQuery(ctx context.Context, vaultDir, connID, account, queryName string, allowDesktop bool, now time.Time, stagedBy string) (StagedQueryEnvelope, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if err := checkVaultSchemaForStage(vaultDir); err != nil {
		return StagedQueryEnvelope{}, err
	}
	rc, err := connector.Resolve(vaultDir, connID)
	if err != nil {
		return StagedQueryEnvelope{}, err
	}
	qName := strings.TrimSpace(queryName)
	qSpec, ok := rc.Manifest.Queries[qName]
	if !ok {
		return StagedQueryEnvelope{}, fmt.Errorf("connector %q does not declare query %q", rc.ID, qName)
	}
	if !strings.EqualFold(strings.TrimSpace(qSpec.Sensitivity), "low") {
		return StagedQueryEnvelope{}, fmt.Errorf("watch_stage: refusing to pre-stage non-low sensitivity query %s.%s (%s)", rc.ID, qName, qSpec.Sensitivity)
	}
	acct := resolveConnectorDefaultAccount(rc, account)
	if rc.EffectiveRequiresDesktopSession(vaultDir, acct) && !allowDesktop {
		return StagedQueryEnvelope{}, fmt.Errorf("no active desktop conversation for %s:%s", rc.ID, acct)
	}
	if strings.TrimSpace(stagedBy) == "" {
		stagedBy = "daemon_dispatch"
	}

	winStart := now.Truncate(15 * time.Minute)
	winEnd := winStart.Add(DefaultFreebusyLookahead)
	params := map[string]string{
		"start": winStart.Format(time.RFC3339),
		"end":   winEnd.Format(time.RFC3339),
	}
	data, err := connector.QueryContext(ctx, vaultDir, rc.FQID, acct, qName, params, true, allowDesktop)
	if err != nil {
		return StagedQueryEnvelope{}, err
	}
	slots, err := extractTypedFreebusySlots(data)
	if err != nil {
		return StagedQueryEnvelope{}, err
	}
	env := StagedQueryEnvelope{
		SchemaVersion: WatchStageSchemaVersion,
		Connector:     rc.ID,
		Account:       acct,
		QueryName:     qName,
		Sensitivity:   "low",
		WindowStart:   winStart.Format(time.RFC3339),
		WindowEnd:     winEnd.Format(time.RFC3339),
		StagedAt:      now.Format(time.RFC3339Nano),
		StagedBy:      stagedBy,
		Busy:          slots,
	}
	envBytes, err := marshalNoEscapeHTML(env)
	if err != nil {
		return StagedQueryEnvelope{}, err
	}
	envBytes = append(envBytes, '\n')
	if len(envBytes) > MaxStagedQueryBytes {
		return StagedQueryEnvelope{}, fmt.Errorf("watch_stage: query %s.%s exceeds %d-byte cap (%d bytes)", rc.ID, qName, MaxStagedQueryBytes, len(envBytes))
	}
	if err := EnsureWatchStageDirs(vaultDir); err != nil {
		return StagedQueryEnvelope{}, err
	}
	targetPath := StagedQueryPath(vaultDir, rc.ID, acct, qName)
	if err := ensureStageByteBudget(vaultDir, len(envBytes), targetPath, now); err != nil {
		return StagedQueryEnvelope{}, err
	}
	if err := store.WriteAtomic(targetPath, envBytes, 0o600); err != nil {
		return StagedQueryEnvelope{}, err
	}
	return env, nil
}

// LoadStagedQuery reads and validates a staged low-sensitivity query snapshot under `<vault>/private/watch_stage/queries/`.
func LoadStagedQuery(vaultDir, connID, account, queryName string, now time.Time) (StagedQueryEnvelope, bool) {
	connID = strings.TrimSpace(connID)
	account = strings.TrimSpace(account)
	queryName = strings.TrimSpace(queryName)
	if vaultDir == "" || connID == "" || account == "" || queryName == "" {
		return StagedQueryEnvelope{}, false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	targetPath := StagedQueryPath(vaultDir, connID, account, queryName)
	data, _, err := readStagedFileSafe(vaultDir, "queries", targetPath, MaxStagedQueryBytes)
	if err != nil {
		return StagedQueryEnvelope{}, false
	}
	var env StagedQueryEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return StagedQueryEnvelope{}, false
	}
	if env.SchemaVersion != WatchStageSchemaVersion || !strings.EqualFold(env.Sensitivity, "low") {
		return StagedQueryEnvelope{}, false
	}
	if env.Connector != connID || env.Account != account || env.QueryName != queryName {
		return StagedQueryEnvelope{}, false
	}
	stagedAt, err := parseStageTime(env.StagedAt)
	if err != nil || !now.Before(stagedAt.Add(DefaultStagedQueryTTL)) {
		return StagedQueryEnvelope{}, false
	}
	winStart, err1 := parseStageTime(env.WindowStart)
	winEnd, err2 := parseStageTime(env.WindowEnd)
	if err1 != nil || err2 != nil || !winEnd.After(winStart) {
		return StagedQueryEnvelope{}, false
	}
	for _, s := range env.Busy {
		st, e1 := parseStageTime(s.Start)
		en, e2 := parseStageTime(s.End)
		if e1 != nil || e2 != nil || en.Before(st) {
			return StagedQueryEnvelope{}, false
		}
	}
	return env, true
}

// FilterFreebusySlots returns busy intervals overlapping [reqStart, reqEnd] if that window is fully
// contained inside [env.WindowStart, env.WindowEnd].
func FilterFreebusySlots(env StagedQueryEnvelope, reqStart, reqEnd time.Time) ([]FreebusySlot, bool) {
	winStart, err1 := parseStageTime(env.WindowStart)
	winEnd, err2 := parseStageTime(env.WindowEnd)
	if err1 != nil || err2 != nil || !reqEnd.After(reqStart) {
		return nil, false
	}
	reqStart = reqStart.UTC()
	reqEnd = reqEnd.UTC()
	if reqStart.Before(winStart) || reqEnd.After(winEnd) {
		return nil, false
	}
	out := make([]FreebusySlot, 0)
	for _, slot := range env.Busy {
		sT, e1 := parseStageTime(slot.Start)
		eT, e2 := parseStageTime(slot.End)
		if e1 != nil || e2 != nil {
			return nil, false
		}
		if eT.After(reqStart) && sT.Before(reqEnd) {
			out = append(out, slot)
		}
	}
	return out, true
}

// RefreshStagedQueries best-effort refreshes any enabled connector query declaring low sensitivity
// and prestage=true (or legacy gcalendar.freebusy) whose cached snapshot is missing or expired.
// Safe to invoke even when zero pollable desktop connectors exist (RFC-0036 P1-4).
func RefreshStagedQueries(ctx context.Context, vaultDir string, desktopOnly, allowDesktop bool, now time.Time, stagedBy string) int {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return 0
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	conns, err := connector.ListConnectors(vaultDir)
	if err != nil {
		return 0
	}
	refreshed := 0
	for _, rc := range conns {
		if ctx.Err() != nil {
			break
		}
		if !rc.Instance.IsEnabled() {
			continue
		}
		var qNames []string
		for qName, qSpec := range rc.Manifest.Queries {
			if ShouldPrestageQuery(rc.ID, qName, qSpec) {
				qNames = append(qNames, qName)
			}
		}
		sort.Strings(qNames)
		for _, qName := range qNames {
			for _, acct := range resolveQueryAccounts(vaultDir, rc) {
				if ctx.Err() != nil {
					break
				}
				reqDesktop := rc.EffectiveRequiresDesktopSession(vaultDir, acct)
				if desktopOnly && !reqDesktop {
					continue
				}
				if reqDesktop && !allowDesktop {
					continue
				}
				if _, ok := LoadStagedQuery(vaultDir, rc.ID, acct, qName, now); ok {
					continue
				}
				if _, sErr := StageLowSensitivityQuery(ctx, vaultDir, rc.ID, acct, qName, allowDesktop, now, stagedBy); sErr == nil {
					refreshed++
				}
			}
		}
	}
	return refreshed
}

func classifyStageError(err error, requiresDesktop bool) (code string, summary string) {
	if err == nil {
		return "", ""
	}
	msg := connector.SanitizeStderr(err.Error())
	low := strings.ToLower(msg)
	switch {
	case errors.Is(err, ErrWatchStageSchemaRequired):
		code = "schema_required"
	case errors.Is(err, ErrStageBudgetExceeded):
		code = "budget"
	case errors.Is(err, ErrThreadExceedsStageCap):
		code = "permanent"
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(low, "deadline exceeded") || strings.Contains(low, "timed out"):
		code = "timeout"
	case errors.Is(err, ErrEmptyThread):
		code = "transient"
	default:
		var pe *connector.ProtocolError
		if errors.As(err, &pe) && pe != nil && strings.TrimSpace(pe.Code) != "" {
			msg = connector.SanitizeStderr(pe.Message)
			low = strings.ToLower(msg)
			if requiresDesktop && strings.Contains(low, "no active desktop conversation") {
				code = "desktop_deferred"
			} else {
				switch strings.ToLower(strings.TrimSpace(pe.Code)) {
				case "auth_expired", "transient", "permanent":
					code = strings.ToLower(strings.TrimSpace(pe.Code))
				default:
					code = "transient"
				}
			}
		} else if requiresDesktop && strings.Contains(low, "no active desktop conversation") {
			code = "desktop_deferred"
		} else {
			code = "transient"
		}
	}
	if len(msg) > maxStageErrorSummary {
		msg = msg[:maxStageErrorSummary-3] + "..."
	}
	return code, msg
}

// IsConnectorWideStageErrorCode reports whether a PrestageBatch error code represents an account-,
// desktop-, or store-wide outage that must defer without incrementing AttemptCount (RFC-0036 P0-2).
func IsConnectorWideStageErrorCode(code string) bool {
	return strings.ToLower(strings.TrimSpace(code)) != "permanent"
}

func captureFetchStartedAt(callWall, logicalNow time.Time) time.Time {
	delta := callWall.Sub(logicalNow)
	if delta < 0 {
		delta = -delta
	}
	if delta < time.Minute {
		return time.Now().UTC()
	}
	return logicalNow.UTC()
}

// PrestageBatch stages all unique watcher threads in batch (reusing fresh <30m snapshots, falling back
// to unexpired fresh snapshots on refresh error, unlinking stale snapshots whose refresh fails, and
// best-effort refreshing stale low-sensitivity freebusy queries outside the 4-worker thread pool).
func PrestageBatch(ctx context.Context, vaultDir string, batch events.LeasedBatch, now time.Time) BatchPrestageReport {
	if ctx == nil {
		ctx = context.Background()
	}
	callWall := time.Now().UTC()
	if now.IsZero() {
		now = callWall
	} else {
		now = now.UTC()
	}
	sp := metrics.Begin(vaultDir, "watch.prestage")
	var rep BatchPrestageReport
	defer func() {
		sp.Attr("status", string(rep.Status))
		if rep.ErrorCode != "" {
			sp.Attr("error_code", rep.ErrorCode)
		}
		sp.End(nil)
		metrics.Count(vaultDir, "watch.prestage.batches", 1, metrics.Attr("status", string(rep.Status)))
	}()

	type threadReq struct {
		ref          ThreadRef
		maxCreatedAt time.Time
	}
	var reqs []threadReq
	reqIdx := make(map[ThreadRef]int)
	for _, ev := range batch.Events {
		ref, ok := threadRefFromEvent(ev)
		if !ok {
			continue
		}
		ts, _ := parseStageTime(ev.CreatedAt)
		if idx, exists := reqIdx[ref]; exists {
			if ts.After(reqs[idx].maxCreatedAt) {
				reqs[idx].maxCreatedAt = ts
			}
			continue
		}
		reqIdx[ref] = len(reqs)
		reqs = append(reqs, threadReq{ref: ref, maxCreatedAt: ts})
	}
	rep.TotalThreads = len(reqs)
	rep.StagedAt = now.Format(time.RFC3339)
	if len(reqs) == 0 {
		rep.Status = PrestageStatusStaged
		return rep
	}

	if err := checkVaultSchemaForStage(vaultDir); err != nil {
		code, msg := classifyStageError(err, false)
		rep.Status = PrestageStatusUnavailable
		rep.ErrorCode = code
		rep.ErrorSummary = msg
		rep.MissingErrorCodes = make(map[string]string, len(reqs))
		for _, r := range reqs {
			rep.MissingThreads = append(rep.MissingThreads, r.ref.ThreadKey)
			rep.MissingErrorCodes[r.ref.ThreadKey] = code
		}
		return rep
	}

	allowDesktop := connector.HasActiveDesktopPluginScope(vaultDir)

	type fetchResult struct {
		ref     ThreadRef
		staged  bool
		reused  bool
		errCode string
		errMsg  string
	}
	results := make([]fetchResult, len(reqs))
	var fetchJobs []func(context.Context) fetchResult
	var fetchJobIndices []int

	resolvedCache := make(map[string]connector.ResolvedConnector)
	resolveCached := func(connID string) (connector.ResolvedConnector, error) {
		if rc, ok := resolvedCache[connID]; ok {
			return rc, nil
		}
		rc, err := connector.Resolve(vaultDir, connID)
		if err == nil {
			resolvedCache[connID] = rc
		}
		return rc, err
	}

	for i, req := range reqs {
		existingEnv, _, hasExisting := LoadStagedThread(vaultDir, req.ref.Connector, req.ref.Account, req.ref.ThreadKey, now)
		existingFresh := hasExisting && IsStagedThreadFreshForEvents(existingEnv, req.maxCreatedAt)
		if existingFresh {
			if stagedAt, pErr := parseStageTime(existingEnv.StagedAt); pErr == nil && now.Sub(stagedAt) < StagedThreadReuseWindow {
				results[i] = fetchResult{ref: req.ref, staged: true, reused: true}
				continue
			}
		}

		rc, rErr := resolveCached(req.ref.Connector)
		if rErr != nil {
			if existingFresh {
				results[i] = fetchResult{ref: req.ref, staged: true, reused: true}
				continue
			}
			if hasExisting && !existingFresh {
				RemoveStagedThread(vaultDir, req.ref.Connector, req.ref.Account, req.ref.ThreadKey)
			}
			code, msg := classifyStageError(rErr, false)
			results[i] = fetchResult{ref: req.ref, errCode: code, errMsg: msg}
			continue
		}

		reqDesktop := rc.EffectiveRequiresDesktopSession(vaultDir, req.ref.Account)
		if reqDesktop && !allowDesktop {
			if existingFresh {
				// Reuse unexpired fresh piggyback-staged thread even after Desktop closes.
				results[i] = fetchResult{ref: req.ref, staged: true, reused: true}
				continue
			}
			if hasExisting && !existingFresh {
				RemoveStagedThread(vaultDir, req.ref.Connector, req.ref.Account, req.ref.ThreadKey)
			}
			results[i] = fetchResult{
				ref:     req.ref,
				errCode: "desktop_deferred",
				errMsg:  fmt.Sprintf("no active desktop conversation for %s:%s", req.ref.Connector, req.ref.Account),
			}
			continue
		}

		reqCopy := req
		rcCopy := rc
		hasExCopy := hasExisting
		exFreshCopy := existingFresh
		fetchJobIndices = append(fetchJobIndices, i)
		fetchJobs = append(fetchJobs, func(jobCtx context.Context) fetchResult {
			if jobCtx.Err() != nil {
				if exFreshCopy {
					return fetchResult{ref: reqCopy.ref, staged: true, reused: true}
				}
				if hasExCopy && !exFreshCopy {
					RemoveStagedThread(vaultDir, reqCopy.ref.Connector, reqCopy.ref.Account, reqCopy.ref.ThreadKey)
				}
				code, msg := classifyStageError(jobCtx.Err(), reqDesktop)
				return fetchResult{ref: reqCopy.ref, errCode: code, errMsg: msg}
			}
			fetchStarted := captureFetchStartedAt(callWall, now)
			qt, qErr := connector.ReadQuarantined(jobCtx, vaultDir, rcCopy.FQID, reqCopy.ref.Account, reqCopy.ref.ThreadKey, allowDesktop)
			if qErr != nil {
				if exFreshCopy {
					return fetchResult{ref: reqCopy.ref, staged: true, reused: true}
				}
				if hasExCopy && !exFreshCopy {
					RemoveStagedThread(vaultDir, reqCopy.ref.Connector, reqCopy.ref.Account, reqCopy.ref.ThreadKey)
				}
				code, msg := classifyStageError(qErr, reqDesktop)
				return fetchResult{ref: reqCopy.ref, errCode: code, errMsg: msg}
			}
			if _, sErr := SaveStagedThread(vaultDir, reqCopy.ref.Connector, reqCopy.ref.Account, reqCopy.ref.ThreadKey, qt, fetchStarted, now, "daemon_dispatch"); sErr != nil {
				if exFreshCopy {
					return fetchResult{ref: reqCopy.ref, staged: true, reused: true}
				}
				if hasExCopy && !exFreshCopy {
					RemoveStagedThread(vaultDir, reqCopy.ref.Connector, reqCopy.ref.Account, reqCopy.ref.ThreadKey)
				}
				code, msg := classifyStageError(sErr, reqDesktop)
				return fetchResult{ref: reqCopy.ref, errCode: code, errMsg: msg}
			}
			return fetchResult{ref: reqCopy.ref, staged: true}
		})
	}

	if len(fetchJobs) > 0 {
		jobOuts := connector.RunPool(ctx, connector.DefaultMaxWorkers, fetchJobs)
		for j, res := range jobOuts {
			results[fetchJobIndices[j]] = res
		}
	}

	desktopMissing := 0
	permMissing := 0
	var firstErrCode, firstErrMsg string
	for _, res := range results {
		if res.staged {
			rep.StagedThreads++
			if res.reused {
				rep.ReusedThreads++
			}
			continue
		}
		rep.MissingThreads = append(rep.MissingThreads, res.ref.ThreadKey)
		if rep.MissingErrorCodes == nil {
			rep.MissingErrorCodes = make(map[string]string)
		}
		rep.MissingErrorCodes[res.ref.ThreadKey] = res.errCode
		if res.errCode == "desktop_deferred" {
			desktopMissing++
		}
		if res.errCode == "permanent" {
			permMissing++
		}
		if firstErrCode == "" {
			firstErrCode = res.errCode
			firstErrMsg = res.errMsg
		}
	}

	switch {
	case rep.StagedThreads == rep.TotalThreads:
		rep.Status = PrestageStatusStaged
	case rep.StagedThreads > 0:
		rep.Status = PrestageStatusPartial
		rep.ErrorCode = firstErrCode
		rep.ErrorSummary = firstErrMsg
		rep.PermanentOnly = permMissing == len(rep.MissingThreads)
	case desktopMissing == rep.TotalThreads:
		rep.Status = PrestageStatusDesktopDeferred
		rep.ErrorCode = "desktop_deferred"
		rep.ErrorSummary = firstErrMsg
	default:
		rep.Status = PrestageStatusUnavailable
		rep.ErrorCode = firstErrCode
		rep.ErrorSummary = firstErrMsg
		rep.PermanentOnly = permMissing == len(rep.MissingThreads)
	}

	// Best-effort lazy refresh of low-sensitivity prestage queries OUTSIDE the 4-worker thread pool (RFC-0036 P2-3).
	if rep.StagedThreads > 0 && ctx.Err() == nil {
		if RefreshStagedQueries(ctx, vaultDir, false, allowDesktop, now, "daemon_dispatch") > 0 {
			rep.QueryStaged = true
		}
	}
	return rep
}

// prestageDesktopAccountThreads pre-stages up to MaxPollPrestageThreads new or pending threads
// for a requires_desktop_session account strictly AFTER step-6 cursor/state commit in RunPrecheck.
func prestageDesktopAccountThreads(vaultDir string, rc connector.ResolvedConnector, acct string, newlyEnqueued []events.Event, stagedBy string, now time.Time) int {
	if err := checkVaultSchemaForStage(vaultDir); err != nil {
		return 0
	}
	callWall := time.Now().UTC()
	if now.IsZero() {
		now = callWall
	} else {
		now = now.UTC()
	}
	type cand struct {
		threadKey    string
		maxCreatedAt time.Time
	}
	var order []string
	byTK := make(map[string]time.Time)
	addEv := func(ev events.Event) {
		ref, ok := threadRefFromEvent(ev)
		if !ok || ref.Connector != rc.ID || ref.Account != acct {
			return
		}
		ts, _ := parseStageTime(ev.CreatedAt)
		prev, exists := byTK[ref.ThreadKey]
		if !exists {
			order = append(order, ref.ThreadKey)
			byTK[ref.ThreadKey] = ts
			return
		}
		if ts.After(prev) {
			byTK[ref.ThreadKey] = ts
		}
	}
	for _, ev := range newlyEnqueued {
		addEv(ev)
	}
	if pending, err := events.ListPendingWatcherEvents(vaultDir, rc.ID, acct); err == nil {
		for _, ev := range pending {
			addEv(ev)
		}
	}

	var toStage []cand
	for _, tk := range order {
		if len(toStage) >= MaxPollPrestageThreads {
			break
		}
		maxTS := byTK[tk]
		if env, _, ok := LoadStagedThread(vaultDir, rc.ID, acct, tk, now); ok && IsStagedThreadFreshForEvents(env, maxTS) {
			if st, pErr := parseStageTime(env.StagedAt); pErr == nil && now.Sub(st) < StagedThreadReuseWindow {
				continue
			}
		}
		toStage = append(toStage, cand{threadKey: tk, maxCreatedAt: maxTS})
	}
	if len(toStage) == 0 {
		return 0
	}

	stageCtx, cancel := context.WithTimeout(context.Background(), BatchPrestageTimeout)
	defer cancel()
	jobs := make([]func(context.Context) bool, len(toStage))
	for i, c := range toStage {
		tk := c.threadKey
		jobs[i] = func(jobCtx context.Context) bool {
			fetchStarted := captureFetchStartedAt(callWall, now)
			qt, err := connector.ReadQuarantined(jobCtx, vaultDir, rc.FQID, acct, tk, true)
			if err != nil {
				return false
			}
			_, err = SaveStagedThread(vaultDir, rc.ID, acct, tk, qt, fetchStarted, now, stagedBy)
			return err == nil
		}
	}
	outs := connector.RunPool(stageCtx, connector.DefaultMaxWorkers, jobs)
	staged := 0
	for _, ok := range outs {
		if ok {
			staged++
		}
	}
	return staged
}

// StageThreadsManual explicitly fetches and stages the given thread keys for operator/test use (`hq watch stage`).
func StageThreadsManual(ctx context.Context, vaultDir, connID, account string, threadKeys []string, allowDesktop bool, now time.Time) ([]StagedThreadEnvelope, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	callWall := time.Now().UTC()
	if now.IsZero() {
		now = callWall
	} else {
		now = now.UTC()
	}
	if err := checkVaultSchemaForStage(vaultDir); err != nil {
		return nil, err
	}
	rc, err := connector.Resolve(vaultDir, connID)
	if err != nil {
		return nil, err
	}
	acct := resolveConnectorDefaultAccount(rc, account)
	var out []StagedThreadEnvelope
	for _, raw := range threadKeys {
		tk := strings.TrimSpace(raw)
		if tk == "" {
			continue
		}
		if !ValidateItemIdentifier(tk) {
			return out, fmt.Errorf("invalid thread identifier %q", tk)
		}
		fetchStarted := captureFetchStartedAt(callWall, now)
		qt, rErr := connector.ReadQuarantined(ctx, vaultDir, rc.FQID, acct, tk, allowDesktop)
		if rErr != nil {
			return out, rErr
		}
		env, sErr := SaveStagedThread(vaultDir, rc.ID, acct, tk, qt, fetchStarted, now, "cli_manual")
		if sErr != nil {
			return out, sErr
		}
		out = append(out, env)
	}
	return out, nil
}

func hasPendingUnstagedDesktopThread(vaultDir, connID, acct string, now time.Time) bool {
	pending, err := events.ListPendingWatcherEvents(vaultDir, connID, acct)
	if err != nil || len(pending) == 0 {
		return false
	}
	maxByTK := make(map[string]time.Time)
	for _, ev := range pending {
		ref, ok := threadRefFromEvent(ev)
		if !ok || ref.Connector != connID || ref.Account != acct {
			continue
		}
		ts, _ := parseStageTime(ev.CreatedAt)
		if prev, exists := maxByTK[ref.ThreadKey]; !exists || ts.After(prev) {
			maxByTK[ref.ThreadKey] = ts
		}
	}
	for tk, maxTS := range maxByTK {
		env, _, ok := LoadStagedThread(vaultDir, connID, acct, tk, now)
		if !ok || !IsStagedThreadFreshForEvents(env, maxTS) {
			return true
		}
	}
	return false
}

func hasStaleDesktopPrestageQuery(vaultDir string, rc connector.ResolvedConnector, acct string, minInterval time.Duration, now time.Time) bool {
	for qName, qSpec := range rc.Manifest.Queries {
		if !ShouldPrestageQuery(rc.ID, qName, qSpec) {
			continue
		}
		env, ok := LoadStagedQuery(vaultDir, rc.ID, acct, qName, now)
		if !ok {
			return true
		}
		if minInterval > 0 {
			if st, err := parseStageTime(env.StagedAt); err != nil || now.Sub(st) >= minInterval {
				return true
			}
		}
	}
	return false
}

// IsDesktopLSReachable reports whether the desktop Language Server recorded in ls_session.json is reachable.
func IsDesktopLSReachable(vaultDir string) bool {
	return isDesktopLSReachable(vaultDir)
}

// ShouldBoundTaintedLiveFallback returns true only when host_preset_bridge or native_force_ask is active
// (so standalone non-sandboxing hosts keep full default connector timeouts, RFC-0036 P2-9).
func ShouldBoundTaintedLiveFallback(vaultDir string) bool {
	pol, _, err := approvals.LoadPolicy(vaultDir)
	if err != nil {
		return false
	}
	return pol.HostPresetBridge || pol.InteractiveGateMode == approvals.InteractiveGateNativeForceAsk
}

// BoundedTaintedLiveContext applies TaintedLiveFallbackTimeout when sandboxed live fallback is active.
func BoundedTaintedLiveContext(ctx context.Context, vaultDir string) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ShouldBoundTaintedLiveFallback(vaultDir) {
		return context.WithTimeout(ctx, TaintedLiveFallbackTimeout)
	}
	return ctx, func() {}
}

// IsSandboxNetworkError matches recognizable network/DNS/proxy/desktop failures inside a network-isolated sandbox.
func IsSandboxNetworkError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	low := strings.ToLower(err.Error())
	for _, needle := range []string{
		"127.0.0.1:53",
		"connection refused",
		"no such host",
		"http 502",
		"status 502",
		"502 bad gateway",
		"bad gateway",
		"network is unreachable",
		"operation not permitted",
		"no active desktop conversation",
		"i/o timeout",
		"deadline exceeded",
		"timed out",
	} {
		if strings.Contains(low, needle) {
			return true
		}
	}
	return false
}

func sanitizeStageHeaderToken(raw string, maxLen int) string {
	s := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, raw)
	s = strings.Join(strings.Fields(s), " ")
	return store.TruncateRunes(s, maxLen)
}
