package metrics

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRetentionDays controls how many days of daily metrics JSONL files are retained.
	DefaultRetentionDays = 14
	// MaxDailyFileBytes caps a single day's metrics file to prevent runaway disk growth (fail-open).
	MaxDailyFileBytes int64 = 16 * 1024 * 1024
	// batchAutoFlushCount triggers an automatic write when a process buffers this many records.
	batchAutoFlushCount = 64
	// defaultDaemonRingSize bounds the in-memory rolling sample ring inside hq daemon.
	defaultDaemonRingSize = 4096
)

type vaultBuffer struct {
	pending []Record
}

type daemonRing struct {
	records []Record
	maxSize int
}

var (
	sinkMu        sync.Mutex
	pendingByV    = make(map[string]*vaultBuffer)
	daemonRings   = make(map[string]*daemonRing)
	daemonStopChs = make(map[string]chan struct{})
)

// MetricsDir returns `<vault>/memory/obs/metrics`.
func MetricsDir(vaultDir string) string {
	return filepath.Join(vaultDir, "memory", "obs", "metrics")
}

// DailyFilePath returns `<vault>/memory/obs/metrics/YYYY-MM-DD.jsonl` for day.
func DailyFilePath(vaultDir string, day time.Time) string {
	return filepath.Join(MetricsDir(vaultDir), day.UTC().Format("2006-01-02")+".jsonl")
}

func emitRecord(vaultDir string, rec Record) {
	cleanV := filepath.Clean(vaultDir)
	var toFlush []Record

	sinkMu.Lock()
	if ring := daemonRings[cleanV]; ring != nil {
		if len(ring.records) >= ring.maxSize {
			drop := ring.maxSize / 8
			if drop < 1 {
				drop = 1
			}
			copy(ring.records, ring.records[drop:])
			ring.records = ring.records[:len(ring.records)-drop]
		}
		ring.records = append(ring.records, rec)
	}
	buf := pendingByV[cleanV]
	if buf == nil {
		buf = &vaultBuffer{}
		pendingByV[cleanV] = buf
	}
	buf.pending = append(buf.pending, rec)
	if len(buf.pending) >= batchAutoFlushCount {
		toFlush = buf.pending
		buf.pending = nil
	}
	sinkMu.Unlock()

	if len(toFlush) > 0 {
		writeRecordsAppend(cleanV, toFlush)
	}
}

// Flush drains all buffered metric records across all vaults with a single atomic O_APPEND
// write per vault. Call via `defer metrics.Flush()` in CLI/hook entrypoints.
func Flush() {
	sinkMu.Lock()
	if len(pendingByV) == 0 {
		sinkMu.Unlock()
		return
	}
	snapshot := make(map[string][]Record, len(pendingByV))
	for v, buf := range pendingByV {
		if buf != nil && len(buf.pending) > 0 {
			snapshot[v] = buf.pending
			buf.pending = nil
		}
	}
	sinkMu.Unlock()

	for v, recs := range snapshot {
		writeRecordsAppend(v, recs)
	}
}

// FlushVault drains buffered metric records for a specific vaultDir immediately.
func FlushVault(vaultDir string) {
	if strings.TrimSpace(vaultDir) == "" {
		return
	}
	cleanV := filepath.Clean(vaultDir)
	sinkMu.Lock()
	var recs []Record
	if buf := pendingByV[cleanV]; buf != nil && len(buf.pending) > 0 {
		recs = buf.pending
		buf.pending = nil
	}
	sinkMu.Unlock()
	if len(recs) > 0 {
		writeRecordsAppend(cleanV, recs)
	}
}

// EnableDaemonMode activates an in-process rolling ring buffer and periodic background flush
// for long-lived `hq daemon` processes. Returns a stop function that flushes remaining records.
func EnableDaemonMode(vaultDir string, flushInterval time.Duration) func() {
	if strings.TrimSpace(vaultDir) == "" {
		return func() {}
	}
	if flushInterval <= 0 {
		flushInterval = 2 * time.Second
	}
	cleanV := filepath.Clean(vaultDir)

	sinkMu.Lock()
	if prev, ok := daemonStopChs[cleanV]; ok {
		close(prev)
		delete(daemonStopChs, cleanV)
	}
	daemonRings[cleanV] = &daemonRing{
		records: make([]Record, 0, 256),
		maxSize: defaultDaemonRingSize,
	}
	stopCh := make(chan struct{})
	daemonStopChs[cleanV] = stopCh
	sinkMu.Unlock()

	go func() {
		ticker := time.NewTicker(flushInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				FlushVault(cleanV)
			case <-stopCh:
				FlushVault(cleanV)
				return
			}
		}
	}()

	return func() {
		sinkMu.Lock()
		if ch, ok := daemonStopChs[cleanV]; ok && ch == stopCh {
			close(ch)
			delete(daemonStopChs, cleanV)
		}
		delete(daemonRings, cleanV)
		sinkMu.Unlock()
		FlushVault(cleanV)
	}
}

// ReadDaemonRing returns a snapshot of in-memory rolling records when daemon mode is active
// for vaultDir and the ring has not yet evicted records newer than since.
func ReadDaemonRing(vaultDir string, since time.Time) ([]Record, bool) {
	if strings.TrimSpace(vaultDir) == "" {
		return nil, false
	}
	cleanV := filepath.Clean(vaultDir)
	sinceUTC := since.UTC()
	hasSince := !since.IsZero()

	sinkMu.Lock()
	ring := daemonRings[cleanV]
	if ring == nil || len(ring.records) == 0 {
		sinkMu.Unlock()
		return nil, false
	}
	// Only fast-path from ring if the oldest record is older than since or ring is below capacity
	// (otherwise older records in the window may exist only on disk).
	if len(ring.records) >= ring.maxSize-ring.maxSize/8 && hasSince {
		if recordAfter(ring.records[0].Timestamp, sinceUTC, true) {
			sinkMu.Unlock()
			return nil, false
		}
	}
	out := make([]Record, 0, len(ring.records))
	for _, rec := range ring.records {
		if recordAfter(rec.Timestamp, sinceUTC, hasSince) {
			out = append(out, rec)
		}
	}
	sinkMu.Unlock()
	return out, true
}

func writeRecordsAppend(vaultDir string, recs []Record) {
	if len(recs) == 0 || vaultDir == "" {
		return
	}
	dir := MetricsDir(vaultDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	// Group records by UTC date (usually 1 date per batch).
	byDate := make(map[string]*bytes.Buffer, 1)
	for _, rec := range recs {
		dateKey := ""
		if len(rec.Timestamp) >= 10 {
			dateKey = rec.Timestamp[:10]
		} else {
			dateKey = time.Now().UTC().Format("2006-01-02")
		}
		b, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		buf := byDate[dateKey]
		if buf == nil {
			buf = &bytes.Buffer{}
			byDate[dateKey] = buf
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}

	for dateKey, buf := range byDate {
		if buf.Len() == 0 {
			continue
		}
		path := filepath.Join(dir, dateKey+".jsonl")
		if st, err := os.Stat(path); err == nil && st.Size() >= MaxDailyFileBytes {
			continue // soft daily cap circuit breaker (fail-open)
		}
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			continue
		}
		_, _ = f.Write(buf.Bytes())
		_ = f.Close()
	}
}

// PruneOldFiles removes daily metrics JSONL files strictly older than keepDays (default 14).
func PruneOldFiles(vaultDir string, keepDays int, now time.Time) int {
	if strings.TrimSpace(vaultDir) == "" {
		return 0
	}
	if keepDays <= 0 {
		keepDays = DefaultRetentionDays
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cutoff := now.AddDate(0, 0, -keepDays).Format("2006-01-02")
	dir := MetricsDir(vaultDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
			continue
		}
		datePart := strings.TrimSuffix(e.Name(), ".jsonl")
		if len(datePart) != 10 {
			continue
		}
		if datePart < cutoff {
			if os.Remove(filepath.Join(dir, e.Name())) == nil {
				removed++
			}
		}
	}
	return removed
}
