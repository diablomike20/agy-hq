package metrics

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// QueryOptions filters and configures generic metric aggregation.
type QueryOptions struct {
	Since        time.Time
	NameGlob     string
	Kind         Kind
	AttrFilter   map[string]string
	SlowestLimit int
	SLORules     []SLORule
}

// MetricSummary aggregates a single metric series across a query window.
type MetricSummary struct {
	Name       string             `json:"name"`
	Kind       Kind               `json:"kind"`
	Unit       string             `json:"unit,omitempty"`
	Count      int                `json:"count"`
	OKCount    int                `json:"okCount,omitempty"`
	ErrorCount int                `json:"errorCount,omitempty"`
	OKRate     float64            `json:"okRate,omitempty"`
	Sum        float64            `json:"sum"`
	Mean       float64            `json:"mean"`
	Min        float64            `json:"min"`
	P50        float64            `json:"p50"`
	P95        float64            `json:"p95"`
	P99        float64            `json:"p99"`
	Max        float64            `json:"max"`
	Latest     float64            `json:"latest"`
	ByAttr     map[string]float64 `json:"byAttr,omitempty"`
	SubMeans   map[string]float64 `json:"subMeans,omitempty"`
}

// SlowSample captures one high-latency timer record for diagnostics.
type SlowSample struct {
	Timestamp string             `json:"ts"`
	Name      string             `json:"name"`
	Value     float64            `json:"value"`
	Unit      string             `json:"unit,omitempty"`
	OK        *bool              `json:"ok,omitempty"`
	Attrs     map[string]string  `json:"attrs,omitempty"`
	Sub       map[string]float64 `json:"sub,omitempty"`
}

// QueryReport is the unified result returned by Aggregate and `hq obs metrics`.
type QueryReport struct {
	GeneratedAt  string          `json:"generatedAt"`
	Since        string          `json:"since,omitempty"`
	TotalRecords int             `json:"totalRecords"`
	Metrics      []MetricSummary `json:"metrics"`
	Slowest      []SlowSample    `json:"slowest,omitempty"`
	SLOs         []SLOResult     `json:"slos,omitempty"`
}

const (
	maxMetricLineBytes = 512 * 1024
	maxTailCacheFiles  = 64
)

type cachedMetricFile struct {
	offset  int64
	modNano int64
	records []Record
}

var (
	tailCacheMu   sync.Mutex
	fileTailCache = make(map[string]*cachedMetricFile)
)

// DailyFilesStamp returns a lightweight O(1) stat fingerprint across today's and yesterday's
// UTC metrics files plus the unflushed in-process buffer count for vaultDir.
func DailyFilesStamp(vaultDir string, now time.Time) string {
	if strings.TrimSpace(vaultDir) == "" {
		return ""
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	cleanV := filepath.Clean(vaultDir)
	todayPath := DailyFilePath(cleanV, now)
	yestPath := DailyFilePath(cleanV, now.Add(-24*time.Hour))
	var s1, m1, s2, m2 int64
	if st, err := os.Stat(todayPath); err == nil {
		s1, m1 = st.Size(), st.ModTime().UnixNano()
	}
	if st, err := os.Stat(yestPath); err == nil {
		s2, m2 = st.Size(), st.ModTime().UnixNano()
	}
	sinkMu.Lock()
	pendingN := 0
	if buf := pendingByV[cleanV]; buf != nil {
		pendingN = len(buf.pending)
	}
	sinkMu.Unlock()
	return fmt.Sprintf("%s:%d:%d|%s:%d:%d|p:%d",
		filepath.Base(todayPath), s1, m1,
		filepath.Base(yestPath), s2, m2,
		pendingN,
	)
}

func readFileRecordsIncremental(path string) []Record {
	st, err := os.Stat(path)
	if err != nil {
		tailCacheMu.Lock()
		delete(fileTailCache, path)
		tailCacheMu.Unlock()
		return nil
	}
	size := st.Size()
	modNano := st.ModTime().UnixNano()

	tailCacheMu.Lock()
	cached := fileTailCache[path]
	if cached != nil && cached.offset == size && cached.modNano == modNano {
		recs := cached.records
		tailCacheMu.Unlock()
		return recs
	}
	var startOffset int64
	var base []Record
	if cached != nil && size > cached.offset {
		startOffset = cached.offset
		base = cached.records
	}
	tailCacheMu.Unlock()

	f, oErr := os.Open(path)
	if oErr != nil {
		return base
	}
	defer f.Close()

	if startOffset > 0 {
		if _, sErr := f.Seek(startOffset, io.SeekStart); sErr != nil {
			startOffset = 0
			base = nil
		}
	}

	var parsed []Record
	if len(base) > 0 {
		parsed = make([]Record, len(base), len(base)+16)
		copy(parsed, base)
	}
	reader := bufio.NewReaderSize(f, 32*1024)
	bytesRead := startOffset
	for {
		line, rErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			// Only advance cached offset over newline-terminated complete lines so partial writes aren't skipped.
			hasNL := line[len(line)-1] == '\n'
			if hasNL {
				bytesRead += int64(len(line))
			}
			if len(line) <= maxMetricLineBytes {
				raw := bytesTrimSpace(line)
				if len(raw) > 0 {
					var rec Record
					if json.Unmarshal(raw, &rec) == nil && rec.Name != "" {
						parsed = append(parsed, rec)
					}
				}
			}
		}
		if rErr != nil {
			break
		}
	}

	tailCacheMu.Lock()
	if len(fileTailCache) >= maxTailCacheFiles {
		fileTailCache = make(map[string]*cachedMetricFile, 16)
	}
	fileTailCache[path] = &cachedMetricFile{
		offset:  bytesRead,
		modNano: modNano,
		records: parsed,
	}
	tailCacheMu.Unlock()
	return parsed
}

// ReadRecords loads persisted daily JSONL records from `<vault>/memory/obs/metrics/`
// whose timestamps are >= since, merging any unflushed in-process records for vaultDir.
func ReadRecords(vaultDir string, since, now time.Time) []Record {
	if strings.TrimSpace(vaultDir) == "" {
		return nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	sinceUTC := since.UTC()
	hasSince := !since.IsZero()
	cleanV := filepath.Clean(vaultDir)

	// Flush any pending in-process records for this vault before reading disk so concurrent
	// background daemon flushes cannot drop records across the disk-to-pending handoff gap.
	FlushVault(cleanV)

	var out []Record
	dir := MetricsDir(cleanV)
	entries, err := os.ReadDir(dir)
	if err == nil {
		sinceDate := ""
		if hasSince {
			sinceDate = sinceUTC.Add(-24 * time.Hour).Format("2006-01-02")
		}
		var names []string
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".jsonl") {
				continue
			}
			datePart := strings.TrimSuffix(e.Name(), ".jsonl")
			if sinceDate != "" && len(datePart) == 10 && datePart < sinceDate {
				continue
			}
			names = append(names, e.Name())
		}
		sort.Strings(names)
		for _, name := range names {
			fileRecs := readFileRecordsIncremental(filepath.Join(dir, name))
			for _, rec := range fileRecs {
				if !recordAfter(rec.Timestamp, sinceUTC, hasSince) {
					continue
				}
				out = append(out, rec)
			}
		}
	}

	// Append any unflushed in-process records for this vault.
	sinkMu.Lock()
	if buf := pendingByV[cleanV]; buf != nil && len(buf.pending) > 0 {
		for _, rec := range buf.pending {
			if recordAfter(rec.Timestamp, sinceUTC, hasSince) {
				out = append(out, rec)
			}
		}
	}
	sinkMu.Unlock()

	return out
}

func bytesTrimSpace(b []byte) []byte {
	start := 0
	for start < len(b) && (b[start] == ' ' || b[start] == '\t' || b[start] == '\r' || b[start] == '\n') {
		start++
	}
	end := len(b)
	for end > start && (b[end-1] == ' ' || b[end-1] == '\t' || b[end-1] == '\r' || b[end-1] == '\n') {
		end--
	}
	return b[start:end]
}

func parseMetricTime(ts string) (time.Time, bool) {
	if ts == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t.UTC(), true
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.UTC(), true
	}
	return time.Time{}, false
}

func recordAfter(ts string, sinceUTC time.Time, hasSince bool) bool {
	if !hasSince {
		return true
	}
	t, ok := parseMetricTime(ts)
	if !ok {
		return false
	}
	return !t.Before(sinceUTC)
}

// MatchGlob reports whether name matches a simple `*`-wildcard glob (empty pattern matches all).
func MatchGlob(pattern, name string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" || p == "*" {
		return true
	}
	ok, err := filepath.Match(p, strings.ToLower(strings.TrimSpace(name)))
	if err != nil {
		return strings.Contains(strings.ToLower(name), p)
	}
	return ok
}

// Percentile computes linear-interpolated percentile p (0..100) over a sorted non-empty slice.
func Percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 100 {
		return sorted[len(sorted)-1]
	}
	k := float64(len(sorted)-1) * (p / 100.0)
	lo := int(math.Floor(k))
	hi := int(math.Ceil(k))
	if lo == hi {
		return sorted[lo]
	}
	return sorted[lo] + (sorted[hi]-sorted[lo])*(k-float64(lo))
}

type metricBucket struct {
	name       string
	kind       Kind
	unit       string
	vals       []float64
	sum        float64
	latest     float64
	latestTS   string
	latestTime time.Time
	okCount    int
	errorCount int
	byAttr     map[string]float64
	subSums    map[string]float64
	subCounts  map[string]int
}

// Aggregate filters records by opts and computes per-metric summary statistics, slowest timer samples,
// and optional SLO evaluations.
func Aggregate(records []Record, opts QueryOptions) QueryReport {
	buckets := make(map[string]*metricBucket)
	var slowPool []SlowSample
	matched := 0
	hasSince := !opts.Since.IsZero()
	sinceUTC := opts.Since.UTC()

	for _, rec := range records {
		if opts.Kind != "" && rec.Kind != opts.Kind {
			continue
		}
		if opts.NameGlob != "" && !MatchGlob(opts.NameGlob, rec.Name) {
			continue
		}
		if hasSince && rec.Timestamp != "" && !recordAfter(rec.Timestamp, sinceUTC, true) {
			continue
		}
		if len(opts.AttrFilter) > 0 {
			attrOK := true
			for fk, fv := range opts.AttrFilter {
				if !strings.EqualFold(rec.Attrs[strings.ToLower(fk)], fv) {
					attrOK = false
					break
				}
			}
			if !attrOK {
				continue
			}
		}

		matched++
		key := string(rec.Kind) + "|" + rec.Name
		bk := buckets[key]
		if bk == nil {
			bk = &metricBucket{
				name: rec.Name,
				kind: rec.Kind,
				unit: rec.Unit,
			}
			buckets[key] = bk
		}
		if bk.unit == "" && rec.Unit != "" {
			bk.unit = rec.Unit
		}
		bk.vals = append(bk.vals, rec.Value)
		bk.sum += rec.Value
		if pt, okT := parseMetricTime(rec.Timestamp); okT {
			if bk.latestTime.IsZero() || !pt.Before(bk.latestTime) {
				bk.latestTime = pt
				bk.latestTS = rec.Timestamp
				bk.latest = rec.Value
			}
		} else if bk.latestTime.IsZero() && rec.Timestamp >= bk.latestTS {
			bk.latestTS = rec.Timestamp
			bk.latest = rec.Value
		}
		if rec.OK != nil {
			if *rec.OK {
				bk.okCount++
			} else {
				bk.errorCount++
			}
		}
		if len(rec.Attrs) > 0 {
			if bk.byAttr == nil {
				bk.byAttr = make(map[string]float64)
			}
			inc := 1.0
			if rec.Kind == KindCounter {
				inc = rec.Value
			}
			for ak, av := range rec.Attrs {
				bk.byAttr[ak+"="+av] += inc
			}
		}
		if len(rec.Sub) > 0 {
			if bk.subSums == nil {
				bk.subSums = make(map[string]float64)
				bk.subCounts = make(map[string]int)
			}
			for sk, sv := range rec.Sub {
				bk.subSums[sk] += sv
				bk.subCounts[sk]++
			}
		}
		if rec.Kind == KindTimer && opts.SlowestLimit > 0 {
			slowPool = append(slowPool, SlowSample{
				Timestamp: rec.Timestamp,
				Name:      rec.Name,
				Value:     rec.Value,
				Unit:      rec.Unit,
				OK:        rec.OK,
				Attrs:     rec.Attrs,
				Sub:       rec.Sub,
			})
		}
	}

	summaries := make([]MetricSummary, 0, len(buckets))
	for _, bk := range buckets {
		sort.Float64s(bk.vals)
		n := len(bk.vals)
		ms := MetricSummary{
			Name:       bk.name,
			Kind:       bk.kind,
			Unit:       bk.unit,
			Count:      n,
			OKCount:    bk.okCount,
			ErrorCount: bk.errorCount,
			Sum:        round2(bk.sum),
			Mean:       round2(bk.sum / float64(n)),
			Min:        round2(bk.vals[0]),
			P50:        round2(Percentile(bk.vals, 50)),
			P95:        round2(Percentile(bk.vals, 95)),
			P99:        round2(Percentile(bk.vals, 99)),
			Max:        round2(bk.vals[n-1]),
			Latest:     round2(bk.latest),
			ByAttr:     bk.byAttr,
		}
		if totOK := bk.okCount + bk.errorCount; totOK > 0 {
			ms.OKRate = round2((float64(bk.okCount) / float64(totOK)) * 100.0)
		}
		if len(bk.subSums) > 0 {
			ms.SubMeans = make(map[string]float64, len(bk.subSums))
			for sk, sv := range bk.subSums {
				if c := bk.subCounts[sk]; c > 0 {
					ms.SubMeans[sk] = round2(sv / float64(c))
				}
			}
		}
		summaries = append(summaries, ms)
	}

	sort.Slice(summaries, func(i, j int) bool {
		if summaries[i].Kind != summaries[j].Kind {
			return summaries[i].Kind < summaries[j].Kind
		}
		return summaries[i].Name < summaries[j].Name
	})

	var slowest []SlowSample
	if opts.SlowestLimit > 0 && len(slowPool) > 0 {
		sort.Slice(slowPool, func(i, j int) bool {
			if slowPool[i].Value != slowPool[j].Value {
				return slowPool[i].Value > slowPool[j].Value
			}
			return slowPool[i].Timestamp > slowPool[j].Timestamp
		})
		lim := opts.SlowestLimit
		if lim > len(slowPool) {
			lim = len(slowPool)
		}
		slowest = slowPool[:lim]
	}

	rep := QueryReport{
		GeneratedAt:  time.Now().UTC().Format(time.RFC3339),
		TotalRecords: matched,
		Metrics:      summaries,
		Slowest:      slowest,
	}
	if hasSince {
		rep.Since = sinceUTC.Format(time.RFC3339)
	}
	if len(opts.SLORules) > 0 {
		rep.SLOs = EvaluateSLOs(summaries, opts.SLORules)
	}
	return rep
}
