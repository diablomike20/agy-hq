package metrics

import (
	"math"
	"os"
	"strings"
	"time"
)

// Kind identifies the measurement type of a generic observability record.
type Kind string

const (
	KindTimer   Kind = "timer"
	KindCounter Kind = "counter"
	KindGauge   Kind = "gauge"
)

// KV is a low-cardinality, non-PII metric attribute key-value pair.
type KV struct {
	Key string
	Val string
}

// Attr constructs a low-cardinality metric attribute.
func Attr(key, val string) KV {
	return KV{Key: key, Val: val}
}

// Record is the canonical unit of observability across both pushed harness runtime metrics
// (hooks, CLI, spawns, console, daemon, store, channels) and projected transcript metrics
// (tokens, cost, context watermarks, agent turn LLM/tool latency).
type Record struct {
	Timestamp string             `json:"ts"`
	Kind      Kind               `json:"k"`
	Name      string             `json:"name"`
	Value     float64            `json:"v"`
	Unit      string             `json:"u,omitempty"`
	OK        *bool              `json:"ok,omitempty"`
	Attrs     map[string]string  `json:"attrs,omitempty"`
	Sub       map[string]float64 `json:"sub,omitempty"`
}

// IsDisabled reports whether metric recording is explicitly disabled via environment variables.
func IsDisabled() bool {
	if strings.TrimSpace(os.Getenv("HQ_TELEMETRY")) == "0" || strings.TrimSpace(os.Getenv("HQ_OBS_METRICS")) == "0" {
		return true
	}
	return false
}

func sanitizeKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s) && b.Len() < 48; i++ {
		ch := s[i]
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' || ch == '-' {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

// sanitizeAttrValue enforces a strict non-PII, low-cardinality ASCII allowlist contract:
// only `[a-zA-Z0-9_.:-]` values up to 48 bytes are accepted; anything containing spaces,
// paths, emails, phone numbers, control/ANSI/NUL/bidi bytes, or non-ASCII text is dropped.
func sanitizeAttrValue(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 48 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		ok := (ch >= 'a' && ch <= 'z') ||
			(ch >= 'A' && ch <= 'Z') ||
			(ch >= '0' && ch <= '9') ||
			ch == '_' || ch == '.' || ch == ':' || ch == '-'
		if !ok {
			return ""
		}
	}
	return s
}

func buildAttrs(kvs []KV) map[string]string {
	if len(kvs) == 0 {
		return nil
	}
	var out map[string]string
	for _, kv := range kvs {
		k := sanitizeKey(kv.Key)
		v := sanitizeAttrValue(kv.Val)
		if k == "" || v == "" {
			continue
		}
		if out == nil {
			out = make(map[string]string, len(kvs))
		}
		out[k] = v
	}
	return out
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

func boolPtr(b bool) *bool {
	return &b
}

// Span measures a single timed operation with optional sub-phase durations and enum attributes.
// Span is not goroutine-safe; mutate and End it from the owning goroutine.
type Span struct {
	vaultDir string
	name     string
	started  time.Time
	attrs    map[string]string
	sub      map[string]float64
	ended    bool
}

// Begin starts a new timed Span for name under vaultDir.
func Begin(vaultDir, name string, attrs ...KV) *Span {
	return &Span{
		vaultDir: strings.TrimSpace(vaultDir),
		name:     sanitizeKey(name),
		started:  time.Now(),
		attrs:    buildAttrs(attrs),
	}
}

// Start is a concise defer-friendly helper: `defer metrics.Start(vaultDir, "cli.status")(nil)`.
func Start(vaultDir, name string, attrs ...KV) func(error) {
	sp := Begin(vaultDir, name, attrs...)
	return sp.End
}

// Attr attaches or updates a sanitized low-cardinality attribute on the span.
func (s *Span) Attr(key, val string) {
	if s == nil || s.ended {
		return
	}
	k := sanitizeKey(key)
	v := sanitizeAttrValue(val)
	if k == "" || v == "" {
		return
	}
	if s.attrs == nil {
		s.attrs = make(map[string]string, 4)
	}
	s.attrs[k] = v
}

// Mark attaches a named sub-phase duration (milliseconds) to the parent span record.
func (s *Span) Mark(phase string, ms float64) {
	if s == nil || s.ended || ms < 0 {
		return
	}
	k := sanitizeKey(phase)
	if k == "" {
		return
	}
	if s.sub == nil {
		s.sub = make(map[string]float64, 4)
	}
	s.sub[k] = round2(ms)
}

// MarkSince records the elapsed milliseconds since t0 under phase.
func (s *Span) MarkSince(phase string, t0 time.Time) float64 {
	ms := float64(time.Since(t0).Microseconds()) / 1000.0
	s.Mark(phase, ms)
	return ms
}

// End finalizes the span and buffers one atomic timer Record. Safe to call multiple times (no-op after first).
func (s *Span) End(err error) {
	if s == nil || s.ended {
		return
	}
	s.ended = true
	if s.vaultDir == "" || s.name == "" || IsDisabled() {
		return
	}
	ms := float64(time.Since(s.started).Microseconds()) / 1000.0
	if ms < 0 {
		ms = 0
	}
	emitRecord(s.vaultDir, Record{
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Kind:      KindTimer,
		Name:      s.name,
		Value:     round2(ms),
		Unit:      "ms",
		OK:        boolPtr(err == nil),
		Attrs:     s.attrs,
		Sub:       s.sub,
	})
}

// Observe records a pre-measured duration (milliseconds) as a timer Record.
func Observe(vaultDir, name string, ms float64, ok bool, attrs ...KV) {
	if strings.TrimSpace(vaultDir) == "" || IsDisabled() {
		return
	}
	n := sanitizeKey(name)
	if n == "" {
		return
	}
	if ms < 0 {
		ms = 0
	}
	emitRecord(strings.TrimSpace(vaultDir), Record{
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Kind:      KindTimer,
		Name:      n,
		Value:     round2(ms),
		Unit:      "ms",
		OK:        boolPtr(ok),
		Attrs:     buildAttrs(attrs),
	})
}

// Count records a delta counter increment (e.g. cache hits/misses, hook decisions, spawn outcomes).
func Count(vaultDir, name string, delta float64, attrs ...KV) {
	if strings.TrimSpace(vaultDir) == "" || IsDisabled() {
		return
	}
	n := sanitizeKey(name)
	if n == "" {
		return
	}
	emitRecord(strings.TrimSpace(vaultDir), Record{
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Kind:      KindCounter,
		Name:      n,
		Value:     round2(delta),
		Unit:      "count",
		Attrs:     buildAttrs(attrs),
	})
}

// Gauge records a point-in-time numeric reading (e.g. index bytes, queue depth, worktree count).
func Gauge(vaultDir, name string, val float64, unit string, attrs ...KV) {
	if strings.TrimSpace(vaultDir) == "" || IsDisabled() {
		return
	}
	n := sanitizeKey(name)
	if n == "" {
		return
	}
	u := sanitizeKey(unit)
	emitRecord(strings.TrimSpace(vaultDir), Record{
		Timestamp: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Kind:      KindGauge,
		Name:      n,
		Value:     round2(val),
		Unit:      u,
		Attrs:     buildAttrs(attrs),
	})
}
