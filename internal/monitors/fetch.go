package monitors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

var (
	reScriptTag  = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script>`)
	reStyleTag   = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style>`)
	reHTMLComm   = regexp.MustCompile(`(?s)<!--.*?-->`)
	reStripTag   = regexp.MustCompile(`(?s)<[^>]+>`)
	reMultiSpace = regexp.MustCompile(`\s+`)
)

func sanitizeField(s string, maxRunes int) string {
	return outbox.SanitizeAntiCue(strings.TrimSpace(s), maxRunes)
}

func fetchURLBody(ctx context.Context, client *http.Client, rawURL string, allowTestLoopback bool) ([]byte, error) {
	if _, err := ValidatePublicHTTPSURL(rawURL, allowTestLoopback); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "agy-hq-monitor/1.0")
	req.Header.Set("Accept", "application/json, text/calendar, text/plain, text/html;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, rawURL)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxBodyBytes))
}

// evalJSONPointer evaluates an RFC 6901 JSON Pointer (e.g. "/status/indicator" or "/components/0/status").
func evalJSONPointer(doc interface{}, pointer string) (interface{}, bool) {
	p := strings.TrimSpace(pointer)
	if p == "" {
		return nil, false
	}
	if p == "/" {
		return doc, true
	}
	p = strings.TrimPrefix(p, "/")
	cur := doc
	for _, rawTok := range strings.Split(p, "/") {
		tok := strings.ReplaceAll(strings.ReplaceAll(rawTok, "~1", "/"), "~0", "~")
		switch typed := cur.(type) {
		case map[string]interface{}:
			next, ok := typed[tok]
			if !ok {
				return nil, false
			}
			cur = next
		case []interface{}:
			idx, err := strconv.Atoi(tok)
			if err != nil || idx < 0 || idx >= len(typed) {
				return nil, false
			}
			cur = typed[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

func jsonValToString(v interface{}) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
}

func parseOptionalInt(raw string) *int {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if v, err := strconv.Atoi(s); err == nil {
		return &v
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		v := int(f)
		return &v
	}
	return nil
}

// FetchHTTPJSON fetches a JSON endpoint and maps normalized Snapshot fields via RFC 6901 pointers.
func FetchHTTPJSON(ctx context.Context, client *http.Client, src SourceSpec, allowTestLoopback bool, now time.Time) (Snapshot, error) {
	body, err := fetchURLBody(ctx, client, src.URL, allowTestLoopback)
	if err != nil {
		return Snapshot{}, err
	}
	var doc interface{}
	if err := json.Unmarshal(body, &doc); err != nil {
		return Snapshot{}, fmt.Errorf("monitors: invalid JSON from %s: %w", src.ID, err)
	}
	getStr := func(ptr string, maxRunes int) string {
		if strings.TrimSpace(ptr) == "" {
			return ""
		}
		val, ok := evalJSONPointer(doc, ptr)
		if !ok {
			return ""
		}
		return sanitizeField(jsonValToString(val), maxRunes)
	}

	status := getStr(src.StatusPointer, 80)
	if status == "" {
		// Sensible defaults for common JSON status shapes (e.g. statuspage.io /api/v2/summary.json).
		for _, fallback := range []string{"/status/indicator", "/status", "/state"} {
			if s := getStr(fallback, 80); s != "" {
				status = s
				break
			}
		}
	}
	eta := getStr(src.ETAPointer, 64)
	if eta == "" {
		eta = getStr("/eta", 64)
	}
	delayRaw := getStr(src.DelayPointer, 16)
	if delayRaw == "" {
		delayRaw = getStr("/delay_minutes", 16)
	}
	loc := getStr(src.LocationPointer, 80)
	if loc == "" {
		for _, fallback := range []string{"/location", "/platform", "/gate"} {
			if l := getStr(fallback, 80); l != "" {
				loc = l
				break
			}
		}
	}
	summary := getStr(src.SummaryPointer, 240)
	if summary == "" {
		for _, fallback := range []string{"/status/description", "/summary", "/message"} {
			if sm := getStr(fallback, 240); sm != "" {
				summary = sm
				break
			}
		}
	}
	updatedAt := getStr(src.UpdatedPointer, 64)
	if updatedAt == "" {
		for _, fallback := range []string{"/page/updated_at", "/source_updated_at", "/updated_at", "/lastUpdatedAt"} {
			if u := getStr(fallback, 64); u != "" {
				updatedAt = u
				break
			}
		}
	}
	var fields map[string]string
	if len(src.FieldPointers) > 0 {
		fields = make(map[string]string, len(src.FieldPointers))
		for k, ptr := range src.FieldPointers {
			if v := getStr(ptr, 120); v != "" {
				fields[k] = v
			}
		}
	}
	return Snapshot{
		Status:          strings.ToLower(strings.TrimSpace(status)),
		ETA:             eta,
		DelayMinutes:    parseOptionalInt(delayRaw),
		Location:        loc,
		Summary:         summary,
		Fields:          fields,
		SourceID:        src.ID,
		SourceUpdatedAt: updatedAt,
		FetchedAt:       now.UTC().Format(time.RFC3339),
	}, nil
}

func stripHTMLToText(raw []byte) string {
	s := string(raw)
	s = reScriptTag.ReplaceAllString(s, " ")
	s = reStyleTag.ReplaceAllString(s, " ")
	s = reHTMLComm.ReplaceAllString(s, " ")
	s = reStripTag.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = reMultiSpace.ReplaceAllString(s, " ")
	return strings.TrimSpace(s)
}

func regexCapture(text, pattern string, maxRunes int) (string, error) {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" {
		return "", nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", fmt.Errorf("invalid regex %q: %w", pattern, err)
	}
	m := re.FindStringSubmatch(text)
	if len(m) == 0 {
		return "", nil
	}
	raw := m[0]
	if len(m) >= 2 && strings.TrimSpace(m[1]) != "" {
		raw = m[1]
	}
	return sanitizeField(raw, maxRunes), nil
}

// FetchHTTPText fetches a bounded HTML/plain-text page and extracts fields via linear-time RE2 regexes (RFC-0031 Q4).
func FetchHTTPText(ctx context.Context, client *http.Client, src SourceSpec, allowTestLoopback bool, now time.Time) (Snapshot, error) {
	body, err := fetchURLBody(ctx, client, src.URL, allowTestLoopback)
	if err != nil {
		return Snapshot{}, err
	}
	plain := stripHTMLToText(body)
	status, err := regexCapture(plain, src.StatusRegex, 80)
	if err != nil {
		return Snapshot{}, err
	}
	eta, err := regexCapture(plain, src.ETARegex, 64)
	if err != nil {
		return Snapshot{}, err
	}
	delayRaw, err := regexCapture(plain, src.DelayRegex, 16)
	if err != nil {
		return Snapshot{}, err
	}
	loc, err := regexCapture(plain, src.LocationRegex, 80)
	if err != nil {
		return Snapshot{}, err
	}
	summary, err := regexCapture(plain, src.SummaryRegex, 240)
	if err != nil {
		return Snapshot{}, err
	}
	updatedAt, err := regexCapture(plain, src.UpdatedRegex, 64)
	if err != nil {
		return Snapshot{}, err
	}
	return Snapshot{
		Status:          strings.ToLower(strings.TrimSpace(status)),
		ETA:             eta,
		DelayMinutes:    parseOptionalInt(delayRaw),
		Location:        loc,
		Summary:         summary,
		SourceID:        src.ID,
		SourceUpdatedAt: updatedAt,
		FetchedAt:       now.UTC().Format(time.RFC3339),
	}, nil
}

type icsEvent struct {
	Summary      string
	DTStart      string
	DTEnd        string
	Location     string
	Status       string
	LastModified string
}

func unfoldICSLines(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1] += line[1:]
			continue
		}
		out = append(out, line)
	}
	return out
}

func parseICSTimestamp(raw string) string {
	s := strings.TrimSpace(raw)
	for _, layout := range []string{"20060102T150405Z", "20060102T150405", "20060102"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return s
}

// FetchICSFeed fetches a read-only RFC 5545 .ics calendar feed and extracts the matching VEVENT snapshot.
func FetchICSFeed(ctx context.Context, client *http.Client, src SourceSpec, allowTestLoopback bool, now time.Time) (Snapshot, error) {
	body, err := fetchURLBody(ctx, client, src.URL, allowTestLoopback)
	if err != nil {
		return Snapshot{}, err
	}
	lines := unfoldICSLines(string(body))
	var events []icsEvent
	var cur *icsEvent
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		switch {
		case strings.EqualFold(trim, "BEGIN:VEVENT"):
			cur = &icsEvent{}
		case strings.EqualFold(trim, "END:VEVENT"):
			if cur != nil {
				events = append(events, *cur)
				cur = nil
			}
		case cur != nil:
			keyPart, val, ok := strings.Cut(trim, ":")
			if !ok {
				continue
			}
			keyBase, _, _ := strings.Cut(strings.ToUpper(keyPart), ";")
			switch keyBase {
			case "SUMMARY":
				cur.Summary = val
			case "DTSTART":
				cur.DTStart = parseICSTimestamp(val)
			case "DTEND":
				cur.DTEnd = parseICSTimestamp(val)
			case "LOCATION":
				cur.Location = val
			case "STATUS":
				cur.Status = val
			case "LAST-MODIFIED":
				cur.LastModified = parseICSTimestamp(val)
			}
		}
	}
	if len(events) == 0 {
		return Snapshot{}, fmt.Errorf("monitors: no VEVENT entries found in ICS feed %s", src.ID)
	}
	matchSub := strings.ToLower(strings.TrimSpace(src.EventMatch))
	chosen := events[0]
	if matchSub != "" {
		found := false
		for _, ev := range events {
			if strings.Contains(strings.ToLower(ev.Summary+" "+ev.Location), matchSub) {
				chosen = ev
				found = true
				break
			}
		}
		if !found {
			return Snapshot{}, fmt.Errorf("monitors: no VEVENT matching %q in ICS feed %s", src.EventMatch, src.ID)
		}
	}
	status := strings.ToLower(strings.TrimSpace(chosen.Status))
	if status == "" {
		status = "confirmed"
	}
	return Snapshot{
		Status:          sanitizeField(status, 64),
		ETA:             sanitizeField(chosen.DTStart, 64),
		Location:        sanitizeField(chosen.Location, 120),
		Summary:         sanitizeField(chosen.Summary, 240),
		SourceID:        src.ID,
		SourceUpdatedAt: sanitizeField(chosen.LastModified, 64),
		FetchedAt:       now.UTC().Format(time.RFC3339),
	}, nil
}

// FetchPackProvider executes a SHA-256-pinned companion pack monitor provider speaking `hq-monitor-provider/v1`.
func FetchPackProvider(ctx context.Context, vaultDir string, src SourceSpec, now time.Time) (Snapshot, error) {
	fqid := strings.TrimSpace(src.Provider)
	if fqid == "" {
		return Snapshot{}, fmt.Errorf("monitors: pack_provider requires source.provider (<pack>/<id>)")
	}
	var matched *extension.ActiveMonitorProvider
	for _, mp := range extension.ListActiveMonitorProviders(vaultDir) {
		if mp.FQID == fqid {
			cp := mp
			matched = &cp
			break
		}
	}
	if matched == nil {
		return Snapshot{}, fmt.Errorf("monitors: pack monitor provider %q is not active or not trusted in private/trust.json", fqid)
	}
	if len(matched.Spec.Command) == 0 || extension.IsBlockedComponentCommand0(matched.Spec.Command[0]) {
		return Snapshot{}, fmt.Errorf("monitors: pack monitor provider %q has forbidden command[0]", fqid)
	}
	verifiedBin, err := extension.VerifyTrustedBinary(vaultDir, "pack:"+matched.PackID, matched.Spec.Command[0])
	if err != nil {
		return Snapshot{}, fmt.Errorf("monitors: provider %q trust verification failed: %w", fqid, err)
	}
	timeout := DefaultHTTPTimeout
	if matched.Spec.TimeoutMs > 0 {
		timeout = time.Duration(matched.Spec.TimeoutMs) * time.Millisecond
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	reqPayload := map[string]interface{}{
		"protocol":   MonitorProviderProtocol,
		"verb":       "fetch",
		"params":     src.Params,
		"timeout_ms": int(timeout / time.Millisecond),
	}
	reqBytes, err := json.Marshal(reqPayload)
	if err != nil {
		return Snapshot{}, err
	}

	cmd := exec.CommandContext(runCtx, verifiedBin, matched.Spec.Command[1:]...)
	cmd.Dir = matched.PackPath
	cmd.Env = buildScrubbedProviderEnv(matched.Spec.EnvAllow)
	cmd.Stdin = bytes.NewReader(append(reqBytes, '\n'))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return Snapshot{}, fmt.Errorf("monitors: provider %q failed: %v (%s)", fqid, err, sanitizeField(stderr.String(), 160))
	}

	var resp struct {
		OK        bool      `json:"ok"`
		Snapshot  *Snapshot `json:"snapshot"`
		ErrorCode string    `json:"error_code"`
		Message   string    `json:"message"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &resp); err != nil {
		return Snapshot{}, fmt.Errorf("monitors: provider %q invalid JSON response: %w", fqid, err)
	}
	if !resp.OK || resp.Snapshot == nil {
		return Snapshot{}, fmt.Errorf("monitors: provider %q returned error (%s): %s", fqid, resp.ErrorCode, sanitizeField(resp.Message, 160))
	}
	snap := *resp.Snapshot
	snap.Status = strings.ToLower(sanitizeField(snap.Status, 80))
	snap.ETA = sanitizeField(snap.ETA, 64)
	snap.Location = sanitizeField(snap.Location, 120)
	snap.Summary = sanitizeField(snap.Summary, 240)
	snap.SourceUpdatedAt = sanitizeField(snap.SourceUpdatedAt, 64)
	if snap.SourceID == "" {
		snap.SourceID = src.ID
	}
	if snap.FetchedAt == "" {
		snap.FetchedAt = now.UTC().Format(time.RFC3339)
	}
	return snap, nil
}

func buildScrubbedProviderEnv(envAllow []string) []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "TZ": true,
	}
	for _, k := range envAllow {
		if trimmed := strings.TrimSpace(k); trimmed != "" {
			allow[trimmed] = true
		}
	}
	var out []string
	for _, kv := range os.Environ() {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || strings.HasPrefix(k, "ANTIGRAVITY_") || strings.HasPrefix(k, "HQ_") {
			continue
		}
		if allow[k] {
			out = append(out, kv)
		}
	}
	return out
}

// ParseSourceTimestamp parses RFC3339 or HH:MM timestamps (anchored to `now`'s UTC date when HH:MM).
func ParseSourceTimestamp(raw string, now time.Time) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	if t, err := time.Parse("2006-01-02T15:04", s); err == nil {
		return t, true
	}
	// Support HH:MM clock stamps (e.g. "19:44" vs "19:30" live boards) anchored to now's date.
	if len(s) == 5 && s[2] == ':' {
		h, err1 := strconv.Atoi(s[:2])
		m, err2 := strconv.Atoi(s[3:])
		if err1 == nil && err2 == nil && h >= 0 && h <= 23 && m >= 0 && m <= 59 {
			base := now.UTC()
			return time.Date(base.Year(), base.Month(), base.Day(), h, m, 0, 0, time.UTC), true
		}
	}
	return time.Time{}, false
}

// ResolveMultiSourceFreshness merges 1..N live source snapshots using RFC-0031 §4.4 `freshness_wins`:
// When sources conflict on (Status, ETA, Location), the snapshot with the strictly fresher SourceUpdatedAt wins
// (e.g. intermediate station 19:44 supersedes stale destination board 19:30), annotating SupersededNote.
func ResolveMultiSourceFreshness(snaps []Snapshot, now time.Time) (Snapshot, error) {
	if len(snaps) == 0 {
		return Snapshot{}, fmt.Errorf("monitors: no source snapshots available")
	}
	if len(snaps) == 1 {
		return snaps[0], nil
	}
	winner := snaps[0]
	winnerTS, winnerHasTS := ParseSourceTimestamp(winner.SourceUpdatedAt, now)

	conflicts := false
	for i := 1; i < len(snaps); i++ {
		s := snaps[i]
		if !strings.EqualFold(s.Status, winner.Status) || s.ETA != winner.ETA || !strings.EqualFold(s.Location, winner.Location) {
			conflicts = true
		}
		ts, hasTS := ParseSourceTimestamp(s.SourceUpdatedAt, now)
		if hasTS && (!winnerHasTS || ts.After(winnerTS)) {
			winner = s
			winnerTS = ts
			winnerHasTS = true
		}
	}
	if conflicts {
		var superseded []string
		for _, s := range snaps {
			if s.SourceID == winner.SourceID {
				continue
			}
			stamp := s.SourceUpdatedAt
			if stamp == "" {
				stamp = "unstamped"
			}
			superseded = append(superseded, fmt.Sprintf("%s (%s)", s.SourceID, stamp))
		}
		winStamp := winner.SourceUpdatedAt
		if winStamp == "" {
			winStamp = winner.FetchedAt
		}
		if len(superseded) > 0 {
			winner.SupersededNote = fmt.Sprintf("Verified %s via %s; supersedes %s", winStamp, winner.SourceID, strings.Join(superseded, ", "))
		}
	}
	return winner, nil
}

// FetchMonitorLive fetches all configured sources for a Monitor concurrently and resolves multi-source freshness.
func FetchMonitorLive(ctx context.Context, vaultDir string, mon Monitor, allowTestLoopback bool, now time.Time) (Snapshot, error) {
	if len(mon.Sources) == 0 {
		return Snapshot{}, fmt.Errorf("monitor %q has no sources", mon.ID)
	}
	client := NewSafeHTTPClient(DefaultHTTPTimeout, allowTestLoopback)
	type fetchOut struct {
		idx  int
		snap Snapshot
		err  error
	}
	ch := make(chan fetchOut, len(mon.Sources))
	var wg sync.WaitGroup
	for i, src := range mon.Sources {
		wg.Add(1)
		go func(idx int, s SourceSpec) {
			defer wg.Done()
			if s.ID == "" {
				s.ID = fmt.Sprintf("source-%d", idx+1)
			}
			var snap Snapshot
			var err error
			switch mon.Kind {
			case KindHTTPJSON:
				snap, err = FetchHTTPJSON(ctx, client, s, allowTestLoopback, now)
			case KindHTTPText:
				snap, err = FetchHTTPText(ctx, client, s, allowTestLoopback, now)
			case KindICSFeed:
				snap, err = FetchICSFeed(ctx, client, s, allowTestLoopback, now)
			case KindPackProvider:
				snap, err = FetchPackProvider(ctx, vaultDir, s, now)
			default:
				err = fmt.Errorf("unsupported monitor kind %q", mon.Kind)
			}
			ch <- fetchOut{idx: idx, snap: snap, err: err}
		}(i, src)
	}
	wg.Wait()
	close(ch)

	ordered := make([]*Snapshot, len(mon.Sources))
	var errs []string
	for res := range ch {
		if res.err != nil {
			errs = append(errs, res.err.Error())
			continue
		}
		cp := res.snap
		ordered[res.idx] = &cp
	}
	var valid []Snapshot
	for _, p := range ordered {
		if p != nil {
			valid = append(valid, *p)
		}
	}
	if len(valid) == 0 {
		return Snapshot{}, fmt.Errorf("all sources failed: %s", strings.Join(errs, "; "))
	}
	snap, err := ResolveMultiSourceFreshness(valid, now)
	if err != nil {
		return Snapshot{}, err
	}
	if len(errs) > 0 && snap.SupersededNote == "" {
		snap.SupersededNote = fmt.Sprintf("Partial source warning (%d/%d sources succeeded)", len(valid), len(mon.Sources))
	}
	return snap, nil
}

// Keep filepath imported cleanly if needed in pack validation.
var _ = filepath.Clean
