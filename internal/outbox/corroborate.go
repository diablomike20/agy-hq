package outbox

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	VerifyModeMonitorRefetch       = "monitor_refetch"
	VerifyModeConnectorCorroborate = "connector_corroborate"
	DefaultCorroborationHoldWindow = 3 * time.Minute
	DefaultCorroborationTimeout    = 5 * time.Second
	LateReconciliationWindow       = 2 * time.Hour
	MaxCorroborationSearchItems    = 10
)

// DefaultResolutionCues indicate that a prior failure alert (payment, billing, CI, delivery)
// has been superseded by a settled/recovered follow-up message.
var DefaultResolutionCues = []string{
	"receipt",
	"paid",
	"payment received",
	"payment succeeded",
	"succeeded",
	"settled",
	"confirmed",
	"passed",
	"build passed",
	"recovered",
	"resolved",
	"restored",
}

// CorroborationSpec configures 0-token Phase B pre-dispatch verification on an OutboxItem (RFC-0031 §5).
type CorroborationSpec struct {
	Mode           string   `json:"mode"`                     // "monitor_refetch" | "connector_corroborate"
	MonitorID      string   `json:"monitorId,omitempty"`      // Target Monitor ID for monitor_refetch
	Connector      string   `json:"connector,omitempty"`      // Source connector ID (e.g. "gmail")
	Account        string   `json:"account,omitempty"`        // Source account alias (e.g. "primary")
	SenderDomain   string   `json:"senderDomain,omitempty"`   // Optional merchant/sender domain or token
	EntityTokens   []string `json:"entityTokens,omitempty"`   // Key tokens (e.g. merchant, amount "12.53", "pr-42")
	AfterTimestamp string   `json:"afterTimestamp,omitempty"` // RFC3339 timestamp of the original alert event
	HoldWindow     string   `json:"holdWindow,omitempty"`     // Duration string (e.g. "3m"); evaluated independent of coalesce_window
	ResolutionCues []string `json:"resolutionCues,omitempty"` // Positive resolution cues
	Disabled       bool     `json:"disabled,omitempty"`       // Explicit opt-out (--no-corroborate)
}

// VerificationVerdict decides whether a pending interrupt should deliver or downgrade.
type VerificationVerdict string

const (
	VerifyDeliver   VerificationVerdict = "deliver"
	VerifyDowngrade VerificationVerdict = "downgrade"
)

// VerificationResult is returned by RegisteredInterruptVerifier during Phase B (unlocked).
type VerificationResult struct {
	Verdict           VerificationVerdict
	DowngradeTier     string
	DowngradedBy      string
	UpdatedTitle      string
	UpdatedSummary    string
	ProvenanceNote    string
	ResolutionRef     string
	DeliveredSnapshot []byte // Passed to RegisteredPostDeliveryHook on successful delivery
}

// CorroborationSearchCandidate is a normalized message header returned by a connector search.
type CorroborationSearchCandidate struct {
	ItemID    string
	ThreadKey string
	Sender    string
	Subject   string
	Timestamp time.Time
}

// RegisteredMonitorReverifier is wired by internal/monitors.init() for Mode A live re-verification.
var RegisteredMonitorReverifier func(ctx context.Context, vaultDir string, item OutboxItem, now time.Time) VerificationResult

// RegisteredMonitorBaselineCommitter is wired by internal/monitors.init() to advance Monitor.Baseline ONLY after delivery succeeds.
var RegisteredMonitorBaselineCommitter func(vaultDir string, monitorID string, deliveredSnapshot []byte, now time.Time) error

// RegisteredConnectorCorroborationSearcher is wired by internal/watcher or cmd/hq for Mode B 0-token connector corroboration.
var RegisteredConnectorCorroborationSearcher func(ctx context.Context, vaultDir, connID, account, query string, maxItems int) ([]CorroborationSearchCandidate, error)

var (
	reFailureAlertCue = regexp.MustCompile(`(?i)\b(payment\s+failed|unfinished\s+payment|card\s+declined|charge\s+declined|billing\s+failed|invoice\s+failed|build\s+failed|ci\s+failed|pipeline\s+failed|check\s+failed|delivery\s+failed|undeliverable|action\s+required)\b`)
	reAmountToken     = regexp.MustCompile(`(?i)(?:\$|usd\s*|gbp\s*|eur\s*|£|€)(\d+(?:\.\d{2})?)`)
	reDomainInText    = regexp.MustCompile(`(?i)@([a-z0-9.-]+\.[a-z]{2,})`)
	reKnownBrands     = []string{"uber", "lyft", "stripe", "apple", "github", "gitlab", "vercel", "netlify", "aws", "gcp", "cloudflare", "paypal", "amex", "chase", "mercury", "airbnb", "lner", "united", "delta", "amtrak"}
)

// InferCorroborationSpec deterministically populates Mode B CorroborationSpec for failure/payment/CI
// interrupts originating from inbox-triage / connectors when not explicitly disabled (RFC-0031 Q5).
func InferCorroborationSpec(item OutboxItem, now time.Time) *CorroborationSpec {
	if item.Corroboration != nil && item.Corroboration.Disabled {
		return nil
	}
	if item.Corroboration != nil && strings.TrimSpace(item.Corroboration.Mode) != "" {
		cp := *item.Corroboration
		if cp.Mode == VerifyModeConnectorCorroborate {
			if cp.Connector == "" {
				cp.Connector = strings.TrimSpace(item.Connector)
			}
			if cp.Account == "" {
				cp.Account = strings.TrimSpace(item.Account)
			}
			if cp.AfterTimestamp == "" {
				cp.AfterTimestamp = now.UTC().Format(time.RFC3339)
			}
			if len(cp.ResolutionCues) == 0 {
				cp.ResolutionCues = append([]string(nil), DefaultResolutionCues...)
			}
		}
		return &cp
	}
	if item.Tier != TierInterrupt {
		return nil
	}
	connID := strings.TrimSpace(item.Connector)
	if connID == "" {
		return nil
	}
	combined := item.Title + " " + item.Summary + " " + item.IncidentKey
	toks, _ := extractTitleTokensAndIDs(item.Title)
	isFailure := titlePolarity(toks) < 0 || reFailureAlertCue.MatchString(combined)
	if !isFailure {
		return nil
	}

	spec := &CorroborationSpec{
		Mode:           VerifyModeConnectorCorroborate,
		Connector:      connID,
		Account:        strings.TrimSpace(item.Account),
		AfterTimestamp: now.UTC().Format(time.RFC3339),
		HoldWindow:     DefaultCorroborationHoldWindow.String(),
		ResolutionCues: append([]string(nil), DefaultResolutionCues...),
	}
	if m := reDomainInText.FindStringSubmatch(combined); len(m) == 2 {
		spec.SenderDomain = strings.ToLower(strings.TrimSpace(m[1]))
	}
	seen := make(map[string]bool)
	addTok := func(t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		if t != "" && !seen[t] {
			seen[t] = true
			spec.EntityTokens = append(spec.EntityTokens, t)
		}
	}
	if m := reAmountToken.FindStringSubmatch(combined); len(m) == 2 {
		addTok(m[1])
	}
	// Always include the first substantive title token (merchant/repo/service name, e.g. "rideshare", "uber", "ci").
	for _, raw := range strings.Fields(reNonTokenChar.ReplaceAllString(strings.ToLower(item.Title), " ")) {
		if len(raw) >= 4 && !titleStopwords[raw] && raw != "payment" && raw != "failed" && raw != "action" && raw != "required" && raw != "alert" && raw != "notice" && raw != "apple" && raw != "google" {
			addTok(raw)
			break
		}
	}
	lowerCombined := strings.ToLower(combined)
	for _, b := range reKnownBrands {
		if b == "apple" && strings.Contains(lowerCombined, "apple pay") {
			continue
		}
		if strings.Contains(lowerCombined, b) {
			addTok(b)
		}
	}
	return spec
}

// ComputeCorroborationHoldUntil returns an RFC3339 dispatch hold timestamp when a Mode B
// failure alert is fresher than its HoldWindow (independent of legacy coalesce_window=0s).
// Already-stale alerts (older than HoldWindow) return "" so they corroborate & dispatch immediately.
func ComputeCorroborationHoldUntil(spec *CorroborationSpec, now time.Time) string {
	if spec == nil || spec.Disabled || spec.Mode != VerifyModeConnectorCorroborate {
		return ""
	}
	holdDur := DefaultCorroborationHoldWindow
	if strings.TrimSpace(spec.HoldWindow) != "" {
		if d, err := time.ParseDuration(strings.TrimSpace(spec.HoldWindow)); err == nil && d >= 0 {
			holdDur = d
		}
	}
	if holdDur <= 0 {
		return ""
	}
	afterAt := now
	if strings.TrimSpace(spec.AfterTimestamp) != "" {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(spec.AfterTimestamp)); err == nil {
			afterAt = t
		}
	}
	releaseAt := afterAt.Add(holdDur)
	if !now.Before(releaseAt) {
		return ""
	}
	return releaseAt.UTC().Format(time.RFC3339)
}

// EvaluateCorroborationCandidates deterministically checks whether any follow-up candidate
// resolves the original failure alert without a newer failure superseding it.
func EvaluateCorroborationCandidates(spec CorroborationSpec, candidates []CorroborationSearchCandidate, origThreadKey string) (resolved bool, ref string, detail string) {
	afterAt, _ := time.Parse(time.RFC3339, strings.TrimSpace(spec.AfterTimestamp))
	cues := spec.ResolutionCues
	if len(cues) == 0 {
		cues = DefaultResolutionCues
	}
	domain := strings.ToLower(strings.TrimSpace(spec.SenderDomain))

	var numericTokens []string
	var textTokens []string
	for _, tok := range spec.EntityTokens {
		t := strings.ToLower(strings.TrimSpace(tok))
		if t == "" {
			continue
		}
		hasDigit := false
		for _, r := range t {
			if r >= '0' && r <= '9' {
				hasDigit = true
				break
			}
		}
		if hasDigit {
			numericTokens = append(numericTokens, t)
		} else {
			textTokens = append(textTokens, t)
		}
	}

	var bestRes *CorroborationSearchCandidate
	var latestFail time.Time

	for i := range candidates {
		c := candidates[i]
		if origThreadKey != "" && c.ThreadKey == origThreadKey && !afterAt.IsZero() && !c.Timestamp.After(afterAt) {
			continue
		}
		if !afterAt.IsZero() && !c.Timestamp.IsZero() && !c.Timestamp.After(afterAt) {
			continue
		}
		senderLower := strings.ToLower(c.Sender)
		subjLower := strings.ToLower(c.Subject)
		haystack := senderLower + " " + subjLower

		if domain != "" && !strings.Contains(senderLower, domain) && !strings.Contains(subjLower, domain) {
			continue
		}
		if len(textTokens) > 0 {
			matchedText := false
			for _, tt := range textTokens {
				if strings.Contains(haystack, tt) {
					matchedText = true
					break
				}
			}
			if !matchedText {
				continue
			}
		}

		// Track if a newer failure arrived after a resolution.
		if reFailureAlertCue.MatchString(subjLower) {
			if c.Timestamp.After(latestFail) {
				latestFail = c.Timestamp
			}
			continue
		}

		matchedCue := ""
		for _, cue := range cues {
			if cue != "" && strings.Contains(subjLower, strings.ToLower(cue)) {
				matchedCue = cue
				break
			}
		}
		if matchedCue == "" {
			continue
		}

		// If the original failure carried a numeric amount/ID and the candidate also mentions an amount/ID,
		// ensure they agree (preventing an unrelated receipt from cancelling a different charge).
		if len(numericTokens) > 0 {
			if m := reAmountToken.FindStringSubmatch(c.Subject); len(m) == 2 {
				candAmt := strings.ToLower(strings.TrimSpace(m[1]))
				amtMatched := false
				for _, nt := range numericTokens {
					if nt == candAmt {
						amtMatched = true
						break
					}
				}
				if !amtMatched {
					continue
				}
			}
		}

		if bestRes == nil || c.Timestamp.After(bestRes.Timestamp) {
			cp := c
			bestRes = &cp
		}
	}

	if bestRes == nil {
		return false, "", ""
	}
	if !latestFail.IsZero() && !bestRes.Timestamp.IsZero() && latestFail.After(bestRes.Timestamp) {
		return false, "", ""
	}
	refID := strings.TrimSpace(bestRes.ThreadKey)
	if refID == "" {
		refID = strings.TrimSpace(bestRes.ItemID)
	}
	return true, refID, fmt.Sprintf("resolved by follow-up %q (%s)", SanitizeAntiCue(bestRes.Subject, 80), bestRes.Timestamp.UTC().Format("15:04Z"))
}

// VerifyPendingInterrupt executes Phase B (unlocked) 0-token verification right before delivering an interrupt.
func VerifyPendingInterrupt(ctx context.Context, vaultDir string, cfg AttentionConfig, item OutboxItem, now time.Time) VerificationResult {
	if item.Corroboration == nil || item.Corroboration.Disabled {
		return VerificationResult{Verdict: VerifyDeliver}
	}
	spec := *item.Corroboration
	switch spec.Mode {
	case VerifyModeMonitorRefetch:
		if RegisteredMonitorReverifier == nil {
			return VerificationResult{Verdict: VerifyDeliver}
		}
		vCtx, cancel := context.WithTimeout(ctx, DefaultCorroborationTimeout)
		defer cancel()
		return RegisteredMonitorReverifier(vCtx, vaultDir, item, now)

	case VerifyModeConnectorCorroborate:
		if RegisteredConnectorCorroborationSearcher == nil || strings.TrimSpace(spec.Connector) == "" {
			return VerificationResult{Verdict: VerifyDeliver}
		}
		query := buildCorroborationSearchQuery(spec)
		if query == "" {
			return VerificationResult{Verdict: VerifyDeliver}
		}
		vCtx, cancel := context.WithTimeout(ctx, DefaultCorroborationTimeout)
		defer cancel()
		cands, err := RegisteredConnectorCorroborationSearcher(vCtx, vaultDir, spec.Connector, spec.Account, query, MaxCorroborationSearchItems)
		if err != nil {
			return VerificationResult{
				Verdict:        VerifyDeliver,
				ProvenanceNote: "Corroboration skipped (connector unavailable)",
			}
		}
		if ok, ref, detail := EvaluateCorroborationCandidates(spec, cands, item.ThreadKey); ok {
			downTier := TierSilentLedger
			if strings.EqualFold(strings.TrimSpace(cfg.CorroborationResolvedTier), TierBriefRollup) {
				downTier = TierBriefRollup
			}
			return VerificationResult{
				Verdict:        VerifyDowngrade,
				DowngradeTier:  downTier,
				DowngradedBy:   "corroborated_resolved",
				ResolutionRef:  ref,
				ProvenanceNote: detail,
			}
		}
		return VerificationResult{
			Verdict:        VerifyDeliver,
			ProvenanceNote: fmt.Sprintf("Verified unresolved as of %s", now.UTC().Format("15:04 UTC")),
		}
	default:
		return VerificationResult{Verdict: VerifyDeliver}
	}
}

func buildCorroborationSearchQuery(spec CorroborationSpec) string {
	var parts []string
	if d := strings.TrimSpace(spec.SenderDomain); d != "" {
		parts = append(parts, "from:"+d)
	} else {
		for _, tok := range spec.EntityTokens {
			if tok != "" {
				parts = append(parts, tok)
				break
			}
		}
	}
	if len(parts) == 0 {
		return ""
	}
	if ts, err := time.Parse(time.RFC3339, strings.TrimSpace(spec.AfterTimestamp)); err == nil {
		// Gmail/connector `after:<unix>` supports epoch seconds; subtract 60s clock skew buffer.
		parts = append(parts, fmt.Sprintf("after:%d", ts.Add(-time.Minute).Unix()))
	}
	return strings.Join(parts, " ")
}

// ReconcileLateArrivalUnlocked checks whether a newly added positive-polarity item (e.g. paid receipt,
// passing build) reconciles an already-delivered (or pending) negative-polarity interrupt within 2h (RFC-0031 §5.4).
// Returns true if any prior item in `existing` was updated.
func ReconcileLateArrivalUnlocked(existing []OutboxItem, incoming OutboxItem, now time.Time) bool {
	combinedIn := strings.ToLower(incoming.Title + " " + incoming.Summary)
	inToks, _ := extractTitleTokensAndIDs(incoming.Title)
	isPositive := titlePolarity(inToks) > 0
	if !isPositive {
		for _, cue := range DefaultResolutionCues {
			if strings.Contains(combinedIn, cue) {
				isPositive = true
				break
			}
		}
	}
	if !isPositive || reFailureAlertCue.MatchString(combinedIn) {
		return false
	}
	inAmt := ""
	if m := reAmountToken.FindStringSubmatch(incoming.Title + " " + incoming.Summary); len(m) == 2 {
		inAmt = strings.ToLower(m[1])
	}

	reconciled := false
	nowStr := now.UTC().Format(time.RFC3339)
	for i := len(existing) - 1; i >= 0; i-- {
		prev := &existing[i]
		if prev.Tier != TierInterrupt {
			continue
		}
		if prev.Status != StatusDelivered && prev.Status != StatusPending {
			continue
		}
		if prev.ReconciledByID != "" {
			continue
		}
		if strings.TrimSpace(incoming.Connector) != "" && strings.TrimSpace(prev.Connector) != "" {
			if !strings.EqualFold(prev.Connector, incoming.Connector) {
				continue
			}
		}
		ts, err := time.Parse(time.RFC3339, prev.CreatedAt)
		if err != nil || now.Sub(ts) < 0 || now.Sub(ts) > LateReconciliationWindow {
			continue
		}
		prevToks, _ := extractTitleTokensAndIDs(prev.Title)
		prevCombined := strings.ToLower(prev.Title + " " + prev.Summary)
		if titlePolarity(prevToks) >= 0 && !reFailureAlertCue.MatchString(prevCombined) {
			continue
		}

		// Match either explicit EntityKey OR shared brand/entity token + compatible numeric amount.
		matched := false
		if strings.TrimSpace(incoming.EntityKey) != "" && strings.EqualFold(strings.TrimSpace(prev.EntityKey), strings.TrimSpace(incoming.EntityKey)) {
			matched = true
		} else {
			prevAmt := ""
			if m := reAmountToken.FindStringSubmatch(prev.Title + " " + prev.Summary); len(m) == 2 {
				prevAmt = strings.ToLower(m[1])
			}
			if prevAmt != "" && inAmt != "" && prevAmt != inAmt {
				continue
			}
			for tok := range prevToks {
				if len(tok) >= 4 && !titleStopwords[tok] && tok != "payment" && tok != "failed" && tok != "action" && tok != "required" && inToks[tok] {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}

		prev.ReconciledByID = incoming.ID
		prev.Status = StatusActedHandled
		prev.DismissReason = "auto_resolved_by_followup"
		prev.ActionResult = fmt.Sprintf("Auto-reconciled by %s (%s)", incoming.ID, SanitizeAntiCue(incoming.Title, 80))
		prev.ActedAt = nowStr
		prev.UpdatedAt = nowStr
		reconciled = true
	}
	return reconciled
}
