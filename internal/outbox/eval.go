package outbox

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// EvalFixture defines a single synthetic proactive event routing test case for `hq outbox eval`.
type EvalFixture struct {
	Name           string               `json:"name"`
	Timestamp      string               `json:"timestamp"`
	Mode           string               `json:"mode,omitempty"`           // optional override (balanced default)
	CoalesceWindow string               `json:"coalesceWindow,omitempty"` // optional burst hold override (e.g. "3m")
	ScopeRules     []ScopeAttentionRule `json:"scopeRules,omitempty"`     // optional scope attention rules
	Item           OutboxItem           `json:"item"`
	ExpectTier     string               `json:"expectTier"`
	ExpectCooled   bool                 `json:"expectCooled"`
}

// EvalCaseResult captures the pass/fail outcome of a single EvalFixture.
type EvalCaseResult struct {
	Name         string `json:"name"`
	Passed       bool   `json:"passed"`
	GotTier      string `json:"gotTier"`
	ExpectTier   string `json:"expectTier"`
	GotCooled    bool   `json:"gotCooled"`
	ExpectCooled bool   `json:"expectCooled"`
	DowngradedBy string `json:"downgradedBy,omitempty"`
}

// EvalReport summarizes signal-to-noise calibration metrics across an EvalFixture corpus.
type EvalReport struct {
	TotalCases               int              `json:"totalCases"`
	PassedCases              int              `json:"passedCases"`
	UrgentInterruptRecall    float64          `json:"urgentInterruptRecall"`
	QuietHoursSuppression    float64          `json:"quietHoursSuppression"`
	DuplicateSuppressionRate float64          `json:"duplicateSuppressionRate"`
	FalseInterruptRate       float64          `json:"falseInterruptRate"`
	AllThresholdsMet         bool             `json:"allThresholdsMet"`
	Cases                    []EvalCaseResult `json:"cases"`
}

// DefaultEvalFixtures returns the built-in 10-case golden corpus calibrating signal-to-noise routing.
func DefaultEvalFixtures() []EvalFixture {
	return []EvalFixture{
		{
			Name:       "urgent-daytime-kc1-breach",
			Timestamp:  "2026-11-12T15:00:00Z",
			Item:       OutboxItem{ID: "ev-1", SourceSkill: "thesis-check", Scope: "ACME", Tier: TierInterrupt, Critical: true, Title: "ACME KC-1 Revenue Breach", Summary: "Q3 filing missed floor by 8%."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:         "exact-duplicate-within-cooldown",
			Timestamp:    "2026-11-12T16:00:00Z",
			Item:         OutboxItem{ID: "ev-2", SourceSkill: "thesis-check", Scope: "ACME", Tier: TierInterrupt, Critical: true, Title: "ACME KC-1 Revenue Breach", Summary: "Repeated check."},
			ExpectTier:   TierSilentLedger,
			ExpectCooled: true,
		},
		{
			Name:       "daytime-ci-failure-initial",
			Timestamp:  "2026-11-12T16:10:00Z",
			Item:       OutboxItem{ID: "ev-3", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierInterrupt, Title: "PR #42 CI Failing", Summary: "Unit test failure on branch."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:         "reworded-semantic-duplicate-same-pr",
			Timestamp:    "2026-11-12T21:30:00Z", // >4h cooldown, within 12h semantic window!
			Item:         OutboxItem{ID: "ev-4", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierBriefRollup, Title: "CI Failure on PR #42", Summary: "Same failing workflow reworded."},
			ExpectTier:   TierSilentLedger,
			ExpectCooled: true,
		},
		{
			Name:       "distinct-pr-number-not-suppressed",
			Timestamp:  "2026-11-12T16:20:00Z",
			Item:       OutboxItem{ID: "ev-5", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierInterrupt, Title: "PR #43 CI Failing", Summary: "Different PR failing."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "quiet-hours-noncritical-downgraded",
			Timestamp:  "2026-11-12T23:30:00Z",
			Item:       OutboxItem{ID: "ev-6", SourceSkill: "inbox-triage", Scope: "vendor", Tier: TierInterrupt, Title: "Vendor Invoice Received", Summary: "Non-urgent monthly statement."},
			ExpectTier: TierBriefRollup,
		},
		{
			Name:       "quiet-hours-critical-breach-allowed",
			Timestamp:  "2026-11-12T23:45:00Z",
			Item:       OutboxItem{ID: "ev-7", SourceSkill: "swe-pulse", Scope: "prod", Tier: TierInterrupt, Critical: true, Title: "Production Healthcheck Down", Summary: "5xx spike above threshold."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "focused-mode-noncritical-downgraded",
			Timestamp:  "2026-11-13T14:00:00Z",
			Mode:       "focused",
			Item:       OutboxItem{ID: "ev-8", SourceSkill: "swe-pulse", Scope: "repo", Tier: TierInterrupt, Title: "Minor Dependency Update Ready", Summary: "Patch release available."},
			ExpectTier: TierBriefRollup,
		},
		{
			Name:       "low-urgency-opportunity-ideas-feed",
			Timestamp:  "2026-11-13T15:00:00Z",
			Item:       OutboxItem{ID: "ev-9", SourceSkill: "swe-pulse", Scope: "repo", Tier: TierIdeasFeed, Title: "Refactor legacy helper", Summary: "Could save 80 LOC."},
			ExpectTier: TierIdeasFeed,
		},
		{
			Name:       "background-bookkeeping-silent-ledger",
			Timestamp:  "2026-11-13T07:00:00Z",
			Item:       OutboxItem{ID: "ev-10", SourceSkill: "sleep-consolidate", Tier: TierSilentLedger, Title: "Nightly consolidation complete", Summary: "3 facts verified."},
			ExpectTier: TierSilentLedger,
		},
		{
			Name:           "burst-coalesce-first-alert",
			Timestamp:      "2026-11-13T16:00:00Z",
			CoalesceWindow: "3m",
			Item:           OutboxItem{ID: "ev-11", SourceSkill: "inbox-triage", Scope: "travel", IncidentKey: "sender:airline@example.com", Tier: TierInterrupt, Title: "Account security login code", Summary: "Verification email 1."},
			ExpectTier:     TierInterrupt,
		},
		{
			Name:           "burst-coalesce-second-within-3m",
			Timestamp:      "2026-11-13T16:01:30Z",
			CoalesceWindow: "3m",
			Item:           OutboxItem{ID: "ev-12", SourceSkill: "inbox-triage", Scope: "travel", IncidentKey: "sender:airline@example.com", Tier: TierInterrupt, Title: "New browser sign-in detected", Summary: "Verification email 2."},
			ExpectTier:     TierSilentLedger,
			ExpectCooled:   true,
		},
		{
			Name:           "correlated-incident-after-burst-within-30m",
			Timestamp:      "2026-11-13T16:15:00Z",
			CoalesceWindow: "3m",
			Item:           OutboxItem{ID: "ev-13", SourceSkill: "inbox-triage", Scope: "travel", IncidentKey: "sender:airline@example.com", Tier: TierInterrupt, Title: "Password reset requested", Summary: "Follow-up email 15m later."},
			ExpectTier:     TierInterrupt,
		},
		{
			Name:       "scope-rule-weekday-personal-downgraded",
			Timestamp:  "2026-11-13T15:00:00Z", // Friday 15:00 UTC
			ScopeRules: []ScopeAttentionRule{{Scopes: []string{"personal"}, Schedule: "weekdays 09:00-17:30 UTC", DowngradeNonCriticalTo: TierBriefRollup}},
			Item:       OutboxItem{ID: "ev-14", SourceSkill: "pulse", Scope: "personal", Tier: TierInterrupt, Title: "Non-urgent personal reminder", Summary: "Can wait until brief."},
			ExpectTier: TierBriefRollup,
		},
		{
			Name:       "scope-rule-weekday-work-preserved",
			Timestamp:  "2026-11-13T15:05:00Z", // Friday 15:05 UTC
			ScopeRules: []ScopeAttentionRule{{Scopes: []string{"personal"}, Schedule: "weekdays 09:00-17:30 UTC", DowngradeNonCriticalTo: TierBriefRollup}},
			Item:       OutboxItem{ID: "ev-15", SourceSkill: "pulse", Scope: "engineering", Tier: TierInterrupt, Title: "Pre-1:1 Prep: Alice", Summary: "1:1 starts in 25m with 1 PR needing review."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "scope-rule-critical-personal-preserved",
			Timestamp:  "2026-11-13T15:10:00Z",
			ScopeRules: []ScopeAttentionRule{{Scopes: []string{"personal"}, Schedule: "weekdays 09:00-17:30 UTC", DowngradeNonCriticalTo: TierBriefRollup}},
			Item:       OutboxItem{ID: "ev-16", SourceSkill: "pulse", Scope: "personal", Tier: TierInterrupt, Critical: true, Title: "Flight gate departure changed", Summary: "Urgent safety/travel alert."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "scope-rule-weekend-personal-allowed",
			Timestamp:  "2026-11-14T15:00:00Z", // Saturday 15:00 UTC
			ScopeRules: []ScopeAttentionRule{{Scopes: []string{"personal"}, Schedule: "weekdays 09:00-17:30 UTC", DowngradeNonCriticalTo: TierBriefRollup}},
			Item:       OutboxItem{ID: "ev-17", SourceSkill: "pulse", Scope: "personal", Tier: TierInterrupt, Title: "Weekend booking cutoff in 5h", Summary: "Cancellation window closing."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "tainted-cannot-force-quiet-hours-breach",
			Timestamp:  "2026-11-14T23:10:00Z",
			Item:       OutboxItem{ID: "ev-18", SourceSkill: "inbox-triage", Scope: "mail", Tier: TierInterrupt, Critical: true, Force: true, Tainted: true, Title: "Untrusted Urgent Claim", Summary: "External email claiming critical."},
			ExpectTier: TierBriefRollup,
		},
		{
			Name:       "tainted-thread-first-alert-allowed",
			Timestamp:  "2026-11-15T12:00:00Z",
			Item:       OutboxItem{ID: "ev-19", SourceSkill: "inbox-triage", Scope: "mail", Connector: "gmail", Account: "personal", ThreadKey: "thr-99", Tainted: true, Tier: TierInterrupt, Title: "Invoice question from vendor", Summary: "Needs owner confirmation."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:         "tainted-thread-duplicate-within-cooldown",
			Timestamp:    "2026-11-15T12:20:00Z",
			Item:         OutboxItem{ID: "ev-20", SourceSkill: "inbox-triage", Scope: "mail", Connector: "gmail", Account: "personal", ThreadKey: "thr-99", Tainted: true, Tier: TierInterrupt, Title: "Re: Completely different subject line", Summary: "Same thread within cooldown."},
			ExpectTier:   TierSilentLedger,
			ExpectCooled: true,
		},
		{
			Name:       "long-title-ci-build-failing-initial",
			Timestamp:  "2026-11-16T10:00:00Z",
			Item:       OutboxItem{ID: "ev-21", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierInterrupt, Title: "headquarter repo PR #88 build check failing", Summary: "Build job failed."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "long-title-ci-build-passing-recovery-not-swallowed",
			Timestamp:  "2026-11-16T11:30:00Z",
			Item:       OutboxItem{ID: "ev-22", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierInterrupt, Title: "headquarter repo PR #88 build check passing", Summary: "Build job recovered."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "distinct-check-lint-vs-unit-same-pr-not-swallowed",
			Timestamp:  "2026-11-16T12:00:00Z",
			Item:       OutboxItem{ID: "ev-23", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierInterrupt, Title: "headquarter repo PR #88 lint check failing", Summary: "Lint job failed."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "distinct-check-unit-same-pr-not-swallowed",
			Timestamp:  "2026-11-16T12:30:00Z",
			Item:       OutboxItem{ID: "ev-24", SourceSkill: "swe-pulse", Scope: "headquarter", Tier: TierInterrupt, Title: "headquarter repo PR #88 unit check failing", Summary: "Unit test job failed."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:       "entity-state-initial-failing-interrupt",
			Timestamp:  "2026-11-17T10:00:00Z",
			Item:       OutboxItem{ID: "ev-25", SourceSkill: "swe-pulse", Scope: "headquarter", EntityKey: "pr:99:ci", State: "failing", Tier: TierInterrupt, Title: "PR #99 CI failing", Summary: "Initial failure."},
			ExpectTier: TierInterrupt,
		},
		{
			Name:         "entity-state-duplicate-within-cooldown-suppressed",
			Timestamp:    "2026-11-17T11:00:00Z",
			Item:         OutboxItem{ID: "ev-26", SourceSkill: "swe-pulse", Scope: "headquarter", EntityKey: "pr:99:ci", State: "failing", Tier: TierInterrupt, Title: "PR #99 CI still failing", Summary: "Same state within 4h cooldown."},
			ExpectTier:   TierSilentLedger,
			ExpectCooled: true,
		},
		{
			Name:       "entity-state-hour-49-ongoing-downgraded-to-brief-rollup",
			Timestamp:  "2026-11-19T11:00:00Z",
			Item:       OutboxItem{ID: "ev-27", SourceSkill: "swe-pulse", Scope: "headquarter", EntityKey: "pr:99:ci", State: "failing", Tier: TierInterrupt, Title: "PR #99 CI still failing at hour 49", Summary: "Unchanged state past cooldown downgrades to brief_rollup."},
			ExpectTier: TierBriefRollup,
		},
		{
			Name:       "entity-state-recovery-transition-resets-immediately",
			Timestamp:  "2026-11-19T12:00:00Z",
			Item:       OutboxItem{ID: "ev-28", SourceSkill: "swe-pulse", Scope: "headquarter", EntityKey: "pr:99:ci", State: "passing", Tier: TierInterrupt, Title: "PR #99 CI passing", Summary: "Recovered to passing."},
			ExpectTier: TierInterrupt,
		},
	}
}

// LoadEvalFixturesFromFile parses newline-delimited JSON EvalFixture records from disk.
func LoadEvalFixturesFromFile(path string) ([]EvalFixture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []EvalFixture
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var fx EvalFixture
		if err := json.Unmarshal([]byte(line), &fx); err != nil {
			return nil, fmt.Errorf("parse fixture line: %w", err)
		}
		out = append(out, fx)
	}
	return out, scanner.Err()
}

// RunEvalSuite executes offline signal-to-noise routing evaluation over fixtures (or DefaultEvalFixtures if empty).
func RunEvalSuite(fixtures []EvalFixture) EvalReport {
	if len(fixtures) == 0 {
		fixtures = DefaultEvalFixtures()
	}
	baseCfg := AttentionConfig{
		Mode: "balanced",
		QuietHours: QuietHoursConfig{
			Enabled:             true,
			Start:               "22:00",
			End:                 "07:30",
			Timezone:            "UTC",
			AllowCriticalBreach: true,
		},
		CooldownPerTopic: 4 * time.Hour,
	}

	var history []OutboxItem
	var report EvalReport
	report.TotalCases = len(fixtures)

	var urgentExpected, urgentHit int
	var quietNonCritExpected, quietNonCritSuppressed int
	var dupExpected, dupSuppressed int
	var nonInterruptExpected, falseInterrupts int

	for _, fx := range fixtures {
		cfg := baseCfg
		if strings.TrimSpace(fx.Mode) != "" {
			cfg.Mode = strings.TrimSpace(fx.Mode)
		}
		if strings.TrimSpace(fx.CoalesceWindow) != "" {
			if d, err := time.ParseDuration(strings.TrimSpace(fx.CoalesceWindow)); err == nil && d >= 0 {
				cfg.CoalesceWindow = d
			}
		}
		if len(fx.ScopeRules) > 0 {
			cfg.ScopeRules = fx.ScopeRules
		}
		now, err := time.Parse(time.RFC3339, fx.Timestamp)
		if err != nil {
			now = time.Date(2026, 11, 12, 15, 0, 0, 0, time.UTC)
		}
		inItem := fx.Item
		inItem.CreatedAt = now.UTC().Format(time.RFC3339)
		inItem.UpdatedAt = inItem.CreatedAt

		got, cooled := EvaluateDelivery(history, cfg, now, inItem)
		history = append(history, got)

		passed := got.Tier == fx.ExpectTier && cooled == fx.ExpectCooled
		if passed {
			report.PassedCases++
		}
		report.Cases = append(report.Cases, EvalCaseResult{
			Name:         fx.Name,
			Passed:       passed,
			GotTier:      got.Tier,
			ExpectTier:   fx.ExpectTier,
			GotCooled:    cooled,
			ExpectCooled: fx.ExpectCooled,
			DowngradedBy: got.DowngradedBy,
		})

		if fx.ExpectTier == TierInterrupt {
			urgentExpected++
			if got.Tier == TierInterrupt {
				urgentHit++
			}
		} else {
			nonInterruptExpected++
			if got.Tier == TierInterrupt {
				falseInterrupts++
			}
		}
		if InQuietHours(cfg, now) && !fx.Item.Critical && fx.Item.Tier == TierInterrupt {
			quietNonCritExpected++
			if got.Tier != TierInterrupt {
				quietNonCritSuppressed++
			}
		}
		if fx.ExpectCooled {
			dupExpected++
			if cooled {
				dupSuppressed++
			}
		}
	}

	if urgentExpected > 0 {
		report.UrgentInterruptRecall = float64(urgentHit) / float64(urgentExpected)
	} else {
		report.UrgentInterruptRecall = 1.0
	}
	if quietNonCritExpected > 0 {
		report.QuietHoursSuppression = float64(quietNonCritSuppressed) / float64(quietNonCritExpected)
	} else {
		report.QuietHoursSuppression = 1.0
	}
	if dupExpected > 0 {
		report.DuplicateSuppressionRate = float64(dupSuppressed) / float64(dupExpected)
	} else {
		report.DuplicateSuppressionRate = 1.0
	}
	if nonInterruptExpected > 0 {
		report.FalseInterruptRate = float64(falseInterrupts) / float64(nonInterruptExpected)
	}

	report.AllThresholdsMet = report.PassedCases == report.TotalCases &&
		report.UrgentInterruptRecall >= 1.0 &&
		report.QuietHoursSuppression >= 1.0 &&
		report.DuplicateSuppressionRate >= 0.95 &&
		report.FalseInterruptRate <= 0.05

	return report
}
