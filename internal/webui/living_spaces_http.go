package webui

import (
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/living"
	"github.com/zjshen14/agy-hq/internal/outbox"
	"github.com/zjshen14/agy-hq/internal/pulse"
	"github.com/zjshen14/agy-hq/internal/timers"
)

// ProactiveV3State holds RFC-0027 Living Spaces, Expired Proposals, Active Decision Cards, and Activity Reversals.
type ProactiveV3State struct {
	LivingSpaces     []living.SpaceSummary          `json:"livingSpaces,omitempty"`
	ExpiredProposals []approvals.InterventionRecord `json:"expiredProposals,omitempty"`
	DecisionCards    []outbox.OutboxItem            `json:"decisionCards,omitempty"`
	RecentActivity   []kernel.ActivityRecord        `json:"recentActivity,omitempty"`
}

const livingSpaceCSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

// enrichProactiveV3State populates RFC-0027 state and human-readable Schedule next-run times.
func enrichProactiveV3State(vaultDir string, state *DashboardState, now time.Time) {
	if state == nil {
		return
	}
	if now.IsZero() {
		now = time.Now()
	}
	spaces, _ := living.List(vaultDir)
	expired, _ := approvals.ListExpiredProposals(vaultDir, 7*24*time.Hour, now)
	allInterrupts, _ := outbox.List(vaultDir, outbox.TierInterrupt, "", now)
	var decisionCards []outbox.OutboxItem
	for _, it := range allInterrupts {
		if len(it.Decisions) == 0 {
			continue
		}
		if it.Status == outbox.StatusPending || it.Status == outbox.StatusDelivered {
			decisionCards = append(decisionCards, it)
			if len(decisionCards) >= 10 {
				break
			}
		}
	}
	state.ProactiveV3 = ProactiveV3State{
		LivingSpaces:     spaces,
		ExpiredProposals: expired,
		DecisionCards:    decisionCards,
		RecentActivity:   kernel.LoadRecentActivity(vaultDir, 10),
	}
	for i := range state.Schedules {
		if !state.Schedules[i].Enabled || state.Schedules[i].Stale || strings.TrimSpace(state.Schedules[i].Cron) == "" {
			continue
		}
		if nextAt, err := timers.NextCronOccurrence(state.Schedules[i].Cron, now); err == nil {
			state.Schedules[i].NextRunHuman = formatHumanNextRun(nextAt, now)
		}
	}
}

func formatHumanNextRun(nextAt, now time.Time) string {
	nextAt = nextAt.In(now.Location())
	diff := nextAt.Sub(now)
	if diff < 0 {
		return "due now"
	}
	var rel string
	switch {
	case diff < time.Hour:
		rel = fmt.Sprintf("in %dm", int(diff.Minutes())+1)
	case diff < 24*time.Hour:
		h := int(diff.Hours())
		m := int(diff.Minutes()) % 60
		rel = fmt.Sprintf("in %dh %dm", h, m)
	default:
		d := int(diff.Hours()) / 24
		h := int(diff.Hours()) % 24
		rel = fmt.Sprintf("in %dd %dh", d, h)
	}
	dayLabel := nextAt.Format("Mon 3:04 PM")
	if nextAt.YearDay() == now.YearDay() && nextAt.Year() == now.Year() {
		dayLabel = "Today " + nextAt.Format("3:04 PM")
	} else if nextAt.YearDay() == now.Add(24*time.Hour).YearDay() && nextAt.Year() == now.Add(24*time.Hour).Year() {
		dayLabel = "Tomorrow " + nextAt.Format("3:04 PM")
	}
	return fmt.Sprintf("%s · %s", dayLabel, rel)
}

// registerProactiveV3Routes mounts `/living-spaces/<slug>` (strict CSP sandbox), `/api/outbox/act`, and `/api/approvals/restage`.
func registerProactiveV3Routes(mux *http.ServeMux, vaultDir, csrfToken string) {
	mux.HandleFunc("/living-spaces/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/living-spaces/")
		rel = strings.Trim(rel, "/")
		if rel == "" {
			spaces, _ := living.List(vaultDir)
			writeJSON(w, http.StatusOK, map[string]interface{}{"livingSpaces": spaces})
			return
		}
		isRaw := false
		slug := rel
		if strings.HasSuffix(rel, "/raw") {
			isRaw = true
			slug = strings.TrimSuffix(rel, "/raw")
		} else if r.URL.Query().Get("raw") == "1" {
			isRaw = true
		}
		if err := living.ValidateSlug(slug); err != nil {
			http.Error(w, "invalid living space slug", http.StatusBadRequest)
			return
		}

		// Ensure compiled index.html exists (auto-build from space.json if needed in 0 tokens)
		htmlPath := filepath.Join(living.SpaceDir(vaultDir, slug), "index.html")
		rawHTML, rErr := os.ReadFile(htmlPath)
		if rErr != nil {
			if _, _, bErr := living.Build(vaultDir, slug); bErr != nil {
				http.Error(w, "living space not found", http.StatusNotFound)
				return
			}
			rawHTML, rErr = os.ReadFile(htmlPath)
			if rErr != nil {
				http.Error(w, "living space unreadable", http.StatusInternalServerError)
				return
			}
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")

		if isRaw {
			w.Header().Set("Content-Security-Policy", livingSpaceCSP)
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(rawHTML)
			return
		}

		// Wrapper shell renders the Living Space inside an isolated <iframe sandbox="allow-scripts">
		// (explicitly omitting allow-same-origin so generated UI cannot touch :4242 APIs or CSRF tokens).
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; frame-src 'self'; base-uri 'none'; form-action 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		escapedSlug := html.EscapeString(slug)
		rawSrc := "/living-spaces/" + escapedSlug + "/raw"
		if lang := strings.TrimSpace(r.URL.Query().Get("lang")); lang != "" {
			rawSrc += "?lang=" + html.EscapeString(lang)
		}
		shell := fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Living Space: %s</title><style>html,body{margin:0;height:100%%;background:#0f172a;font-family:system-ui,sans-serif}.bar{display:flex;align-items:center;justify-content:space-between;padding:8px 14px;background:#111827;color:#e2e8f0;font-size:13px;border-bottom:1px solid #1e293b}.bar a{color:#60a5fa;text-decoration:none;font-weight:600}iframe{border:0;width:100%%;height:calc(100vh - 38px);display:block}</style></head><body><div class="bar"><a href="/">← Back to HQ Console</a><span>Living Space: <strong>%s</strong> (CSP Sandboxed)</span></div><iframe sandbox="allow-scripts" src="%s" title="Living Space %s"></iframe></body></html>`,
			escapedSlug, escapedSlug, rawSrc, escapedSlug)
		_, _ = w.Write([]byte(shell))
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/outbox/act", true, func(p postActionPayload) csrfPostResult {
		res, err := pulse.ExecuteDecision(vaultDir, p.ID, p.Option, time.Now())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, Message: "Decision failed: " + err.Error(), ErrMsg: err.Error()}
		}
		return csrfPostResult{OK: true, Message: res.Summary, Extra: map[string]interface{}{"result": res}}
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/approvals/restage", true, func(p postActionPayload) csrfPostResult {
		fresh, err := approvals.RestageExpiredProposal(vaultDir, p.ID, time.Now())
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, Message: "Restage failed: " + err.Error(), ErrMsg: err.Error()}
		}
		return csrfPostResult{OK: true, Message: fmt.Sprintf("Restaged %s as %s", p.ID, fresh.ID), Extra: map[string]interface{}{"proposal": fresh}}
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/approvals/dismiss-expired", true, func(p postActionPayload) csrfPostResult {
		if err := approvals.DismissExpiredProposal(vaultDir, p.ID, p.Reason, time.Now()); err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, Message: "Dismiss expired failed: " + err.Error(), ErrMsg: err.Error()}
		}
		return csrfPostResult{OK: true, Message: fmt.Sprintf("Dismissed expired proposal %s", p.ID), Extra: map[string]interface{}{"id": p.ID}}
	})
}
