package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/living"
	"github.com/zjshen14/agy-hq/internal/monitors"
	"github.com/zjshen14/agy-hq/internal/webui"
)

func runTimezoneCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "status")
	now := time.Now()
	switch sub {
	case "status":
		fs := flag.NewFlagSet("tz status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		at := kernel.ResolveActiveTimezone(vaultDir, "", now)
		if *asJSON {
			printJSON(at)
			return
		}
		if at.Shifted {
			fmt.Printf("Active TZ: %s (source=%s, until=%s, home=%s)\n", at.Timezone, at.Source, at.Until, at.HomeTimezone)
		} else {
			fmt.Printf("Active TZ: %s (source=%s)\n", at.Timezone, at.Source)
		}

	case "set":
		tzArg, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("tz set", flag.ExitOnError)
		until := fs.String("until", "", "Optional expiry timestamp (RFC3339 or YYYY-MM-DD)")
		note := fs.String("note", "", "Optional reason/note")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if tzArg == "" && fs.NArg() > 0 {
			tzArg = fs.Arg(0)
		}
		ov, err := kernel.SetActiveTimezoneOverride(vaultDir, tzArg, *until, *note, now)
		dieIfErr("hq tz set failed", err)
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(ov)
			return
		}
		fmt.Printf("Set active timezone override to %s (until=%s)\n", ov.Timezone, ov.Until)

	case "clear":
		fs := flag.NewFlagSet("tz clear", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		dieIfErr("hq tz clear failed", kernel.ClearActiveTimezoneOverride(vaultDir))
		_ = webui.SyncMarkdownConsole(vaultDir)
		at := kernel.ResolveActiveTimezone(vaultDir, "", now)
		if *asJSON {
			printJSON(at)
			return
		}
		fmt.Printf("Cleared timezone override. Active TZ is now %s (source=%s)\n", at.Timezone, at.Source)

	default:
		fmt.Fprintf(os.Stderr, "unknown tz subcommand: %s (expected status, set, or clear)\n", sub)
		os.Exit(1)
	}
}

func runMonitorCLI(vaultDir string, args []string) {
	sub, rest := splitSubcommand(args, "list")
	now := time.Now()

	// Invariant M1: Tainted sessions may never create, edit, resume, or remove outbound monitors.
	if sub == "add" || sub == "pause" || sub == "resume" || sub == "remove" {
		if _, tainted := checkCallerTaintedEnv(vaultDir); tainted {
			fmt.Fprintln(os.Stderr, "hq monitor denied: tainted sessions cannot create or mutate outbound live monitors (RFC-0031 Invariant M1)")
			os.Exit(1)
		}
	}

	switch sub {
	case "list":
		fs := flag.NewFlagSet("monitor list", flag.ExitOnError)
		all := fs.Bool("all", false, "Include completed and expired monitors")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)
		list, err := monitors.List(vaultDir, *all)
		dieIfErr("hq monitor list failed", err)
		if *asJSON {
			printJSON(list)
			return
		}
		if len(list) == 0 {
			fmt.Println("No monitors configured.")
			return
		}
		for _, m := range list {
			st := "unpolled"
			eta := ""
			if m.LastObserved != nil {
				st = m.LastObserved.Status
				eta = m.LastObserved.ETA
			}
			fmt.Printf("- [%s] (%s/%s) %s | live=%s eta=%s expires=%s\n", m.ID, m.Status, m.Kind, m.Title, st, eta, m.ExpiresAt)
		}

	case "status":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("monitor status", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		mon, ok, err := monitors.Get(vaultDir, id)
		dieIfErr("hq monitor status failed", err)
		if !ok {
			fmt.Fprintf(os.Stderr, "monitor %q not found\n", id)
			os.Exit(1)
		}
		if *asJSON {
			printJSON(mon)
			return
		}
		fmt.Printf("Monitor %s (%s): status=%s kind=%s interval=%ds expires=%s\n", mon.ID, mon.Title, mon.Status, mon.Kind, mon.IntervalSeconds, mon.ExpiresAt)

	case "add":
		fs := flag.NewFlagSet("monitor add", flag.ExitOnError)
		id := fs.String("id", "", "Monitor ID (lowercase kebab-case)")
		title := fs.String("title", "", "Human label")
		scope := fs.String("scope", "monitor", "Attention scope")
		kind := fs.String("kind", monitors.KindHTTPJSON, "Monitor kind (http_json | http_text | ics_feed | pack_provider)")
		urlStr := fs.String("url", "", "Primary HTTPS URL (http_json / http_text / ics_feed)")
		secondaryURL := fs.String("secondary-url", "", "Optional corroborating HTTPS URL for freshness_wins conflict resolution")
		provider := fs.String("provider", "", "Companion pack provider FQID (<pack>/<id>) for pack_provider")
		goalSlug := fs.String("goal", "", "Optional linked Goal slug")
		spaceSlug := fs.String("space", "", "Optional linked Living Space slug")
		interval := fs.Duration("interval", 5*time.Minute, "Poll interval (min 60s)")
		expiresIn := fs.Duration("expires-in", monitors.DefaultTTL, "Monitor TTL (max 72h)")
		activeFrom := fs.String("active-from", "", "Optional RFC3339 start time")
		minETADelta := fs.Int("min-eta-delta", monitors.DefaultMinETADeltaMins, "Minimum ETA/delay drift in minutes to alert")
		statusPtr := fs.String("status-pointer", "", "RFC 6901 JSON Pointer for status (http_json)")
		etaPtr := fs.String("eta-pointer", "", "RFC 6901 JSON Pointer for ETA (http_json)")
		locPtr := fs.String("location-pointer", "", "RFC 6901 JSON Pointer for location/platform/gate (http_json)")
		updatedPtr := fs.String("updated-pointer", "", "RFC 6901 JSON Pointer for source_updated_at (http_json)")
		statusRx := fs.String("status-regex", "", "RE2 regex for status (http_text)")
		etaRx := fs.String("eta-regex", "", "RE2 regex for ETA (http_text)")
		locRx := fs.String("location-regex", "", "RE2 regex for location (http_text)")
		updatedRx := fs.String("updated-regex", "", "RE2 regex for source_updated_at (http_text)")
		eventMatch := fs.String("event-match", "", "Optional substring filter for VEVENT (ics_feed)")
		terminalRaw := fs.String("terminal-statuses", "", "Optional comma-separated terminal statuses (e.g. arrived,resolved)")
		criticalRaw := fs.String("critical-statuses", "", "Optional comma-separated statuses permitted to pierce quiet hours (e.g. cancelled,outage)")
		fromJSON := fs.String("from-json", "", "Optional JSON file path defining full Monitor spec")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(rest)

		var mon monitors.Monitor
		if strings.TrimSpace(*fromJSON) != "" {
			raw, err := os.ReadFile(strings.TrimSpace(*fromJSON))
			dieIfErr("hq monitor add read --from-json", err)
			dieIfErr("hq monitor add parse --from-json", json.Unmarshal(raw, &mon))
		} else {
			mon = monitors.Monitor{
				ID:               *id,
				Title:            *title,
				Scope:            *scope,
				GoalSlug:         strings.TrimSpace(*goalSlug),
				SpaceSlug:        strings.TrimSpace(*spaceSlug),
				Kind:             *kind,
				IntervalSeconds:  int(*interval / time.Second),
				ActiveFrom:       strings.TrimSpace(*activeFrom),
				ExpiresAt:        now.Add(*expiresIn).UTC().Format(time.RFC3339),
				TerminalStatuses: splitCSV(*terminalRaw),
				CriticalStatuses: splitCSV(*criticalRaw),
				Delta: monitors.DeltaPolicy{
					MinETADeltaMinutes: *minETADelta,
				},
			}
			src1 := monitors.SourceSpec{
				ID:              "primary",
				URL:             strings.TrimSpace(*urlStr),
				Provider:        strings.TrimSpace(*provider),
				EventMatch:      strings.TrimSpace(*eventMatch),
				StatusPointer:   strings.TrimSpace(*statusPtr),
				ETAPointer:      strings.TrimSpace(*etaPtr),
				LocationPointer: strings.TrimSpace(*locPtr),
				UpdatedPointer:  strings.TrimSpace(*updatedPtr),
				StatusRegex:     strings.TrimSpace(*statusRx),
				ETARegex:        strings.TrimSpace(*etaRx),
				LocationRegex:   strings.TrimSpace(*locRx),
				UpdatedRegex:    strings.TrimSpace(*updatedRx),
			}
			mon.Sources = append(mon.Sources, src1)
			if strings.TrimSpace(*secondaryURL) != "" {
				src2 := src1
				src2.ID = "secondary"
				src2.URL = strings.TrimSpace(*secondaryURL)
				mon.Sources = append(mon.Sources, src2)
			}
		}
		saved, err := monitors.Add(vaultDir, mon, monitors.AddOptions{
			Now:              now,
			IsUnattendedAuto: workspaceCallerIsAutoWorker(vaultDir),
		})
		dieIfErr("hq monitor add failed", err)
		_ = webui.SyncMarkdownConsole(vaultDir)
		if *asJSON {
			printJSON(saved)
			return
		}
		fmt.Printf("Added live monitor %q (%s, interval=%ds, expires=%s)\n", saved.ID, saved.Kind, saved.IntervalSeconds, saved.ExpiresAt)

	case "check":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("monitor check", flag.ExitOnError)
		dryRun := fs.Bool("dry-run", false, "Fetch and diff without writing state or outbox items")
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		if strings.TrimSpace(id) == "" {
			rep, err := monitors.RunDue(context.Background(), vaultDir, monitors.RunOptions{Now: now, DryRun: *dryRun})
			dieIfErr("hq monitor check failed", err)
			if *asJSON {
				printJSON(rep)
				return
			}
			fmt.Printf("Monitors sweep: evaluated=%d alerted=%d completed=%d expired=%d errors=%d\n",
				rep.Evaluated, rep.Alerted, rep.Completed, rep.Expired, rep.Errors)
			return
		}
		res, err := monitors.CheckOne(context.Background(), vaultDir, id, monitors.RunOptions{Now: now, DryRun: *dryRun})
		dieIfErr("hq monitor check failed", err)
		if *asJSON {
			printJSON(res)
			return
		}
		fmt.Printf("Monitor %s: %s (delta=%s outbox=%s err=%s)\n", res.MonitorID, res.Status, res.DeltaReason, res.OutboxID, res.Error)

	case "pause":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("monitor pause", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		m, err := monitors.SetStatus(vaultDir, id, monitors.StatusPaused, now)
		dieIfErr("hq monitor pause failed", err)
		if *asJSON {
			printJSON(m)
			return
		}
		fmt.Printf("Paused monitor %q\n", m.ID)

	case "resume":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("monitor resume", flag.ExitOnError)
		asJSON := fs.Bool("json", false, "Output JSON")
		_ = fs.Parse(flagArgs)
		m, err := monitors.SetStatus(vaultDir, id, monitors.StatusActive, now)
		dieIfErr("hq monitor resume failed", err)
		if *asJSON {
			printJSON(m)
			return
		}
		fmt.Printf("Resumed monitor %q\n", m.ID)

	case "remove":
		id, flagArgs := splitFirstPositionalAndFlags(rest)
		fs := flag.NewFlagSet("monitor remove", flag.ExitOnError)
		_ = fs.Parse(flagArgs)
		dieIfErr("hq monitor remove failed", monitors.Remove(vaultDir, id))
		fmt.Printf("Removed monitor %q\n", id)

	default:
		fmt.Fprintf(os.Stderr, "unknown monitor subcommand: %s (expected list, status, add, check, pause, resume, or remove)\n", sub)
		os.Exit(1)
	}
}

func runGoalsWatchCLI(vaultDir string, rest []string) {
	if _, tainted := checkCallerTaintedEnv(vaultDir); tainted {
		fmt.Fprintln(os.Stderr, "hq goals watch denied: tainted sessions cannot arm outbound live monitors")
		os.Exit(1)
	}
	goalSlug, flagArgs := splitFirstPositionalAndFlags(rest)
	fs := flag.NewFlagSet("goals watch", flag.ExitOnError)
	id := fs.String("id", "", "Monitor ID (defaults to <goal>-watch)")
	title := fs.String("title", "", "Monitor label (defaults to Goal title)")
	kind := fs.String("kind", monitors.KindHTTPJSON, "Monitor kind (http_json | http_text | ics_feed | pack_provider)")
	urlStr := fs.String("url", "", "Primary HTTPS URL")
	secondaryURL := fs.String("secondary-url", "", "Optional corroborating HTTPS URL")
	provider := fs.String("provider", "", "Optional pack provider FQID")
	interval := fs.Duration("interval", 5*time.Minute, "Poll interval")
	expiresIn := fs.Duration("expires-in", monitors.DefaultTTL, "Monitor TTL")
	minETADelta := fs.Int("min-eta-delta", monitors.DefaultMinETADeltaMins, "Minimum ETA/delay drift in minutes")
	criticalRaw := fs.String("critical-statuses", "", "Optional comma-separated critical statuses")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(flagArgs)

	goals, err := kernel.ListGoals(vaultDir)
	dieIfErr("hq goals watch list goals", err)
	var found *kernel.Goal
	for i := range goals {
		if goals[i].Slug == strings.TrimSpace(goalSlug) {
			found = &goals[i]
			break
		}
	}
	if found == nil {
		fmt.Fprintf(os.Stderr, "hq goals watch: goal %q not found\n", goalSlug)
		os.Exit(1)
	}
	monID := strings.TrimSpace(*id)
	if monID == "" {
		monID = found.Slug + "-watch"
	}
	monTitle := strings.TrimSpace(*title)
	if monTitle == "" {
		monTitle = found.Title
	}
	now := time.Now()
	sources := []monitors.SourceSpec{{ID: "primary", URL: strings.TrimSpace(*urlStr), Provider: strings.TrimSpace(*provider)}}
	if strings.TrimSpace(*secondaryURL) != "" {
		sources = append(sources, monitors.SourceSpec{ID: "secondary", URL: strings.TrimSpace(*secondaryURL)})
	}
	saved, err := monitors.Add(vaultDir, monitors.Monitor{
		ID:               monID,
		Title:            monTitle,
		Scope:            found.Scope,
		GoalSlug:         found.Slug,
		SpaceSlug:        found.SpaceSlug,
		Kind:             *kind,
		Sources:          sources,
		IntervalSeconds:  int(*interval / time.Second),
		ExpiresAt:        now.Add(*expiresIn).UTC().Format(time.RFC3339),
		CriticalStatuses: splitCSV(*criticalRaw),
		Delta:            monitors.DeltaPolicy{MinETADeltaMinutes: *minETADelta},
	}, monitors.AddOptions{
		Now:              now,
		IsUnattendedAuto: workspaceCallerIsAutoWorker(vaultDir),
	})
	dieIfErr("hq goals watch failed", err)
	_ = webui.SyncMarkdownConsole(vaultDir)
	if *asJSON {
		printJSON(saved)
		return
	}
	fmt.Printf("Armed Goal-bound live monitor %q for goal %q (expires=%s)\n", saved.ID, found.Slug, saved.ExpiresAt)
}

func runGoalsUpdateLegCLI(vaultDir string, rest []string) {
	goalSlug, afterGoal := splitFirstPositionalAndFlags(rest)
	itemID, flagArgs := splitFirstPositionalAndFlags(afterGoal)
	fs := flag.NewFlagSet("goals update-leg", flag.ExitOnError)
	status := fs.String("status", "", "Updated checklist status (open|confirmed|skipped)")
	windowStart := fs.String("window-start", "", "Updated windowStartAt (RFC3339 or YYYY-MM-DD)")
	windowEnd := fs.String("window-end", "", "Updated windowEndAt (RFC3339 or YYYY-MM-DD)")
	externalRef := fs.String("external-ref", "", "Updated externalRef / service code")
	note := fs.String("note", "", "Updated status note")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(flagArgs)

	now := time.Now()
	g, item, err := kernel.UpdateGoalChecklistLeg(vaultDir, goalSlug, itemID, *status, *windowStart, *windowEnd, *externalRef, *note, now)
	dieIfErr("hq goals update-leg failed", err)
	if g.SpaceSlug != "" {
		_, _ = living.SyncFromGoal(vaultDir, g.SpaceSlug, g.Slug, now)
		_, _, _ = living.Build(vaultDir, g.SpaceSlug)
	}
	_ = webui.SyncMarkdownConsole(vaultDir)
	if *asJSON {
		printJSON(map[string]interface{}{"goal": g, "item": item})
		return
	}
	fmt.Printf("Updated leg %q on goal %q (status=%s, start=%s, note=%s)\n", item.ID, g.Slug, item.Status, item.WindowStartAt, item.StatusNote)
}
