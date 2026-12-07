package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/hooks"
	"github.com/zjshen14/agy-hq/internal/obs"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/webui"
)

var knownCLICommands = map[string]bool{
	"version": true, "vault-path": true, "plugin": true, "channel": true,
	"skill": true, "skills": true, "init": true, "console": true,
	"migrate": true, "upgrade": true, "doctor": true, "status": true,
	"propose": true, "approve": true, "reject": true, "worktree": true,
	"heartbeat": true, "claim-desk": true, "release-desk": true, "adopt": true,
	"complete": true, "archive": true, "reopen": true, "workspace": true,
	"spawn": true, "subagent": true, "gchat": true, "memory": true,
	"tasks": true, "outbox": true, "events": true, "timers": true,
	"progress": true, "exec-sandboxed": true, "ideas": true, "goals": true,
	"spaces": true, "obs": true, "rsi": true, "ci": true,
	"triggers": true, "dispatch": true, "extension": true, "connector": true,
	"connector-driver": true, "watch": true, "offer": true, "brief": true,
	"sidecar": true, "delegate": true, "pulse": true, "space": true,
	"cancel": true, "approvals": true, "tz": true, "monitor": true,
	"models": true, "call": true, "completion": true,
}

var (
	cliTelemetryVault string
	cliTelemetryCmd   string
	cliTelemetryStart time.Time
	cliTelemetryDone  bool
)

func normalizeCLICommandName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "--version", "-v":
		return "version"
	case "hook", "daemon", "webui", "serve":
		return ""
	}
	if knownCLICommands[s] {
		return s
	}
	return "other"
}

func beginCLITelemetry(vaultDir, rawCmd string, started time.Time) {
	if strings.EqualFold(strings.TrimSpace(rawCmd), "call") && len(os.Args) >= 3 && strings.EqualFold(strings.TrimSpace(os.Args[2]), "worker") {
		return
	}
	cmd := normalizeCLICommandName(rawCmd)
	if cmd == "" || strings.TrimSpace(vaultDir) == "" {
		return
	}
	cliTelemetryVault = vaultDir
	cliTelemetryCmd = cmd
	cliTelemetryStart = started
	cliTelemetryDone = false
}

func finishCLITelemetry(ok bool) {
	if !cliTelemetryDone && cliTelemetryCmd != "" && cliTelemetryVault != "" {
		cliTelemetryDone = true
		metrics.Observe(cliTelemetryVault, "cli."+cliTelemetryCmd, float64(time.Since(cliTelemetryStart).Microseconds())/1000.0, ok, metrics.Attr("cmd", cliTelemetryCmd))
	}
	metrics.Flush()
}

func exitWithMetrics(code int) {
	finishCLITelemetry(code == 0)
	os.Exit(code)
}

func runHookCommandTimed(vaultDir, hookSub string) {
	switch hookSub {
	case "session-start":
		span := metrics.Begin(vaultDir, "hook.session_start")
		tH := time.Now()
		err := hooks.HandleSessionStart(os.Stdin, os.Stdout, vaultDir)
		span.MarkSince("handler_ms", tH)
		if err != nil {
			span.End(err)
			metrics.Flush()
			dieIfErr("hq hook session-start", err)
		}
		tSync := time.Now()
		webui.SyncMarkdownConsoleForHook(vaultDir, 4*time.Second)
		span.MarkSince("console_sync_ms", tSync)
		span.End(nil)

	case "pre-tool", "pre-tool-use":
		span := metrics.Begin(vaultDir, "hook.pre_tool")
		rawStdin, _ := io.ReadAll(os.Stdin)
		if bytes.Contains(rawStdin, []byte("{{HQ_SYNC}}")) {
			st1, e1 := os.Stat(filepath.Join(vaultDir, "CONSOLE.md"))
			st2, e2 := os.Stat(filepath.Join(vaultDir, "living_spaces", "hq-console", "index.html"))
			if e1 != nil || st1.Size() == 0 || e2 != nil || st2.Size() == 0 {
				tPre := time.Now()
				webui.SyncMarkdownConsoleSynchronous(vaultDir, 4*time.Second)
				span.MarkSince("pre_sync_ms", tPre)
			}
		}
		var outBuf bytes.Buffer
		tH := time.Now()
		needsSync, err := hooks.HandlePreToolUseWithSync(bytes.NewReader(rawStdin), &outBuf, vaultDir)
		span.MarkSince("handler_ms", tH)
		_, _ = os.Stdout.Write(outBuf.Bytes())
		if dec := extractHookDecision(outBuf.Bytes()); dec != "" {
			metrics.Count(vaultDir, "hook.pre_tool.decision", 1, metrics.Attr("decision", dec))
			span.Attr("decision", dec)
		}
		if err != nil {
			span.End(err)
			metrics.Flush()
			dieIfErr("hq hook pre-tool", err)
		}
		if needsSync {
			tSync := time.Now()
			webui.SyncMarkdownConsoleForHook(vaultDir, 4*time.Second)
			span.MarkSince("console_sync_ms", tSync)
		}
		span.End(nil)

	case "stop":
		span := metrics.Begin(vaultDir, "hook.stop")
		tH := time.Now()
		err := hooks.HandleStop(os.Stdin, os.Stdout, vaultDir)
		span.MarkSince("handler_ms", tH)
		if err != nil {
			span.End(err)
			metrics.Flush()
			dieIfErr("hq hook stop", err)
		}
		tSync := time.Now()
		webui.SyncMarkdownConsoleForHook(vaultDir, 4*time.Second)
		span.MarkSince("console_sync_ms", tSync)
		span.End(nil)

	default:
		fatalf("unknown hook subcommand: %s", hookSub)
	}
}

func extractHookDecision(raw []byte) string {
	var parsed struct {
		Decision string `json:"decision"`
	}
	if json.Unmarshal(bytes.TrimSpace(raw), &parsed) == nil && parsed.Decision != "" {
		return strings.ToLower(strings.TrimSpace(parsed.Decision))
	}
	return ""
}

func parseAttrFilters(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, part := range strings.Split(raw, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}

func runObsMetricsCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("obs metrics", flag.ExitOnError)
	since := fs.String("since", "24h", "Time window (today, 24h, 7d, 14d, all)")
	match := fs.String("match", "", "Optional metric name glob filter (e.g. hook.*, console.*, agent.*)")
	kindStr := fs.String("kind", "", "Filter by metric kind (timer, counter, gauge)")
	attrStr := fs.String("attr", "", "Optional comma-separated attr filters (e.g. result=hit,path=ls)")
	includeTurns := fs.Bool("include-turns", false, "Include projected transcript token & turn-latency metrics from obs/index.json")
	slowest := fs.Int("slowest", 5, "Number of slowest timer samples to display")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	rep, err := obs.BuildMetricsReport(vaultDir, *since, *match, metrics.Kind(strings.ToLower(strings.TrimSpace(*kindStr))), parseAttrFilters(*attrStr), *includeTurns, *slowest, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "hq obs metrics failed: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		printJSON(rep)
		return
	}

	fmt.Printf("HQ Unified Observability Metrics (Window: %s | Records: %d)\n", *since, rep.TotalRecords)
	fmt.Println(strings.Repeat("═", 94))
	if len(rep.Metrics) == 0 {
		fmt.Println("  No metric samples recorded in this window yet.")
		return
	}
	fmt.Printf("  %-28s %-8s %6s %9s %9s %9s %9s %9s\n", "METRIC", "KIND", "COUNT", "P50", "P95", "MAX", "SUM/LAST", "OK%")
	for _, m := range rep.Metrics {
		okStr := "-"
		if m.OKCount+m.ErrorCount > 0 {
			okStr = fmt.Sprintf("%.1f%%", m.OKRate)
		}
		sumOrLast := fmt.Sprintf("%.1f", m.Sum)
		if m.Kind == metrics.KindGauge {
			sumOrLast = fmt.Sprintf("%.1f", m.Latest)
		}
		fmt.Printf("  %-28s %-8s %6d %9.1f %9.1f %9.1f %9s %9s\n",
			truncateDisplay(m.Name, 28), string(m.Kind), m.Count, m.P50, m.P95, m.Max, sumOrLast, okStr)
	}
	if len(rep.SLOs) > 0 {
		fmt.Println("\nSLO Budget Status:")
		for _, s := range rep.SLOs {
			fmt.Printf("  [%-7s] %-26s %s\n", s.Status, s.Label, s.Detail)
		}
	}
}

func runObsLatencyCLI(vaultDir string, args []string) {
	fs := flag.NewFlagSet("obs latency", flag.ExitOnError)
	since := fs.String("since", "24h", "Time window (today, 24h, 7d, 14d, all)")
	cat := fs.String("cat", "", "Optional category filter (hook, cli, spawn, console, daemon, store, memory, channel, turn)")
	slowest := fs.Int("slowest", 10, "Number of slowest harness timer samples to show")
	asJSON := fs.Bool("json", false, "Output JSON")
	_ = fs.Parse(args)

	rep, err := obs.BuildLatencyReport(vaultDir, *since, *cat, *slowest, time.Now())
	if err != nil {
		fmt.Fprintf(os.Stderr, "hq obs latency failed: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		printJSON(rep)
		return
	}

	fmt.Printf("HQ Latency Observability Scorecard (Window: %s", rep.Since)
	if rep.Category != "" {
		fmt.Printf(" | Category: %s", rep.Category)
	}
	fmt.Println(")")
	fmt.Println(strings.Repeat("═", 94))

	if len(rep.Harness.Metrics) > 0 {
		fmt.Println("\nHarness Runtime Latency (ms):")
		fmt.Printf("  %-28s %6s %8s %8s %8s %8s %7s\n", "OPERATION", "COUNT", "P50", "P95", "P99", "MAX", "OK%")
		for _, m := range rep.Harness.Metrics {
			okStr := "-"
			if m.OKCount+m.ErrorCount > 0 {
				okStr = fmt.Sprintf("%.1f%%", m.OKRate)
			}
			fmt.Printf("  %-28s %6d %7.1fms %7.1fms %7.1fms %7.1fms %7s\n",
				truncateDisplay(m.Name, 28), m.Count, m.P50, m.P95, m.P99, m.Max, okStr)
		}
	} else if rep.Category != "turn" {
		fmt.Println("\nHarness Runtime Latency: no timer samples recorded in this window yet.")
	}

	if len(rep.Harness.SLOs) > 0 && rep.Category != "turn" {
		fmt.Println("\nHarness SLO Budgets:")
		for _, s := range rep.Harness.SLOs {
			fmt.Printf("  [%-7s] %-26s %s\n", s.Status, s.Label, s.Detail)
		}
	}

	if rep.TurnSummary != nil {
		fmt.Printf("\nEnd-to-End Agent Turn Latency (Transcript-Derived, n=%d turns):\n", rep.TurnSummary.Count)
		fmt.Printf("  Overall: Active p50=%s · p95=%s · max=%s | LLM p50=%s (%.0f%%) · Tool p50=%s (%.0f%%) · 1st-LLM p50=%s · Rounds p50=%.0f (avg %.1f)\n",
			obs.FormatDurationCompact(int64(rep.TurnSummary.ActiveP50Ms)),
			obs.FormatDurationCompact(int64(rep.TurnSummary.ActiveP95Ms)),
			obs.FormatDurationCompact(int64(rep.TurnSummary.ActiveMaxMs)),
			obs.FormatDurationCompact(int64(rep.TurnSummary.LLMP50Ms)),
			rep.TurnSummary.LLMSharePct,
			obs.FormatDurationCompact(int64(rep.TurnSummary.ToolP50Ms)),
			rep.TurnSummary.ToolSharePct,
			obs.FormatDurationCompact(int64(rep.TurnSummary.FirstLLMP50Ms)),
			rep.TurnSummary.RoundsP50,
			rep.TurnSummary.RoundsMean,
		)
		if rep.TurnAnatomy != nil && len(rep.TurnAnatomy.ByKind) > 0 {
			fmt.Println("\n  By Role:")
			fmt.Printf("  %-14s %6s %9s %9s %9s %9s %9s %7s %6s\n", "ROLE", "TURNS", "E2E_P50", "E2E_P95", "LLM_P50", "TOOL_P50", "1ST_LLM", "ROUNDS", "LLM%")
			for _, row := range rep.TurnAnatomy.ByKind {
				fmt.Printf("  %-14s %6d %9s %9s %9s %9s %9s %7.1f %5.0f%%\n",
					truncateDisplay(row.Key, 14),
					row.Count,
					obs.FormatDurationCompact(int64(row.ActiveP50Ms)),
					obs.FormatDurationCompact(int64(row.ActiveP95Ms)),
					obs.FormatDurationCompact(int64(row.LLMP50Ms)),
					obs.FormatDurationCompact(int64(row.ToolP50Ms)),
					obs.FormatDurationCompact(int64(row.FirstLLMP50Ms)),
					row.RoundsMean,
					row.LLMSharePct,
				)
			}
		}
		if len(rep.TurnsByModel) > 0 {
			fmt.Println("\n  By Model:")
			fmt.Printf("  %-28s %6s %9s %9s %9s %9s %7s\n", "MODEL", "TURNS", "ACT_P50", "ACT_P95", "LLM_P50", "TOOL_P50", "ROUNDS")
			for _, row := range rep.TurnsByModel {
				fmt.Printf("  %-28s %6d %9s %9s %9s %9s %7.1f\n",
					truncateDisplay(row.Key, 28),
					row.Count,
					obs.FormatDurationCompact(int64(row.ActiveP50Ms)),
					obs.FormatDurationCompact(int64(row.ActiveP95Ms)),
					obs.FormatDurationCompact(int64(row.LLMP50Ms)),
					obs.FormatDurationCompact(int64(row.ToolP50Ms)),
					row.RoundsMean,
				)
			}
		}
		if rep.TurnAnatomy != nil && (len(rep.TurnAnatomy.ByContext) > 0 || len(rep.TurnAnatomy.ByCache) > 0) {
			fmt.Println("\n  Context & Prefix Cache Impact:")
			fmt.Printf("  %-20s %6s %9s %9s %9s %9s\n", "REGIME", "TURNS", "E2E_P50", "E2E_P95", "1ST_LLM", "LLM_P50")
			for _, row := range rep.TurnAnatomy.ByContext {
				fmt.Printf("  %-20s %6d %9s %9s %9s %9s\n",
					"ctx "+row.Key,
					row.Count,
					obs.FormatDurationCompact(int64(row.ActiveP50Ms)),
					obs.FormatDurationCompact(int64(row.ActiveP95Ms)),
					obs.FormatDurationCompact(int64(row.FirstLLMP50Ms)),
					obs.FormatDurationCompact(int64(row.LLMP50Ms)),
				)
			}
			for _, row := range rep.TurnAnatomy.ByCache {
				fmt.Printf("  %-20s %6d %9s %9s %9s %9s\n",
					row.Key,
					row.Count,
					obs.FormatDurationCompact(int64(row.ActiveP50Ms)),
					obs.FormatDurationCompact(int64(row.ActiveP95Ms)),
					obs.FormatDurationCompact(int64(row.FirstLLMP50Ms)),
					obs.FormatDurationCompact(int64(row.LLMP50Ms)),
				)
			}
		}
		if rep.TurnAnatomy != nil && len(rep.TurnAnatomy.TopTools) > 0 {
			fmt.Println("\n  Top Tools by Wall Time:")
			fmt.Printf("  %-28s %6s %10s %9s %9s\n", "TOOL", "CALLS", "TOTAL", "MEAN", "MAX")
			for _, tr := range rep.TurnAnatomy.TopTools {
				fmt.Printf("  %-28s %6d %10s %9s %9s\n",
					truncateDisplay(tr.Tool, 28),
					tr.Calls,
					obs.FormatDurationCompact(tr.TotalMs),
					obs.FormatDurationCompact(int64(tr.MeanMs)),
					obs.FormatDurationCompact(tr.MaxMs),
				)
			}
		}
	}

	if len(rep.Harness.Slowest) > 0 {
		fmt.Printf("\nSlowest Harness Samples (Top %d):\n", len(rep.Harness.Slowest))
		for _, s := range rep.Harness.Slowest {
			fmt.Printf("  %7.1fms  %-24s  %s\n", s.Value, s.Name, s.Timestamp)
		}
	}
}
