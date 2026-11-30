package kernel

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
)

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	orig := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stderr = w
	defer func() {
		os.Stderr = orig
	}()

	fn()

	_ = w.Close()
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	return buf.String()
}

func ResolveModelEnum(lsAddr, csrfToken, modelID string) (string, error) {
	enumVal, _, _, err := resolveModelEnumLive("", lsAddr, csrfToken, modelID)
	return enumVal, err
}

func TestResolveModelEnumNeverUsesStaleStaticWhenLiveConfigsPresent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/exa.language_server_pb.LanguageServerService/GetCascadeModelConfigData" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"clientModelConfigs": []map[string]interface{}{
				{
					"modelId": "gemini-4-hydrogen-low",
					"label":   "Gemini 4 Hydrogen (Low)",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_PLACEHOLDER_M527",
					},
				},
				{
					"modelId": "gemini-4-carbon-high",
					"label":   "Gemini 4 Carbon (High)",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_PLACEHOLDER_M420",
					},
				},
				{
					"modelId": "hydrogen-alias-high",
					"label":   "Gemini 4 Hydrogen (High)",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_PLACEHOLDER_M525",
					},
				},
			},
			"defaultOverrideModelConfig": map[string]interface{}{
				"modelOrAlias": map[string]interface{}{
					"model": "MODEL_PLACEHOLDER_M526",
				},
			},
		})
	}))
	defer srv.Close()

	// 1. Retired model (gemini-3.8-flash-low) must NOT fall back to retired MODEL_PLACEHOLDER_M320;
	//    it must resolve to an active fallback in clientModelConfigs with a clear stderr warning.
	var gotEnum string
	var gotErr error
	stderrOut := captureStderr(t, func() {
		gotEnum, gotErr = ResolveModelEnum(srv.URL, "csrf-1", "gemini-3.8-flash-low")
	})
	if gotErr != nil {
		t.Fatalf("expected active fallback for retired gemini-3.8-flash-low, got err: %v", gotErr)
	}
	if gotEnum != "MODEL_PLACEHOLDER_M527" {
		t.Fatalf("expected active fallback MODEL_PLACEHOLDER_M527 (gemini-4-hydrogen-low), got %q", gotEnum)
	}
	if !strings.Contains(stderrOut, "gemini-3.8-flash-low") || !strings.Contains(stderrOut, "gemini-4-hydrogen-low") {
		t.Fatalf("expected clear stderr fallback warning mentioning requested and fallback models, got: %q", stderrOut)
	}

	// 2. Label-matched active model resolves directly from live clientModelConfigs without fallback warning.
	var labelEnum string
	var labelErr error
	stderrLabel := captureStderr(t, func() {
		labelEnum, labelErr = ResolveModelEnum(srv.URL, "csrf-1", "gemini-4-hydrogen-high")
	})
	if labelErr != nil || labelEnum != "MODEL_PLACEHOLDER_M525" {
		t.Fatalf("expected label-matched live enum MODEL_PLACEHOLDER_M525, got %q (%v)", labelEnum, labelErr)
	}
	if stderrLabel != "" {
		t.Fatalf("expected no fallback warning when label matches live config, got: %q", stderrLabel)
	}

	// 3. Even when a model exists in staticModelEnumMap (e.g. gemini-4-carbon-low -> M422),
	//    if live clientModelConfigs is non-empty and omits it, staticModelEnumMap must NOT be used.
	var omittedEnum string
	var omittedErr error
	stderrOmitted := captureStderr(t, func() {
		omittedEnum, omittedErr = ResolveModelEnum(srv.URL, "csrf-1", "gemini-4-carbon-low")
	})
	if omittedErr != nil {
		t.Fatalf("expected live fallback when model omitted from live list, got err: %v", omittedErr)
	}
	if omittedEnum == "MODEL_PLACEHOLDER_M422" {
		t.Fatalf("must NEVER use staticModelEnumMap enum MODEL_PLACEHOLDER_M422 when live clientModelConfigs is non-empty")
	}
	if omittedEnum != "MODEL_PLACEHOLDER_M420" {
		t.Fatalf("expected live fallback MODEL_PLACEHOLDER_M420, got %q", omittedEnum)
	}
	if !strings.Contains(stderrOmitted, "gemini-4-carbon-low") {
		t.Fatalf("expected stderr warning when model omitted from live configs, got: %q", stderrOmitted)
	}

	// 4. Vault customized routing (`config.yaml`) takes priority over built-in defaults during live fallback.
	customVault := t.TempDir()
	customCfg := "routing:\n  tiers:\n    quick: acme-custom-quick\n"
	if err := os.WriteFile(customVault+"/config.yaml", []byte(customCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	customSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"clientModelConfigs": []map[string]interface{}{
				{
					"modelId": "gemini-4-hydrogen-low",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_PLACEHOLDER_M527",
					},
				},
				{
					"modelId": "acme-custom-quick",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_ACME_CUSTOM_QUICK",
					},
				},
			},
		})
	}))
	defer customSrv.Close()

	var customEnum, customResID string
	var customFellBack bool
	var customErr error
	_ = captureStderr(t, func() {
		customEnum, customResID, customFellBack, customErr = resolveModelEnumLive(customVault, customSrv.URL, "csrf-1", "gemini-3.8-flash-low")
	})
	if customErr != nil || !customFellBack || customEnum != "MODEL_ACME_CUSTOM_QUICK" || customResID != "acme-custom-quick" {
		t.Fatalf("expected customized vault model acme-custom-quick to win live fallback ahead of built-in default, got enum=%q id=%q fb=%v err=%v", customEnum, customResID, customFellBack, customErr)
	}
}

func TestStaticModelEnumMapRetiredModelsRemoved(t *testing.T) {
	// Retired 3.8 Flash models and empty strings must not resolve offline via staticModelEnumMap.
	for _, retired := range []string{
		"gemini-3.8-flash-low",
		"gemini-3.8-flash-medium",
		"gemini-3.8-flash-high",
		"",
	} {
		if val, err := ResolveModelEnum("", "", retired); err == nil {
			t.Fatalf("expected error for retired/empty model %q offline, got %q", retired, val)
		}
	}

	// Active public Antigravity models resolve offline when LS is unavailable.
	activeCases := map[string]string{
		"gemini-4-neon-low":        "MODEL_PLACEHOLDER_M534",
		"gemini-4-neon-medium":     "MODEL_PLACEHOLDER_M533",
		"gemini-4-neon-high":       "MODEL_PLACEHOLDER_M532",
		"gemini-4-neon-xhigh":      "MODEL_PLACEHOLDER_M535",
		"gemini-4-hydrogen-low":    "MODEL_PLACEHOLDER_M527",
		"gemini-4-hydrogen-medium": "MODEL_PLACEHOLDER_M526",
		"gemini-4-hydrogen-high":   "MODEL_PLACEHOLDER_M525",
		"gemini-4-hydrogen-xhigh":  "MODEL_PLACEHOLDER_M528",
		"gemini-4-carbon-medium":   "MODEL_PLACEHOLDER_M421",
		"gemini-4-carbon-high":     "MODEL_PLACEHOLDER_M420",
		"claude-opus-5-5-high":     "MODEL_PLACEHOLDER_M402",
	}
	for id, wantEnum := range activeCases {
		got, err := ResolveModelEnum("", "", id)
		if err != nil || got != wantEnum {
			t.Fatalf("ResolveModelEnum(%q) = (%q, %v), want (%q, nil)", id, got, err, wantEnum)
		}
	}

	// Empty clientModelConfigs from LS falls back to staticModelEnumMap for active IDs and errors on retired IDs.
	emptySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"clientModelConfigs": []interface{}{}})
	}))
	defer emptySrv.Close()

	if got, err := ResolveModelEnum(emptySrv.URL, "csrf", "gemini-4-hydrogen-low"); err != nil || got != "MODEL_PLACEHOLDER_M527" {
		t.Fatalf("expected static fallback M527 on empty live list, got %q (%v)", got, err)
	}
	if got, err := ResolveModelEnum(emptySrv.URL, "csrf", "gemini-3.8-flash-low"); err == nil {
		t.Fatalf("expected error for retired model on empty live list, got %q", got)
	}
}

func TestResolveModelEnumNeonLiveAndFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/exa.language_server_pb.LanguageServerService/GetCascadeModelConfigData" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"clientModelConfigs": []map[string]interface{}{
				{
					"modelId": "gemini-4-neon-medium",
					"label":   "Gemini 4 Neon (Medium)",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_PLACEHOLDER_M533",
					},
				},
				{
					"modelId": "gemini-4-neon-high",
					"label":   "Gemini 4 Neon (High)",
					"modelOrAlias": map[string]interface{}{
						"model": "MODEL_PLACEHOLDER_M532",
					},
				},
			},
		})
	}))
	defer srv.Close()

	var gotEnum string
	var gotErr error
	stderrExact := captureStderr(t, func() {
		gotEnum, gotErr = ResolveModelEnum(srv.URL, "csrf-neon", "gemini-4-neon-medium")
	})
	if gotErr != nil || gotEnum != "MODEL_PLACEHOLDER_M533" || stderrExact != "" {
		t.Fatalf("expected direct live match MODEL_PLACEHOLDER_M533 with no warning, got enum=%q err=%v stderr=%q", gotEnum, gotErr, stderrExact)
	}

	// Omitted gemini-4-neon-xhigh falls back to active neon high rather than stale static M535.
	var fbEnum string
	var fbErr error
	stderrFB := captureStderr(t, func() {
		fbEnum, fbErr = ResolveModelEnum(srv.URL, "csrf-neon", "gemini-4-neon-xhigh")
	})
	if fbErr != nil || fbEnum != "MODEL_PLACEHOLDER_M532" {
		t.Fatalf("expected live fallback MODEL_PLACEHOLDER_M532 for omitted gemini-4-neon-xhigh, got %q (%v)", fbEnum, fbErr)
	}
	if !strings.Contains(stderrFB, "gemini-4-neon-xhigh") || !strings.Contains(stderrFB, "gemini-4-neon-high") {
		t.Fatalf("expected fallback warning mentioning requested and fallback neon models, got %q", stderrFB)
	}
}

func TestDispatchPendingEventsFastFailsOnStep1ExecutorError(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 18, 18, 0, 0, 0, time.UTC)
	failedConv := "aaaaaaaa-1111-4111-8111-111111111111"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetCascadeModelConfigData":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"clientModelConfigs": []map[string]interface{}{
					{
						"modelId": "gemini-4-hydrogen-low",
						"modelOrAlias": map[string]interface{}{
							"model": "MODEL_PLACEHOLDER_M527",
						},
					},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/StartCascade":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"cascadeId": failedConv})
		case "/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{})
		case "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":        "CASCADE_RUN_STATUS_IDLE",
				"numTotalSteps": 2,
				"trajectory": map[string]interface{}{
					"steps": []map[string]interface{}{
						{"type": "CORTEX_STEP_TYPE_USER_INPUT", "status": "CORTEX_STEP_STATUS_DONE"},
						{
							"type":   "CORTEX_STEP_TYPE_ERROR_MESSAGE",
							"status": "CORTEX_STEP_STATUS_ERROR",
							"errorMessage": map[string]interface{}{
								"error": map[string]interface{}{
									"shortError": "failed to construct executor: unknown model key MODEL_PLACEHOLDER_M320: model not found",
								},
							},
						},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-step1")
	t.Setenv("ANTIGRAVITY_PROJECT_ID", "")

	ev, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "fast-fail-scope",
		Skill:    "inbox-triage",
		Title:    "[Auto] Fast Fail Test",
		Prompt:   "Check inbox",
		Model:    "MODEL_PLACEHOLDER_M320",
	}, now)
	if err != nil {
		t.Fatalf("events.Enqueue: %v", err)
	}

	acts, err := DispatchPendingEvents(vaultDir, now, false)
	if err != nil {
		t.Fatalf("DispatchPendingEvents: %v", err)
	}
	if len(acts) != 1 || !strings.Contains(acts[0], "deferred:") || !strings.Contains(acts[0], "failed to construct executor") {
		t.Fatalf("expected immediate fast-fail deferral with executor error, got: %v", acts)
	}

	// Verify event is NOT wedged under a 15m lease: status must be pending with cleared lease fields.
	inbox, err := events.List(vaultDir, "", false, 0)
	if err != nil || len(inbox) != 1 || inbox[0].ID != ev.ID {
		t.Fatalf("events.List: %+v (%v)", inbox, err)
	}
	if inbox[0].Status != events.StatusPending || inbox[0].LeaseID != "" || inbox[0].LeaseConvID != "" || inbox[0].LeaseExpiresAt != "" {
		t.Fatalf("expected cleared lease after fast-fail, got: %+v", inbox[0])
	}
	if inbox[0].AttemptCount != 1 {
		t.Fatalf("expected AttemptCount=1, got %d", inbox[0].AttemptCount)
	}

	// Verify AutoSpawnsToday was not consumed by the fast-failed attempt.
	if q := LoadQuota(vaultDir); q.EffectiveAutoSpawns() != 0 {
		t.Fatalf("expected AutoSpawnsToday=0 after fast-fail spawn, got %d", q.EffectiveAutoSpawns())
	}

	// Verify dead 2-step conversation was queued for sidebar archive and unbound task was cleaned up.
	qItems := LoadSidebarSyncQueue(vaultDir)
	foundArchive := false
	for _, it := range qItems.Items {
		if it.ConversationID == failedConv && it.DesiredArchived && it.LastError == "spawn_step1_error" {
			foundArchive = true
			break
		}
	}
	if !foundArchive {
		t.Fatalf("expected dead failed conversation %s queued for sidebar archive, got %+v", failedConv, qItems.Items)
	}
	if tasks, _ := ListTasks(vaultDir); len(tasks) != 0 {
		t.Fatalf("expected unbound task removed after fast-fail spawn, got %+v", tasks)
	}
}

func TestReconcileAutoTasksReleasesLeaseOnStep1ErrorAndIsSafeForRunning(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 18, 18, 10, 0, 0, time.UTC)
	failedConv := "bbbbbbbb-2222-4222-8222-222222222222"
	healthyConv := "cccccccc-3333-4333-8333-333333333333"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory" {
			http.NotFound(w, r)
			return
		}
		var req struct {
			CascadeID string `json:"cascadeId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.CascadeID {
		case failedConv:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":        "CASCADE_RUN_STATUS_IDLE",
				"numTotalSteps": 2,
				"trajectory": map[string]interface{}{
					"steps": []map[string]interface{}{
						{"type": "CORTEX_STEP_TYPE_USER_INPUT", "status": "CORTEX_STEP_STATUS_DONE"},
						{
							"type":   "CORTEX_STEP_TYPE_ERROR_MESSAGE",
							"status": "CORTEX_STEP_STATUS_ERROR",
							"errorMessage": map[string]interface{}{
								"message": "failed to construct executor: unknown model key MODEL_PLACEHOLDER_M320: model not found",
							},
						},
					},
				},
			})
		case healthyConv:
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":        "CASCADE_RUN_STATUS_RUNNING",
				"numTotalSteps": 2,
				"trajectory": map[string]interface{}{
					"steps": []map[string]interface{}{
						{"type": "CORTEX_STEP_TYPE_USER_INPUT", "status": "CORTEX_STEP_STATUS_DONE"},
						{"type": "CORTEX_STEP_TYPE_PLANNER_RESPONSE", "status": "CORTEX_STEP_STATUS_RUNNING"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-reconcile")

	evFail, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "wedged-scope",
		Skill:    "inbox-triage",
		Title:    "[Auto] Wedged Scope",
		Prompt:   "Check mail",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	evHealthy, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "healthy-scope",
		Skill:    "morning-brief",
		Title:    "[Auto] Healthy Scope",
		Prompt:   "Run brief",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = events.LeaseNextBatches(vaultDir, now, events.DefaultLeaseTTL)
	if err != nil {
		t.Fatal(err)
	}
	_ = events.BindBatchConversation(vaultDir, []string{evFail.ID}, failedConv, now, events.DefaultLeaseTTL)
	_ = events.BindBatchConversation(vaultDir, []string{evHealthy.ID}, healthyConv, now, events.DefaultLeaseTTL)

	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-wedged-scope",
		Title:          "[Auto] Wedged Scope",
		Kind:           "auto",
		Scope:          "wedged-scope",
		ConversationID: failedConv,
		EventIDs:       []string{evFail.ID},
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
		Status:         "active",
	})
	_ = RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-healthy-scope",
		Title:          "[Auto] Healthy Scope",
		Kind:           "auto",
		Scope:          "healthy-scope",
		ConversationID: healthyConv,
		EventIDs:       []string{evHealthy.ID},
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
		Status:         "active",
	})

	reconciled, err := ReconcileAutoTasks(vaultDir, now.Add(5*time.Second), false)
	if err != nil {
		t.Fatalf("ReconcileAutoTasks: %v", err)
	}
	if len(reconciled) != 1 || reconciled[0] != "auto-wedged-scope" {
		t.Fatalf("expected only auto-wedged-scope reconciled, got %v", reconciled)
	}

	allEvs, err := events.List(vaultDir, "", false, 0)
	if err != nil {
		t.Fatal(err)
	}
	byEvID := map[string]events.Event{}
	for _, ev := range allEvs {
		byEvID[ev.ID] = ev
	}
	if got := byEvID[evFail.ID]; got.Status != events.StatusPending || got.LeaseID != "" || got.LeaseConvID != "" {
		t.Fatalf("expected failed event lease released immediately, got: %+v", got)
	}
	if got := byEvID[evHealthy.ID]; got.Status != events.StatusLeased || got.LeaseConvID != healthyConv {
		t.Fatalf("expected healthy running event to remain leased, got: %+v", got)
	}

	tasks, _ := ListTasks(vaultDir)
	bySlug := map[string]ActiveTask{}
	for _, tk := range tasks {
		bySlug[tk.TaskSlug] = tk
	}
	if bySlug["auto-wedged-scope"].Status != "archived" || !strings.Contains(bySlug["auto-wedged-scope"].LastSummary, "Executor error at step 1") {
		t.Fatalf("expected auto-wedged-scope archived with step 1 summary, got: %+v", bySlug["auto-wedged-scope"])
	}
	if bySlug["auto-healthy-scope"].Status != "active" {
		t.Fatalf("expected auto-healthy-scope to remain active, got: %+v", bySlug["auto-healthy-scope"])
	}
}

func TestRegisterTaskResetsStaleLastSummaryOnAutoRetry(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 18, 18, 20, 0, 0, time.UTC)

	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-mail-watch-evt1",
		Title:          "[Auto] Mail Watch",
		Kind:           "auto",
		Scope:          "mail-watch",
		ConversationID: "conv-attempt-1",
		TurnCount:      2,
		LastSummary:    "Executor error at step 1: stale failure summary",
		CreatedAt:      now.Format(time.RFC3339),
		LastUpdatedAt:  now.Format(time.RFC3339),
		Status:         "archived",
	}); err != nil {
		t.Fatalf("RegisterTask attempt 1: %v", err)
	}

	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-mail-watch-evt1",
		Title:          "[Auto] Mail Watch",
		Kind:           "auto",
		Scope:          "mail-watch",
		ConversationID: "conv-attempt-2",
		LastUpdatedAt:  now.Add(1 * time.Minute).Format(time.RFC3339),
		Status:         "active",
	}); err != nil {
		t.Fatalf("RegisterTask retry reactivation: %v", err)
	}

	got, ok := FindTaskByConversationID(vaultDir, "conv-attempt-2")
	if !ok {
		t.Fatalf("expected retry task bound to conv-attempt-2")
	}
	if got.LastSummary != "" {
		t.Fatalf("expected stale LastSummary reset on auto task retry, got %q", got.LastSummary)
	}
	if got.TurnCount != 0 {
		t.Fatalf("expected TurnCount reset to 0 on new retry conversation, got %d", got.TurnCount)
	}

	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-mail-watch-evt1",
		ConversationID: "conv-attempt-2",
		LastSummary:    "Attempt 2 partial summary",
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-mail-watch-evt1",
		Kind:           "auto",
		ConversationID: "conv-attempt-3",
		Status:         "active",
	}); err != nil {
		t.Fatal(err)
	}
	got3, ok := FindTaskByConversationID(vaultDir, "conv-attempt-3")
	if !ok || got3.LastSummary != "" {
		t.Fatalf("expected stale LastSummary reset when active auto task switches to conv-attempt-3, got ok=%v summary=%q", ok, got3.LastSummary)
	}

	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-mail-watch-evt1",
		ConversationID: "conv-attempt-3",
		LastSummary:    "Attempt 3 completed cleanly",
		Status:         "completed",
	}); err != nil {
		t.Fatal(err)
	}
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       "auto-mail-watch-evt1",
		ConversationID: "conv-attempt-3",
		Status:         "archived",
	}); err != nil {
		t.Fatal(err)
	}
	gotArch, _ := FindTaskByConversationID(vaultDir, "conv-attempt-3")
	if gotArch.LastSummary != "Attempt 3 completed cleanly" {
		t.Fatalf("expected normal archival update to preserve LastSummary, got %q", gotArch.LastSummary)
	}
}

func TestDispatchPendingEventsRetryResetsStaleLastSummary(t *testing.T) {
	vaultDir := t.TempDir()
	now := time.Date(2026, 11, 18, 18, 30, 0, 0, time.UTC)
	uAttempt1 := "dddddddd-1111-4111-8111-111111111101"
	uAttempt2 := "dddddddd-2222-4222-8222-222222222202"
	spawnCount := 0

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetCascadeModelConfigData":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"clientModelConfigs": []map[string]interface{}{
					{
						"modelId": "gemini-4-hydrogen-low",
						"modelOrAlias": map[string]interface{}{
							"model": "MODEL_PLACEHOLDER_M527",
						},
					},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/StartCascade":
			spawnCount++
			cid := uAttempt1
			if spawnCount >= 2 {
				cid = uAttempt2
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"cascadeId": cid})
		case "/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{})
		case "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"status":        "CASCADE_RUN_STATUS_RUNNING",
				"numTotalSteps": 2,
				"trajectory": map[string]interface{}{
					"steps": []map[string]interface{}{
						{"type": "CORTEX_STEP_TYPE_USER_INPUT", "status": "CORTEX_STEP_STATUS_DONE"},
						{"type": "CORTEX_STEP_TYPE_PLANNER_RESPONSE", "status": "CORTEX_STEP_STATUS_RUNNING"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-retry")
	t.Setenv("ANTIGRAVITY_PROJECT_ID", "")

	ev, _, err := events.Enqueue(vaultDir, events.Event{
		Source:   "gatekeeper",
		ScopeKey: "summary-reset-scope",
		Skill:    "inbox-triage",
		Title:    "[Auto] Summary Reset",
		Prompt:   "Check mail",
		Model:    "gemini-4-hydrogen-low",
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	autoSlug := "auto-" + slugify("summary-reset-scope-"+ev.ID)

	if _, err := DispatchPendingEvents(vaultDir, now, false); err != nil {
		t.Fatalf("Attempt 1 DispatchPendingEvents: %v", err)
	}
	if err := RegisterTask(vaultDir, ActiveTask{
		TaskSlug:       autoSlug,
		ConversationID: uAttempt1,
		LastSummary:    "Stale summary from attempt 1",
		Status:         "archived",
	}); err != nil {
		t.Fatal(err)
	}

	tReap := now.Add(events.DefaultLeaseTTL + time.Minute)
	_, _ = DispatchPendingEvents(vaultDir, tReap, false)
	tRetry := tReap.Add(2 * time.Minute)
	if _, err := DispatchPendingEvents(vaultDir, tRetry, false); err != nil {
		t.Fatalf("Attempt 2 DispatchPendingEvents: %v", err)
	}

	got, ok := FindTaskByConversationID(vaultDir, uAttempt2)
	if !ok {
		t.Fatalf("expected task bound to %s", uAttempt2)
	}
	if got.LastSummary != "" {
		t.Fatalf("expected stale LastSummary cleared on DispatchPendingEvents retry, got %q", got.LastSummary)
	}
}

func TestDay0ShorthandMatchNoCarbonUpwardLeakAndSubagent429Retry(t *testing.T) {
	vaultDir := t.TempDir()
	parentConv := "11111111-2222-4333-8444-555555555555"
	childConv := "66666666-7777-4888-8999-aaaaaaaaaaaa"

	// 1. Journal model resolution for `--model=inherit`: numerical sort + composite orchestrator normalization
	jDir := filepath.Join(vaultDir, "memory", "journal", "2026-11-29")
	if err := os.MkdirAll(jDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(jDir, parentConv+"-2.json"), []byte(`{"modelName":"claude-opus-5-5-high"}`), 0o600)
	_ = os.WriteFile(filepath.Join(jDir, parentConv+"-10.json"), []byte(`{"modelName":"gemini-pro-orchestrator-neon"}`), 0o600)
	if got := ResolveParentConversationModel(vaultDir, parentConv, ""); got != "gemini-4-neon-high" {
		t.Fatalf("expected composite orchestrator parent to resolve to gemini-4-neon-high, got %q", got)
	}
	_ = os.WriteFile(filepath.Join(jDir, parentConv+"-11.json"), []byte(`{"modelName":"gemini-4-neon-high"}`), 0o600)
	if got := ResolveParentConversationModel(vaultDir, parentConv, "medium"); got != "gemini-4-neon-medium" {
		t.Fatalf("expected --model=inherit --depth=medium to resolve to gemini-4-neon-medium, got %q", got)
	}

	// 2. Day-0 shorthand (`xenon-high` -> `gemini-5-xenon-high`), zero upward Carbon leak on Neon fallback,
	//    and symmetric 429 retry on SpawnSubagent (`Carbon` 429 -> `Neon` 200).
	var startModels []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetCascadeModelConfigData":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"clientModelConfigs": []map[string]interface{}{
					{
						"modelId":      "gemini-5-xenon-high",
						"label":        "Gemini 5 Xenon (High)",
						"modelOrAlias": map[string]interface{}{"model": "MODEL_XENON_HIGH"},
					},
					{
						"modelId":      "gemini-4-carbon-high",
						"modelOrAlias": map[string]interface{}{"model": "MODEL_CARBON_HIGH"},
					},
					{
						"modelId":      "gemini-4-carbon-medium",
						"modelOrAlias": map[string]interface{}{"model": "MODEL_CARBON_MED"},
					},
					{
						"modelId":      "gemini-4-neon-medium",
						"modelOrAlias": map[string]interface{}{"model": "MODEL_NEON_MED"},
					},
					{
						"modelId":      "gemini-4-hydrogen-medium",
						"modelOrAlias": map[string]interface{}{"model": "MODEL_HYDRO_MED"},
					},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/StartCascade":
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := json.Marshal(body)
			s := string(raw)
			startModels = append(startModels, s)
			if strings.Contains(s, "MODEL_CARBON_HIGH") {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"code":"resource_exhausted","message":"429 Too Many Requests"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"cascadeId": childConv})
		case "/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{})
		case "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "CASCADE_RUN_STATUS_RUNNING", "numTotalSteps": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var day0Enum string
	var day0Err error
	day0Stderr := captureStderr(t, func() {
		m, _, _ := ResolveModel("Test Xenon", "xenon", "high", "")
		day0Enum, day0Err = ResolveModelEnum(srv.URL, "csrf-x", m)
	})
	if day0Err != nil || day0Enum != "MODEL_XENON_HIGH" || day0Stderr != "" {
		t.Fatalf("expected Day-0 shorthand xenon-high -> MODEL_XENON_HIGH with empty stderr, got enum=%q err=%v stderr=%q", day0Enum, day0Err, day0Stderr)
	}

	// `gemini-4-neon-high` is omitted above while `gemini-4-carbon-medium` is present; must step down to `neon-medium` or `hydrogen-medium`, NEVER `carbon-medium`.
	var neonFBEnum string
	_ = captureStderr(t, func() {
		neonFBEnum, _ = ResolveModelEnum(srv.URL, "csrf-x", "gemini-4-neon-high")
	})
	if neonFBEnum == "MODEL_CARBON_MED" || neonFBEnum == "MODEL_CARBON_HIGH" {
		t.Fatalf("neon fallback leaked upward into Carbon deep tier: %q", neonFBEnum)
	}
	if neonFBEnum != "MODEL_NEON_MED" {
		t.Fatalf("expected neon-high fallback to MODEL_NEON_MED, got %q", neonFBEnum)
	}

	// SpawnSubagent 429 retry: Carbon 429 -> steps down to Neon-Medium and succeeds
	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", srv.URL)
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-x")
	out, subErr := SpawnSubagent(vaultDir, parentConv, "[deep] agy-hq: Auditor", "Audit lock order", "gemini-4-carbon-high", "", false)
	if subErr != nil {
		t.Fatalf("expected SpawnSubagent 429 retry to succeed on Neon fallback, got err: %v", subErr)
	}
	if !strings.Contains(out, "gemini-4-neon-medium (fallback)") || len(startModels) != 2 {
		t.Fatalf("expected 2 StartCascade attempts ending on gemini-4-neon-medium (fallback), got len=%d out=%q", len(startModels), out)
	}
}

func TestSelect429FallbackLadderHydrogenCatalogAndInheritSuffixless(t *testing.T) {
	// 1. Empty vault: hydrogen/quick models return nil; standard/deep step down cleanly.
	emptyVault := t.TempDir()
	for _, m := range []string{"gemini-4-hydrogen-low", "gemini-4-hydrogen-medium", "acme-flash-next"} {
		if got := select429FallbackLadder(emptyVault, m); len(got) != 0 {
			t.Fatalf("empty vault select429FallbackLadder(%q) = %v, want nil", m, got)
		}
	}
	if got := select429FallbackLadder(emptyVault, "gemini-4-carbon-high"); len(got) != 2 || got[0] != "gemini-4-neon-medium" || got[1] != "gemini-4-hydrogen-medium" {
		t.Fatalf("empty vault deep ladder = %v, want [gemini-4-neon-medium gemini-4-hydrogen-medium]", got)
	}

	// 2. Configured cross-model/cross-family fallback_on_429 applies to hydrogen/flash-bucket models.
	customVault := t.TempDir()
	cfgCross := `routing:
  fallback_on_429: acme-backup-v1
  tiers:
    quick: acme-lite-v1
    routine: acme-flash-next
    standard: auto
    deep: acme-deep-v2-high
`
	if err := os.WriteFile(filepath.Join(customVault, "config.yaml"), []byte(cfgCross), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"acme-flash-next", "gemini-4-hydrogen-medium", "gemini-4-hydrogen-low", "acme-lite-v1"} {
		got := select429FallbackLadder(customVault, m)
		if len(got) != 1 || got[0] != "acme-backup-v1" {
			t.Fatalf("select429FallbackLadder(%q) = %v, want [acme-backup-v1]", m, got)
		}
	}
	// Never loop back onto the same model that already 429'd.
	if got := select429FallbackLadder(customVault, "acme-backup-v1"); len(got) != 0 {
		t.Fatalf("select429FallbackLadder(same fallback) = %v, want nil", got)
	}
	// Vault-classified custom deep model gets full deep -> standard -> fallback_on_429 ladder.
	if got := select429FallbackLadder(customVault, "acme-deep-v2-high"); len(got) != 2 || got[0] != "auto" || got[1] != "acme-backup-v1" {
		t.Fatalf("custom deep ladder = %v, want [auto acme-backup-v1]", got)
	}

	// 3. Configured fallback_on_429: gemini-4-hydrogen-medium allows cross-model acme-flash-next fallback,
	//    dedups gemini-4-hydrogen-medium, and avoids low->medium step-up inside gemini-4-hydrogen.
	flashVault := t.TempDir()
	if err := os.WriteFile(filepath.Join(flashVault, "config.yaml"), []byte("routing:\n  fallback_on_429: gemini-4-hydrogen-medium\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := select429FallbackLadder(flashVault, "acme-flash-next"); len(got) != 1 || got[0] != "gemini-4-hydrogen-medium" {
		t.Fatalf("acme-flash-next fallback ladder = %v, want [gemini-4-hydrogen-medium]", got)
	}
	if got := select429FallbackLadder(flashVault, "gemini-4-hydrogen-medium"); len(got) != 0 {
		t.Fatalf("same-model hydrogen-medium fallback = %v, want nil", got)
	}
	if got := select429FallbackLadder(flashVault, "gemini-4-hydrogen-low"); len(got) != 0 {
		t.Fatalf("hydrogen-low should not step up to default hydrogen-medium, got %v", got)
	}

	// 4. End-to-end SpawnSubagent 429 retry: acme-flash-next hits 429 -> succeeds on configured acme-backup-v1.
	parentConv := "22222222-3333-4444-8555-666666666666"
	childConv := "77777777-8888-4999-8aaa-bbbbbbbbbbbb"
	var cascadeCalls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exa.language_server_pb.LanguageServerService/GetCascadeModelConfigData":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"clientModelConfigs": []map[string]interface{}{
					{"modelId": "acme-flash-next", "modelOrAlias": map[string]interface{}{"model": "MODEL_ACME_FLASH_NEXT"}},
					{"modelId": "acme-backup-v1", "modelOrAlias": map[string]interface{}{"model": "MODEL_ACME_BACKUP_V1"}},
					{"modelId": "acme-deep-v2-high", "modelOrAlias": map[string]interface{}{"model": "MODEL_ACME_DEEP_HIGH"}},
					{"modelId": "acme-lite-v1", "modelOrAlias": map[string]interface{}{"model": "MODEL_ACME_LITE_V1"}},
					{"modelId": "opus-4-6-max", "modelOrAlias": map[string]interface{}{"model": "MODEL_OPUS_46_MAX"}},
				},
			})
		case "/exa.language_server_pb.LanguageServerService/StartCascade":
			var body map[string]interface{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := json.Marshal(body)
			s := string(raw)
			cascadeCalls = append(cascadeCalls, s)
			if strings.Contains(s, "MODEL_ACME_FLASH_NEXT") {
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"code":"resource_exhausted","message":"429 Too Many Requests"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"cascadeId": childConv})
		case "/exa.language_server_pb.LanguageServerService/SendUserCascadeMessage":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{})
		case "/exa.language_server_pb.LanguageServerService/GetCascadeTrajectory":
			_ = json.NewEncoder(w).Encode(map[string]interface{}{"status": "CASCADE_RUN_STATUS_RUNNING", "numTotalSteps": 1})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("HQ_ALLOW_LIVE_LS_DISCOVERY", "1")
	t.Setenv("ANTIGRAVITY_LS_ADDRESS", srv.URL)
	t.Setenv("ANTIGRAVITY_CSRF_TOKEN", "csrf-flash-429")
	out, subErr := SpawnSubagent(customVault, parentConv, "[routine] agy-hq: Summarizer", "Summarize logs", "acme-flash-next", "", false)
	if subErr != nil {
		t.Fatalf("expected SpawnSubagent 429 retry from acme-flash-next -> acme-backup-v1, got err: %v", subErr)
	}
	if !strings.Contains(out, "acme-backup-v1 (fallback)") || len(cascadeCalls) != 2 {
		t.Fatalf("expected 2 StartCascade attempts ending on acme-backup-v1 (fallback), got calls=%d out=%q", len(cascadeCalls), out)
	}

	// 5. ListCatalogModels classifies unprefixed opus-4-6-max as claude/deep and Vault-mapped custom models accurately.
	catEntries, src, _ := ListCatalogModels(customVault)
	if src != "live_ls" {
		t.Fatalf("expected live_ls catalog source, got %q", src)
	}
	byID := make(map[string]CatalogModelEntry, len(catEntries))
	for _, e := range catEntries {
		byID[e.ModelID] = e
	}
	if e := byID["opus-4-6-max"]; e.Family != "claude" || e.Tier != "deep" {
		t.Fatalf("expected opus-4-6-max -> claude/deep, got %+v", e)
	}
	if e := byID["acme-deep-v2-high"]; e.Tier != "deep" {
		t.Fatalf("expected Vault-mapped acme-deep-v2-high -> deep, got %+v", e)
	}
	if e := byID["acme-lite-v1"]; e.Tier != "quick" {
		t.Fatalf("expected Vault-mapped acme-lite-v1 -> quick, got %+v", e)
	}

	// 6. ResolveParentConversationModel preserves suffixless parent model and replaces -max cleanly.
	jDir := filepath.Join(customVault, "memory", "journal", "2026-11-30")
	if err := os.MkdirAll(jDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(jDir, parentConv+"-1.json"), []byte(`{"modelName":"acme-flash-next"}`), 0o600)
	if got := ResolveParentConversationModel(customVault, parentConv, "medium"); got != "acme-flash-next" {
		t.Fatalf("expected suffixless parent acme-flash-next preserved with --depth=medium, got %q", got)
	}
	_ = os.WriteFile(filepath.Join(jDir, parentConv+"-2.json"), []byte(`{"modelName":"opus-4-6-max"}`), 0o600)
	if got := ResolveParentConversationModel(customVault, parentConv, "medium"); got != "opus-4-6-medium" {
		t.Fatalf("expected opus-4-6-max parent with --depth=medium -> opus-4-6-medium, got %q", got)
	}
}
