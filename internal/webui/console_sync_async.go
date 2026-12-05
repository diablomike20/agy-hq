package webui

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/obs/metrics"
	"github.com/zjshen14/agy-hq/internal/store"
)

var asyncConsoleSyncHTTPClient = &http.Client{
	Timeout: 150 * time.Millisecond,
}

func readActiveDaemonAddrFast(vaultDir string) (string, bool) {
	if strings.TrimSpace(vaultDir) == "" || !kernel.IsDaemonActiveFast(vaultDir) {
		return "", false
	}
	raw, err := os.ReadFile(filepath.Join(vaultDir, "memory", "daemon.json"))
	if err != nil {
		return "", false
	}
	var st struct {
		PID  int    `json:"pid"`
		Addr string `json:"addr"`
	}
	if json.Unmarshal(raw, &st) != nil || st.PID <= 0 || strings.TrimSpace(st.Addr) == "" {
		return "", false
	}
	if st.PID == os.Getpid() {
		return "", false // already inside daemon process; never HTTP self-call
	}
	addr := strings.TrimSpace(st.Addr)
	if !IsLoopbackAddr(addr) {
		return "", false
	}
	return addr, true
}

func readDaemonBearerTokenFast(vaultDir string) string {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "private", "daemon_token"))
	if err != nil {
		return ""
	}
	tok := strings.TrimSpace(string(raw))
	if len(tok) < 32 {
		return ""
	}
	return tok
}

// RequestDaemonConsoleSync asks a live loopback `hq daemon` to refresh CONSOLE.md and
// hq_console_live.html asynchronously (debounced single-flight). Returns true when accepted
// (~1ms), letting hooks and fast CLI commands return without blocking on full console renders.
func RequestDaemonConsoleSync(vaultDir string) bool {
	if store.InGoTest() || strings.TrimSpace(vaultDir) == "" {
		return false
	}
	addr, ok := readActiveDaemonAddrFast(vaultDir)
	if !ok {
		return false
	}
	tok := readDaemonBearerTokenFast(vaultDir)
	if tok == "" {
		return false
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/api/console-sync", nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	t0 := time.Now()
	resp, err := asyncConsoleSyncHTTPClient.Do(req)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	okStatus := resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusAccepted
	if okStatus {
		metrics.Observe(vaultDir, "console.sync_wake", float64(time.Since(t0).Microseconds())/1000.0, true, metrics.Attr("mode", "daemon_async"))
	}
	return okStatus
}

// SyncConsoleFast requests an asynchronous daemon console refresh (~1ms) when `hq daemon` is live,
// falling back to synchronous SyncMarkdownConsole when offline or inside Go tests.
func SyncConsoleFast(vaultDir string) error {
	if RequestDaemonConsoleSync(vaultDir) {
		return nil
	}
	return SyncMarkdownConsole(vaultDir)
}

func registerConsoleSyncRoute(mux *http.ServeMux, vaultDir, csrfToken string) {
	var inFlight atomic.Bool
	var dirty atomic.Bool

	mux.HandleFunc("/api/console-sync", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
		authed := false
		if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
			authed = events.ValidateDaemonToken(vaultDir, strings.TrimSpace(authHdr[7:]))
		} else if isAllowedSameOriginRequest(r) && validCSRFToken(csrfToken, r.Header.Get("X-HQ-CSRF-Token")) {
			authed = true
		}
		if !authed {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized: valid daemon bearer token or CSRF token required")
			return
		}

		dirty.Store(true)
		if inFlight.CompareAndSwap(false, true) {
			go func() {
				defer inFlight.Store(false)
				for dirty.Swap(false) {
					_ = syncMarkdownConsole(vaultDir, 60*time.Second)
				}
			}()
		}
		writeJSON(w, http.StatusAccepted, map[string]interface{}{"ok": true, "queued": true})
	})
}

func observeHTTPHandler(vaultDir, route string, fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		fn(w, r)
		metrics.Observe(vaultDir, "webui.http", float64(time.Since(t0).Microseconds())/1000.0, true, metrics.Attr("route", route))
	}
}
