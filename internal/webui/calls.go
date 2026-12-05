package webui

import (
	"net/http"
	"strings"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/voice"
)

// HasForwardedProxyHeaders detects reverse-proxy/tunnel forwarding headers (Cloudflare Tunnel,
// Tailscale Funnel, nginx/Caddy proxies) so :4242 fails closed if accidentally exposed behind
// a public tunnel; Twilio webhooks must bind strictly to isolated port 127.0.0.1:4243 (VC-10).
func HasForwardedProxyHeaders(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, hdr := range []string{"X-Forwarded-For", "Forwarded", "Cf-Connecting-Ip", "Cf-Ray", "Tailscale-User-Login"} {
		if strings.TrimSpace(r.Header.Get(hdr)) != "" {
			return true
		}
	}
	return false
}

// registerVoiceCallRoutes mounts CSRF-authenticated :4242 controls for active voice calls,
// talking strictly to the worker over 0600 AF_UNIX <call-id>.sock (never exposing Twilio webhooks).
func registerVoiceCallRoutes(mux *http.ServeMux, vaultDir, csrfToken string) {
	mux.HandleFunc("/api/calls", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !isAllowedSameOriginRequest(r) {
			http.Error(w, "forbidden cross-origin request", http.StatusForbidden)
			return
		}
		calls, _ := voice.ListCallRecords(vaultDir)
		cfg, _ := voice.LoadConfig(vaultDir)
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"defaultTransport": cfg.DefaultTransport,
			"calls":            calls,
		})
	})

	registerCSRFPost(mux, vaultDir, csrfToken, "/api/calls/action", false, func(p postActionPayload) csrfPostResult {
		if err := voice.ValidateCallID(p.ID); err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: err.Error()}
		}
		var req voice.ControlRequest
		switch p.Action {
		case "listen_on":
			req = voice.ControlRequest{Op: "listen", Enabled: true}
		case "listen_off":
			req = voice.ControlRequest{Op: "listen", Enabled: false}
		case "steer":
			text := strings.TrimSpace(p.Option)
			if text == "" {
				text = strings.TrimSpace(p.Reason)
			}
			if flags := approvals.ScanOutboundContextualPII(vaultDir, text); len(flags) > 0 {
				return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "steer text blocked by outbound PII check: " + strings.Join(flags, ", ")}
			}
			req = voice.ControlRequest{Op: "steer", Text: text}
		case "takeover_desktop":
			req = voice.ControlRequest{Op: "takeover", HandoverMode: voice.HandoverDesktop}
		case "takeover_phone":
			req = voice.ControlRequest{Op: "takeover", HandoverMode: voice.HandoverPhone}
		case "hangup":
			req = voice.ControlRequest{Op: "hangup"}
		default:
			return csrfPostResult{OK: false, StatusCode: http.StatusBadRequest, ErrMsg: "unsupported call action: " + p.Action}
		}
		resp, err := voice.SendControlCommand(vaultDir, p.ID, req)
		if err != nil {
			return csrfPostResult{OK: false, StatusCode: http.StatusBadGateway, ErrMsg: err.Error()}
		}
		return csrfPostResult{
			OK:      true,
			Message: "Call " + p.ID + ": " + p.Action,
			Extra:   map[string]interface{}{"record": resp.Record, "detail": resp.Detail},
		}
	})
}
