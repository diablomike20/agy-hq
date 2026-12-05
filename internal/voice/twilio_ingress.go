package voice

import (
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/zjshen14/agy-hq/internal/ws"
)

var (
	twilioSessionsMu sync.RWMutex
	twilioSessions   = make(map[string]*TwilioSession)
)

func registerActiveTwilioSession(callID string, s *TwilioSession) {
	twilioSessionsMu.Lock()
	twilioSessions[callID] = s
	twilioSessionsMu.Unlock()
}

func unregisterActiveTwilioSession(callID string) {
	twilioSessionsMu.Lock()
	delete(twilioSessions, callID)
	twilioSessionsMu.Unlock()
}

func lookupActiveTwilioSession(callID string) (*TwilioSession, bool) {
	twilioSessionsMu.RLock()
	s, ok := twilioSessions[callID]
	twilioSessionsMu.RUnlock()
	return s, ok
}

// NewTwilioIngressHandler returns the isolated HTTP+WSS handler for daemon port 127.0.0.1:4243.
// Twilio webhooks & Media Streams NEVER mount on :4242 (VC-10).
func NewTwilioIngressHandler(vaultDir string) http.Handler {
	mux := http.NewServeMux()

	verifyReq := func(w http.ResponseWriter, r *http.Request, isWS bool) (Config, bool) {
		cfg, err := LoadConfig(vaultDir)
		if err != nil || strings.TrimSpace(cfg.Twilio.AuthToken) == "" || strings.TrimSpace(cfg.Twilio.PublicBaseURL) == "" {
			http.Error(w, "twilio ingress not configured", http.StatusServiceUnavailable)
			return cfg, false
		}
		base := strings.TrimRight(strings.TrimSpace(cfg.Twilio.PublicBaseURL), "/")
		if isWS {
			base = strings.Replace(base, "https://", "wss://", 1)
			base = strings.Replace(base, "http://", "ws://", 1)
		}
		fullURL := base + r.URL.RequestURI()
		var params url.Values
		if !isWS && r.Method == http.MethodPost {
			_ = r.ParseForm()
			params = r.PostForm
		}
		if !VerifyTwilioSignature(cfg.Twilio.AuthToken, fullURL, params, r.Header.Get("X-Twilio-Signature")) {
			http.Error(w, "invalid X-Twilio-Signature", http.StatusForbidden)
			return cfg, false
		}
		return cfg, true
	}

	mux.HandleFunc("/voice/twilio/twiml/callee/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := verifyReq(w, r, false); !ok {
			return
		}
		callID := strings.TrimPrefix(r.URL.Path, "/voice/twilio/twiml/callee/")
		sess, ok := lookupActiveTwilioSession(callID)
		if !ok {
			http.Error(w, "unknown call", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(sess.RenderCalleeTwiML()))
	})

	mux.HandleFunc("/voice/twilio/twiml/ai/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := verifyReq(w, r, false); !ok {
			return
		}
		callID := strings.TrimPrefix(r.URL.Path, "/voice/twilio/twiml/ai/")
		sess, ok := lookupActiveTwilioSession(callID)
		if !ok {
			http.Error(w, "unknown call", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(sess.RenderAIStreamTwiML()))
	})

	mux.HandleFunc("/voice/twilio/whisper/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := verifyReq(w, r, false); !ok {
			return
		}
		callID := strings.TrimPrefix(r.URL.Path, "/voice/twilio/whisper/")
		sess, ok := lookupActiveTwilioSession(callID)
		if !ok {
			http.Error(w, "unknown call", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(sess.RenderOwnerWhisperTwiML()))
	})

	mux.HandleFunc("/voice/twilio/whisper-confirm/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := verifyReq(w, r, false); !ok {
			return
		}
		callID := strings.TrimPrefix(r.URL.Path, "/voice/twilio/whisper-confirm/")
		sess, ok := lookupActiveTwilioSession(callID)
		if !ok {
			http.Error(w, "unknown call", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		_, _ = w.Write([]byte(sess.ConfirmOwnerWhisper(r.FormValue("Digits"))))
	})

	mux.HandleFunc("/voice/twilio/status/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := verifyReq(w, r, false); !ok {
			return
		}
		callID := strings.TrimPrefix(r.URL.Path, "/voice/twilio/status/")
		if sess, ok := lookupActiveTwilioSession(callID); ok {
			status := strings.ToLower(strings.TrimSpace(r.FormValue("CallStatus")))
			switch status {
			case "ringing":
				sess.emit(TransportEvent{State: StateRinging})
			case "busy":
				sess.emit(TransportEvent{State: StateEnded, Reason: ReasonBusy})
			case "no-answer":
				sess.emit(TransportEvent{State: StateEnded, Reason: ReasonNoAnswer})
			case "failed", "canceled":
				sess.emit(TransportEvent{State: StateEnded, Reason: ReasonError})
			case "completed":
				if !sess.humanJoined.Load() {
					sess.emit(TransportEvent{State: StateEnded, Reason: ReasonRemoteHangup})
				}
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})

	mux.HandleFunc("/voice/twilio/stream/", func(w http.ResponseWriter, r *http.Request) {
		if _, ok := verifyReq(w, r, true); !ok {
			return
		}
		callID := strings.TrimPrefix(r.URL.Path, "/voice/twilio/stream/")
		sess, ok := lookupActiveTwilioSession(callID)
		if !ok {
			http.Error(w, "unknown call", http.StatusNotFound)
			return
		}
		conn, err := ws.Upgrade(w, r, nil, nil)
		if err != nil {
			return
		}
		_ = sess.ServeMediaStream(conn)
	})

	return mux
}
