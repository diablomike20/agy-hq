package voice

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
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
// After validating X-Twilio-Signature at the ingress edge, requests are served either in-process
// (unit tests) or transparently bridged over the worker's 0600 AF_UNIX socket (<call-id>-tw.sock).
func NewTwilioIngressHandler(vaultDir string) http.Handler {
	mux := http.NewServeMux()

	verifyReq := func(w http.ResponseWriter, r *http.Request, isWS bool) ([]byte, bool) {
		cfg, err := LoadConfig(vaultDir)
		if err != nil || strings.TrimSpace(cfg.Twilio.AuthToken) == "" || strings.TrimSpace(cfg.Twilio.PublicBaseURL) == "" {
			http.Error(w, "twilio ingress not configured", http.StatusServiceUnavailable)
			return nil, false
		}
		base := strings.TrimRight(strings.TrimSpace(cfg.Twilio.PublicBaseURL), "/")
		if isWS {
			base = strings.Replace(base, "https://", "wss://", 1)
			base = strings.Replace(base, "http://", "ws://", 1)
		}
		fullURL := base + r.URL.RequestURI()
		var params url.Values
		var rawBody []byte
		if !isWS && r.Method == http.MethodPost {
			rawBody, _ = io.ReadAll(io.LimitReader(r.Body, 256*1024))
			_ = r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(rawBody))
			parsed, _ := url.ParseQuery(string(rawBody))
			params = parsed
		}
		if !VerifyTwilioSignature(cfg.Twilio.AuthToken, fullURL, params, r.Header.Get("X-Twilio-Signature")) {
			http.Error(w, "invalid X-Twilio-Signature", http.StatusForbidden)
			return nil, false
		}
		return rawBody, true
	}

	dispatch := func(prefix string, isWS bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rawBody, ok := verifyReq(w, r, isWS)
			if !ok {
				return
			}
			callID := strings.TrimPrefix(r.URL.Path, prefix)
			if err := ValidateCallID(callID); err != nil {
				http.Error(w, "invalid call id", http.StatusBadRequest)
				return
			}
			if rawBody != nil {
				r.Body = io.NopCloser(bytes.NewReader(rawBody))
				r.ContentLength = int64(len(rawBody))
			}
			// 1. Fast path: in-process session (tests / embedded worker).
			if sess, found := lookupActiveTwilioSession(callID); found {
				sess.ServeSessionRoute(w, r)
				return
			}
			// 2. Cross-process path: bridge verified HTTP or WebSocket upgrade to worker's 0600 AF_UNIX socket.
			sockPath := TwilioSocketPath(vaultDir, callID)
			if _, statErr := os.Stat(sockPath); statErr != nil {
				http.Error(w, "unknown call", http.StatusNotFound)
				return
			}
			proxy := &httputil.ReverseProxy{
				Director: func(outReq *http.Request) {
					outReq.URL.Scheme = "http"
					outReq.URL.Host = "twilio-worker.local"
					outReq.Host = "twilio-worker.local"
				},
				Transport: &http.Transport{
					DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
						d := net.Dialer{Timeout: 3 * time.Second}
						return d.DialContext(ctx, "unix", sockPath)
					},
				},
				ErrorHandler: func(rw http.ResponseWriter, _ *http.Request, _ error) {
					http.Error(rw, "call worker unavailable", http.StatusBadGateway)
				},
			}
			proxy.ServeHTTP(w, r)
		}
	}

	mux.HandleFunc("/voice/twilio/twiml/callee/", dispatch("/voice/twilio/twiml/callee/", false))
	mux.HandleFunc("/voice/twilio/twiml/ai/", dispatch("/voice/twilio/twiml/ai/", false))
	mux.HandleFunc("/voice/twilio/whisper/", dispatch("/voice/twilio/whisper/", false))
	mux.HandleFunc("/voice/twilio/whisper-confirm/", dispatch("/voice/twilio/whisper-confirm/", false))
	mux.HandleFunc("/voice/twilio/status/", dispatch("/voice/twilio/status/", false))
	mux.HandleFunc("/voice/twilio/stream/", dispatch("/voice/twilio/stream/", true))

	return mux
}
