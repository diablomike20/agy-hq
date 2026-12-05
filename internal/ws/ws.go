// Package ws implements a strict, 100% pure-Go stdlib RFC 6455 WebSocket
// client (ws://, wss:// with TLS 1.2+ and HTTP CONNECT proxy support) and
// server (net/http Hijacker upgrade).
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	// DefaultMaxMessageSize caps reassembled message payloads (16 MiB).
	DefaultMaxMessageSize int64 = 16 << 20

	// WebSocket opcodes per RFC 6455 §5.2.
	OpcodeCont   byte = 0x0
	OpcodeText   byte = 0x1
	OpcodeBinary byte = 0x2
	OpcodeClose  byte = 0x8
	OpcodePing   byte = 0x9
	OpcodePong   byte = 0xA

	// Standard WebSocket close codes per RFC 6455 §7.4.1.
	CloseNormalClosure   uint16 = 1000
	CloseGoingAway       uint16 = 1001
	CloseProtocolError   uint16 = 1002
	CloseInvalidPayload  uint16 = 1007
	ClosePolicyViolation uint16 = 1008
	CloseMessageTooBig   uint16 = 1009
	CloseInternalServer  uint16 = 1011
)

// ErrClosed is returned when reading or writing a closed connection.
var ErrClosed = errors.New("ws: connection closed")

// CloseError reports a peer-initiated or protocol WebSocket close frame.
type CloseError struct {
	Code   uint16
	Reason string
}

func (e *CloseError) Error() string {
	if e.Reason != "" {
		return fmt.Sprintf("ws: close %d (%s)", e.Code, e.Reason)
	}
	return fmt.Sprintf("ws: close %d", e.Code)
}

// Options configures client Dial or server Upgrade behavior.
type Options struct {
	MaxMessageSize   int64
	HandshakeTimeout time.Duration
	TLSConfig        *tls.Config
	Subprotocols     []string
}

// Conn is an RFC 6455 WebSocket connection. Reads must be called from one
// goroutine at a time; writes are serialized safely via writeMu.
type Conn struct {
	conn           net.Conn
	br             *bufio.Reader
	isClient       bool
	maxMessageSize int64
	subprotocol    string

	writeMu   sync.Mutex
	closedMu  sync.Mutex
	closed    bool
	closeSent bool
}

// Subprotocol returns the negotiated Sec-WebSocket-Protocol, if any.
func (c *Conn) Subprotocol() string {
	return c.subprotocol
}

// Dial connects to a ws:// or wss:// WebSocket endpoint using pure Go stdlib.
func Dial(ctx context.Context, rawURL string, headers http.Header, opts *Options) (*Conn, *http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, nil, fmt.Errorf("ws dial: parse url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, nil, fmt.Errorf("ws dial: unsupported scheme %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return nil, nil, errors.New("ws dial: missing host")
	}
	port := u.Port()
	if port == "" {
		if scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	targetAddr := net.JoinHostPort(host, port)

	var o Options
	if opts != nil {
		o = *opts
	}
	if o.MaxMessageSize <= 0 {
		o.MaxMessageSize = DefaultMaxMessageSize
	}
	timeout := o.HandshakeTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	rawConn, err := dialWithProxy(dialCtx, u, targetAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("ws dial: %w", err)
	}
	if dl, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	if scheme == "wss" {
		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
		}
		if o.TLSConfig != nil {
			tlsCfg = o.TLSConfig.Clone()
			if tlsCfg.MinVersion == 0 {
				tlsCfg.MinVersion = tls.VersionTLS12
			}
			if tlsCfg.ServerName == "" {
				tlsCfg.ServerName = host
			}
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, nil, fmt.Errorf("ws dial tls handshake: %w", err)
		}
		rawConn = tlsConn
	}

	keyBytes := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, keyBytes); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("ws dial keygen: %w", err)
	}
	secKey := base64.StdEncoding.EncodeToString(keyBytes)

	reqPath := u.RequestURI()
	if reqPath == "" {
		reqPath = "/"
	}
	reqHdr := make(http.Header)
	for k, vals := range headers {
		for _, v := range vals {
			reqHdr.Add(k, v)
		}
	}
	reqHdr.Set("Upgrade", "websocket")
	reqHdr.Set("Connection", "Upgrade")
	reqHdr.Set("Sec-WebSocket-Key", secKey)
	reqHdr.Set("Sec-WebSocket-Version", "13")
	if len(o.Subprotocols) > 0 && reqHdr.Get("Sec-WebSocket-Protocol") == "" {
		reqHdr.Set("Sec-WebSocket-Protocol", strings.Join(o.Subprotocols, ", "))
	}

	hostHeader := u.Host
	if hostHeader == "" {
		hostHeader = targetAddr
	}
	var reqBuf strings.Builder
	fmt.Fprintf(&reqBuf, "GET %s HTTP/1.1\r\nHost: %s\r\n", reqPath, hostHeader)
	for k, vals := range reqHdr {
		for _, v := range vals {
			fmt.Fprintf(&reqBuf, "%s: %s\r\n", k, v)
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(rawConn, reqBuf.String()); err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("ws dial write handshake: %w", err)
	}

	br := bufio.NewReaderSize(rawConn, 16*1024)
	dummyReq := &http.Request{Method: http.MethodGet, URL: u}
	resp, err := http.ReadResponse(br, dummyReq)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, fmt.Errorf("ws dial read handshake: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = rawConn.Close()
		return nil, resp, fmt.Errorf("ws dial: unexpected HTTP status %d", resp.StatusCode)
	}
	if !headerContainsToken(resp.Header, "Upgrade", "websocket") ||
		!headerContainsToken(resp.Header, "Connection", "upgrade") {
		_ = rawConn.Close()
		return nil, resp, errors.New("ws dial: missing Upgrade/Connection headers")
	}
	expectedAccept := computeAcceptKey(secKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != expectedAccept {
		_ = rawConn.Close()
		return nil, resp, errors.New("ws dial: Sec-WebSocket-Accept mismatch")
	}

	_ = rawConn.SetDeadline(time.Time{})
	return &Conn{
		conn:           rawConn,
		br:             br,
		isClient:       true,
		maxMessageSize: o.MaxMessageSize,
		subprotocol:    strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Protocol")),
	}, resp, nil
}

func dialWithProxy(ctx context.Context, targetURL *url.URL, targetAddr string) (net.Conn, error) {
	dialer := &net.Dialer{KeepAlive: 30 * time.Second}
	proxyReqURL := *targetURL
	if proxyReqURL.Scheme == "wss" {
		proxyReqURL.Scheme = "https"
	} else {
		proxyReqURL.Scheme = "http"
	}
	proxyURL, err := http.ProxyFromEnvironment(&http.Request{URL: &proxyReqURL})
	if err != nil || proxyURL == nil {
		return dialer.DialContext(ctx, "tcp", targetAddr)
	}
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		if strings.EqualFold(proxyURL.Scheme, "https") {
			proxyAddr = net.JoinHostPort(proxyURL.Hostname(), "443")
		} else {
			proxyAddr = net.JoinHostPort(proxyURL.Hostname(), "80")
		}
	}
	pConn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("connect proxy %s: %w", proxyAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = pConn.SetDeadline(dl)
	}
	var connectReq strings.Builder
	fmt.Fprintf(&connectReq, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", targetAddr, targetAddr)
	if proxyURL.User != nil {
		auth := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.String()))
		fmt.Fprintf(&connectReq, "Proxy-Authorization: Basic %s\r\n", auth)
	}
	connectReq.WriteString("\r\n")
	if _, err := io.WriteString(pConn, connectReq.String()); err != nil {
		_ = pConn.Close()
		return nil, fmt.Errorf("proxy CONNECT write: %w", err)
	}
	br := bufio.NewReader(pConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = pConn.Close()
		return nil, fmt.Errorf("proxy CONNECT read: %w", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = pConn.Close()
		return nil, fmt.Errorf("proxy CONNECT rejected: HTTP %d", resp.StatusCode)
	}
	return pConn, nil
}

// Upgrade upgrades an incoming net/http request into an RFC 6455 server WebSocket Conn.
func Upgrade(w http.ResponseWriter, r *http.Request, responseHeader http.Header, opts *Options) (*Conn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil, errors.New("ws upgrade: method must be GET")
	}
	if !headerContainsToken(r.Header, "Upgrade", "websocket") ||
		!headerContainsToken(r.Header, "Connection", "upgrade") {
		http.Error(w, "bad websocket upgrade headers", http.StatusBadRequest)
		return nil, errors.New("ws upgrade: missing Upgrade/Connection headers")
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "unsupported websocket version", http.StatusUpgradeRequired)
		return nil, errors.New("ws upgrade: Sec-WebSocket-Version must be 13")
	}
	secKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if secKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("ws upgrade: missing Sec-WebSocket-Key")
	}
	decodedKey, err := base64.StdEncoding.DecodeString(secKey)
	if err != nil || len(decodedKey) != 16 {
		http.Error(w, "invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("ws upgrade: Sec-WebSocket-Key must decode to 16 bytes")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("ws upgrade: ResponseWriter does not implement http.Hijacker")
	}

	var o Options
	if opts != nil {
		o = *opts
	}
	if o.MaxMessageSize <= 0 {
		o.MaxMessageSize = DefaultMaxMessageSize
	}

	negotiatedProto := negotiateSubprotocol(r.Header.Get("Sec-WebSocket-Protocol"), o.Subprotocols)

	netConn, rw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("ws upgrade hijack: %w", err)
	}
	_ = netConn.SetDeadline(time.Time{})

	var respBuf strings.Builder
	respBuf.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	respBuf.WriteString("Upgrade: websocket\r\n")
	respBuf.WriteString("Connection: Upgrade\r\n")
	fmt.Fprintf(&respBuf, "Sec-WebSocket-Accept: %s\r\n", computeAcceptKey(secKey))
	if negotiatedProto != "" {
		fmt.Fprintf(&respBuf, "Sec-WebSocket-Protocol: %s\r\n", negotiatedProto)
	}
	for k, vals := range responseHeader {
		for _, v := range vals {
			fmt.Fprintf(&respBuf, "%s: %s\r\n", k, v)
		}
	}
	respBuf.WriteString("\r\n")

	if _, err := rw.WriteString(respBuf.String()); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("ws upgrade write 101: %w", err)
	}
	if err := rw.Flush(); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("ws upgrade flush 101: %w", err)
	}

	// Preserve rw.Reader so any frames pipelined immediately after the HTTP upgrade are never dropped.
	return &Conn{
		conn:           netConn,
		br:             rw.Reader,
		isClient:       false,
		maxMessageSize: o.MaxMessageSize,
		subprotocol:    negotiatedProto,
	}, nil
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	return c.conn.SetWriteDeadline(t)
}

// ReadMessage reads the next complete data message (OpcodeText or OpcodeBinary),
// automatically handling fragmented continuations, Ping->Pong echoes, and Close frames.
func (c *Conn) ReadMessage() (byte, []byte, error) {
	var msgOpcode byte
	var payload []byte
	inFragment := false

	for {
		fin, rsv, opcode, data, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		if rsv != 0 {
			_ = c.WriteClose(CloseProtocolError, "non-zero RSV bits")
			return 0, nil, errors.New("ws: non-zero RSV bits")
		}

		// Control frames (0x8..0xF): must not be fragmented and payload <= 125 bytes.
		if opcode&0x8 != 0 {
			if !fin {
				_ = c.WriteClose(CloseProtocolError, "fragmented control frame")
				return 0, nil, errors.New("ws: fragmented control frame")
			}
			switch opcode {
			case OpcodePing:
				_ = c.writeFrame(OpcodePong, data)
				continue
			case OpcodePong:
				continue
			case OpcodeClose:
				code, reason, parseErr := parseClosePayload(data)
				if parseErr != nil {
					_ = c.WriteClose(CloseProtocolError, "invalid close payload")
					return 0, nil, parseErr
				}
				_ = c.WriteClose(code, "")
				_ = c.Close()
				return OpcodeClose, nil, &CloseError{Code: code, Reason: reason}
			default:
				_ = c.WriteClose(CloseProtocolError, "unknown control opcode")
				return 0, nil, fmt.Errorf("ws: unknown control opcode 0x%x", opcode)
			}
		}

		switch opcode {
		case OpcodeText, OpcodeBinary:
			if inFragment {
				_ = c.WriteClose(CloseProtocolError, "unexpected data opcode during fragment")
				return 0, nil, errors.New("ws: unexpected data frame while fragmented")
			}
			msgOpcode = opcode
			if int64(len(data)) > c.maxMessageSize {
				_ = c.WriteClose(CloseMessageTooBig, "message too large")
				return 0, nil, errors.New("ws: message exceeds max size")
			}
			payload = data
			inFragment = !fin
		case OpcodeCont:
			if !inFragment {
				_ = c.WriteClose(CloseProtocolError, "unexpected continuation frame")
				return 0, nil, errors.New("ws: unexpected continuation frame")
			}
			if int64(len(payload))+int64(len(data)) > c.maxMessageSize {
				_ = c.WriteClose(CloseMessageTooBig, "message too large")
				return 0, nil, errors.New("ws: fragmented message exceeds max size")
			}
			payload = append(payload, data...)
			if fin {
				inFragment = false
			}
		default:
			_ = c.WriteClose(CloseProtocolError, "unknown data opcode")
			return 0, nil, fmt.Errorf("ws: unknown opcode 0x%x", opcode)
		}

		if !inFragment {
			if msgOpcode == OpcodeText && !utf8.Valid(payload) {
				_ = c.WriteClose(CloseInvalidPayload, "invalid utf-8")
				return 0, nil, errors.New("ws: invalid UTF-8 in text message")
			}
			return msgOpcode, payload, nil
		}
	}
}

// ReadJSON reads the next text/binary message and unmarshals JSON into dst.
func (c *Conn) ReadJSON(dst interface{}) error {
	_, data, err := c.ReadMessage()
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

// WriteMessage writes a single unfragmented frame safely under writeMu.
func (c *Conn) WriteMessage(opcode byte, payload []byte) error {
	return c.writeFrame(opcode, payload)
}

// WriteText writes a UTF-8 text frame.
func (c *Conn) WriteText(text string) error {
	return c.writeFrame(OpcodeText, []byte(text))
}

// WriteJSON marshals v to JSON and writes it as a text frame.
func (c *Conn) WriteJSON(v interface{}) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.writeFrame(OpcodeText, raw)
}

// WritePing writes an RFC 6455 Ping control frame (payload <= 125 bytes).
func (c *Conn) WritePing(payload []byte) error {
	if len(payload) > 125 {
		return errors.New("ws: ping payload exceeds 125 bytes")
	}
	return c.writeFrame(OpcodePing, payload)
}

// WriteClose sends an RFC 6455 Close frame at most once.
func (c *Conn) WriteClose(code uint16, reason string) error {
	c.closedMu.Lock()
	if c.closeSent {
		c.closedMu.Unlock()
		return nil
	}
	c.closeSent = true
	c.closedMu.Unlock()

	if len(reason) > 123 {
		reason = reason[:123]
	}
	buf := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(buf[:2], code)
	copy(buf[2:], reason)
	return c.writeFrame(OpcodeClose, buf)
}

// Close closes the underlying TCP/TLS connection.
func (c *Conn) Close() error {
	c.closedMu.Lock()
	if c.closed {
		c.closedMu.Unlock()
		return nil
	}
	c.closed = true
	c.closedMu.Unlock()
	return c.conn.Close()
}

func (c *Conn) readFrame() (fin bool, rsv byte, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, 0, nil, err
	}
	fin = hdr[0]&0x80 != 0
	rsv = (hdr[0] >> 4) & 0x07
	opcode = hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	plen := uint64(hdr[1] & 0x7f)

	// RFC 6455 §5.1: server must reject unmasked client frames; client must reject masked server frames.
	if c.isClient && masked {
		_ = c.WriteClose(CloseProtocolError, "server frame must not be masked")
		return false, 0, 0, nil, errors.New("ws: received masked frame from server")
	}
	if !c.isClient && !masked {
		_ = c.WriteClose(CloseProtocolError, "client frame must be masked")
		return false, 0, 0, nil, errors.New("ws: received unmasked frame from client")
	}

	switch plen {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, 0, nil, err
		}
		plen = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, 0, nil, err
		}
		if ext[0]&0x80 != 0 {
			_ = c.WriteClose(CloseProtocolError, "64-bit length MSB set")
			return false, 0, 0, nil, errors.New("ws: invalid 64-bit frame length (MSB set)")
		}
		plen = binary.BigEndian.Uint64(ext[:])
	}

	if opcode&0x8 != 0 && plen > 125 {
		_ = c.WriteClose(CloseProtocolError, "control frame exceeds 125 bytes")
		return false, 0, 0, nil, errors.New("ws: control frame payload exceeds 125 bytes")
	}
	if plen > uint64(c.maxMessageSize) {
		_ = c.WriteClose(CloseMessageTooBig, "frame exceeds max size")
		return false, 0, 0, nil, errors.New("ws: frame exceeds max message size")
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, 0, nil, err
		}
	}

	payload = make([]byte, plen)
	if plen > 0 {
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return fin, rsv, opcode, payload, nil
}

func (c *Conn) writeFrame(opcode byte, payload []byte) error {
	c.closedMu.Lock()
	if c.closed {
		c.closedMu.Unlock()
		return ErrClosed
	}
	c.closedMu.Unlock()

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	n := 2
	maskBit := byte(0)
	if c.isClient {
		maskBit = 0x80
	}
	plen := len(payload)
	switch {
	case plen < 126:
		hdr[1] = maskBit | byte(plen)
	case plen <= 0xffff:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(plen))
		n = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(plen))
		n = 10
	}

	var body []byte
	if c.isClient {
		var maskKey [4]byte
		if _, err := io.ReadFull(rand.Reader, maskKey[:]); err != nil {
			return err
		}
		copy(hdr[n:n+4], maskKey[:])
		n += 4
		body = make([]byte, plen)
		for i := range payload {
			body[i] = payload[i] ^ maskKey[i&3]
		}
	} else {
		body = payload
	}

	frame := make([]byte, n+len(body))
	copy(frame[:n], hdr[:n])
	copy(frame[n:], body)
	_, err := c.conn.Write(frame)
	return err
}

func computeAcceptKey(secKey string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, secKey+wsMagicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}

func negotiateSubprotocol(clientHeader string, serverSupported []string) string {
	if len(serverSupported) == 0 || strings.TrimSpace(clientHeader) == "" {
		return ""
	}
	want := make(map[string]bool, len(serverSupported))
	for _, s := range serverSupported {
		want[strings.TrimSpace(s)] = true
	}
	for _, part := range strings.Split(clientHeader, ",") {
		p := strings.TrimSpace(part)
		if want[p] {
			return p
		}
	}
	return ""
}

func parseClosePayload(data []byte) (uint16, string, error) {
	if len(data) == 0 {
		return CloseNormalClosure, "", nil
	}
	if len(data) == 1 {
		return 0, "", errors.New("ws: invalid 1-byte close payload")
	}
	code := binary.BigEndian.Uint16(data[:2])
	if !isValidCloseCode(code) {
		return 0, "", fmt.Errorf("ws: invalid close code %d", code)
	}
	reason := string(data[2:])
	if !utf8.ValidString(reason) {
		return 0, "", errors.New("ws: invalid UTF-8 in close reason")
	}
	return code, reason, nil
}

func isValidCloseCode(code uint16) bool {
	switch {
	case code >= 1000 && code <= 1003:
		return true
	case code >= 1007 && code <= 1011:
		return true
	case code >= 3000 && code <= 4999:
		return true
	default:
		return false
	}
}
