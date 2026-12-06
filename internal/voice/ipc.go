package voice

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Epoch-framed AF_UNIX binary wire protocol constants (RFC-0034 §4.3).
// Header: 11 bytes = kind(u8) + epoch(u32 BE) + seq(u32 BE) + len(u16 BE).
const (
	FrameHeaderSize = 11
	MaxFramePayload = 32768

	FrameKindControl  uint8 = 1 // JSON control frame
	FrameKindRXPCM16k uint8 = 2 // 16kHz s16le mono PCM (helper -> Go)
	FrameKindTXPCM24k uint8 = 3 // 24kHz s16le mono PCM (Go -> helper)
	FrameKindTXCredit uint8 = 4 // Pull-credit grant from CoreAudio IOProc (helper -> Go)
)

// WireFrame is a single epoch-tagged packet on the helper AF_UNIX socket.
type WireFrame struct {
	Kind    uint8
	Epoch   uint32
	Seq     uint32
	Payload []byte
}

// WriteWireFrame writes an 11-byte framed packet to w.
func WriteWireFrame(w io.Writer, f WireFrame) error {
	if len(f.Payload) > MaxFramePayload {
		return fmt.Errorf("wire frame payload %d exceeds %d", len(f.Payload), MaxFramePayload)
	}
	var hdr [FrameHeaderSize]byte
	hdr[0] = f.Kind
	binary.BigEndian.PutUint32(hdr[1:5], f.Epoch)
	binary.BigEndian.PutUint32(hdr[5:9], f.Seq)
	binary.BigEndian.PutUint16(hdr[9:11], uint16(len(f.Payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(f.Payload) > 0 {
		if _, err := w.Write(f.Payload); err != nil {
			return err
		}
	}
	return nil
}

// ReadWireFrame reads the next 11-byte framed packet from r.
func ReadWireFrame(r io.Reader) (WireFrame, error) {
	var hdr [FrameHeaderSize]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return WireFrame{}, err
	}
	plen := int(binary.BigEndian.Uint16(hdr[9:11]))
	if plen > MaxFramePayload {
		return WireFrame{}, fmt.Errorf("wire frame payload %d exceeds %d", plen, MaxFramePayload)
	}
	var payload []byte
	if plen > 0 {
		payload = make([]byte, plen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return WireFrame{}, err
		}
	}
	return WireFrame{
		Kind:    hdr[0],
		Epoch:   binary.BigEndian.Uint32(hdr[1:5]),
		Seq:     binary.BigEndian.Uint32(hdr[5:9]),
		Payload: payload,
	}, nil
}

// =========================================================================
// Worker Control Socket IPC (<vault>/private/voice/run/<call-id>.sock, 0600)
// =========================================================================

// ControlRequest is sent over <call-id>.sock by CLI, :4242 UI, or :4243 Twilio ingress.
type ControlRequest struct {
	Op           string       `json:"op"` // "status", "listen", "steer", "answer_prompt", "takeover", "hangup", "dtmf"
	Token        string       `json:"token,omitempty"`
	Enabled      bool         `json:"enabled,omitempty"`
	Text         string       `json:"text,omitempty"`
	ToolCallID   string       `json:"toolCallId,omitempty"`
	Option       string       `json:"option,omitempty"`
	HandoverMode HandoverMode `json:"handoverMode,omitempty"`
	Digits       string       `json:"digits,omitempty"`
}

// ControlResponse is returned over <call-id>.sock.
type ControlResponse struct {
	OK     bool        `json:"ok"`
	Error  string      `json:"error,omitempty"`
	Record *CallRecord `json:"record,omitempty"`
	Detail string      `json:"detail,omitempty"`
}

// ControlHandler handles authenticated same-UID control commands on a running worker.
type ControlHandler func(ctx context.Context, req ControlRequest) ControlResponse

// StartControlServer binds a 0600 AF_UNIX socket verified by same-UID peer credentials.
func StartControlServer(ctx context.Context, sockPath string, handler ControlHandler) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(sockPath), 0o700); err != nil {
		return nil, err
	}
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, err
	}

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleControlConn(ctx, conn, handler)
		}
	}()
	return ln, nil
}

func handleControlConn(ctx context.Context, conn net.Conn, handler ControlHandler) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := VerifySameUIDPeer(conn); err != nil {
		_ = json.NewEncoder(conn).Encode(ControlResponse{OK: false, Error: err.Error()})
		return
	}
	br := bufio.NewReader(io.LimitReader(conn, 64*1024))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		_ = json.NewEncoder(conn).Encode(ControlResponse{OK: false, Error: err.Error()})
		return
	}
	var req ControlRequest
	if err := json.Unmarshal(line, &req); err != nil {
		_ = json.NewEncoder(conn).Encode(ControlResponse{OK: false, Error: fmt.Sprintf("invalid json: %v", err)})
		return
	}
	resp := handler(ctx, req)
	raw, _ := json.Marshal(resp)
	_, _ = conn.Write(append(raw, '\n'))
}

// SendControlCommand sends a single JSON request over <call-id>.sock and parses ControlResponse.
func SendControlCommand(vaultDir, callID string, req ControlRequest) (ControlResponse, error) {
	cid := strings.TrimSpace(callID)
	if req.Token == "" {
		if rawTok, err := os.ReadFile(ControlTokenPath(vaultDir, cid)); err == nil {
			req.Token = strings.TrimSpace(string(rawTok))
		}
	}
	sockPath := ControlSocketPath(vaultDir, cid)
	conn, err := net.DialTimeout("unix", sockPath, 3*time.Second)
	if err != nil {
		return ControlResponse{}, fmt.Errorf("connect call worker %s: %w", callID, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	raw, err := json.Marshal(req)
	if err != nil {
		return ControlResponse{}, err
	}
	if _, err := conn.Write(append(raw, '\n')); err != nil {
		return ControlResponse{}, err
	}
	br := bufio.NewReader(io.LimitReader(conn, 64*1024))
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return ControlResponse{}, err
	}
	var resp ControlResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return ControlResponse{}, fmt.Errorf("decode worker response: %w", err)
	}
	if !resp.OK {
		return resp, errors.New(resp.Error)
	}
	return resp, nil
}
