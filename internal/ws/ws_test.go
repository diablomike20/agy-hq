package ws

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDialAndUpgradeEchoAndBinary(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Test-Auth") != "secret-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := Upgrade(w, r, nil, &Options{Subprotocols: []string{"gemini.v1"}})
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			op, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(op, data); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "wss://" + strings.TrimPrefix(srv.URL, "https://")
	hdr := http.Header{"X-Test-Auth": []string{"secret-key"}}
	client, resp, err := Dial(context.Background(), wsURL, hdr, &Options{
		TLSConfig:    &tls.Config{InsecureSkipVerify: true}, // test self-signed cert
		Subprotocols: []string{"gemini.v1"},
	})
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}
	if client.Subprotocol() != "gemini.v1" {
		t.Fatalf("expected subprotocol gemini.v1, got %q", client.Subprotocol())
	}

	if err := client.WriteText("hello gemini live"); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	op, msg, err := client.ReadMessage()
	if err != nil || op != OpcodeText || string(msg) != "hello gemini live" {
		t.Fatalf("echo text mismatch: op=%d msg=%q err=%v", op, string(msg), err)
	}

	// Large binary payload (> 65535 bytes exercises 64-bit length framing).
	big := make([]byte, 70000)
	for i := range big {
		big[i] = byte(i % 251)
	}
	if err := client.WriteMessage(OpcodeBinary, big); err != nil {
		t.Fatalf("WriteMessage big: %v", err)
	}
	op, echoed, err := client.ReadMessage()
	if err != nil || op != OpcodeBinary || len(echoed) != len(big) {
		t.Fatalf("echo big mismatch: op=%d len=%d err=%v", op, len(echoed), err)
	}
	for i := range big {
		if echoed[i] != big[i] {
			t.Fatalf("byte %d mismatch", i)
		}
	}

	if err := client.WritePing([]byte("keepalive")); err != nil {
		t.Fatalf("WritePing: %v", err)
	}
	if err := client.WriteClose(CloseNormalClosure, "done"); err != nil {
		t.Fatalf("WriteClose: %v", err)
	}
}

func TestFragmentedReassemblyAndMaxMessageSize(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, nil, &Options{MaxMessageSize: 32})
		if err != nil {
			return
		}
		defer conn.Close()
		// Send a valid fragmented text message ("hello " + "world") across 2 raw frames.
		// Frame 1: FIN=0, OpcodeText, "hello "
		f1 := append([]byte{OpcodeText, 6}, []byte("hello ")...)
		// Interleaved Ping control frame (RFC 6455 §5.4)
		fPing := append([]byte{0x80 | OpcodePing, 2}, []byte("hi")...)
		// Frame 2: FIN=1, OpcodeCont, "world"
		f2 := append([]byte{0x80 | OpcodeCont, 5}, []byte("world")...)
		_, _ = conn.conn.Write(f1)
		_, _ = conn.conn.Write(fPing)
		_, _ = conn.conn.Write(f2)

		// Now send an oversized fragmented message exceeding client's 16-byte limit.
		over1 := append([]byte{OpcodeBinary, 10}, make([]byte, 10)...)
		over2 := append([]byte{0x80 | OpcodeCont, 10}, make([]byte, 10)...)
		_, _ = conn.conn.Write(over1)
		_, _ = conn.conn.Write(over2)
		time.Sleep(50 * time.Millisecond)
	}))
	defer srv.Close()

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	client, _, err := Dial(context.Background(), wsURL, nil, &Options{MaxMessageSize: 16})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	op, data, err := client.ReadMessage()
	if err != nil || op != OpcodeText || string(data) != "hello world" {
		t.Fatalf("expected fragmented 'hello world', got op=%d data=%q err=%v", op, string(data), err)
	}

	if _, _, err := client.ReadMessage(); err == nil {
		t.Fatal("expected max message size error on oversized fragmented message")
	}
}

func TestProtocolValidationAndConcurrentWrites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, nil, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		mode := r.URL.Query().Get("mode")
		switch mode {
		case "bad_utf8":
			frame := []byte{0x80 | OpcodeText, 2, 0xff, 0xfe}
			_, _ = conn.conn.Write(frame)
			return
		case "rsv":
			frame := []byte{0x80 | 0x40 | OpcodeText, 1, 'a'}
			_, _ = conn.conn.Write(frame)
			return
		case "masked_server":
			frame := []byte{0x80 | OpcodeText, 0x80 | 1, 1, 2, 3, 4, 'a' ^ 1}
			_, _ = conn.conn.Write(frame)
			return
		case "close_echo":
			buf := make([]byte, 2+4)
			binary.BigEndian.PutUint16(buf[:2], CloseGoingAway)
			copy(buf[2:], "bye!")
			_ = conn.writeFrame(OpcodeClose, buf)
			return
		}
		for {
			op, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			_ = conn.WriteMessage(op, data)
		}
	}))
	defer srv.Close()

	base := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	for _, tc := range []string{"bad_utf8", "rsv", "masked_server"} {
		c, _, err := Dial(context.Background(), base+"?mode="+tc, nil, nil)
		if err != nil {
			t.Fatalf("Dial %s: %v", tc, err)
		}
		if _, _, err := c.ReadMessage(); err == nil {
			t.Fatalf("expected error for mode %s", tc)
		}
		_ = c.Close()
	}

	cClose, _, err := Dial(context.Background(), base+"?mode=close_echo", nil, nil)
	if err != nil {
		t.Fatalf("Dial close_echo: %v", err)
	}
	_, _, err = cClose.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != CloseGoingAway || ce.Reason != "bye!" {
		t.Fatalf("expected CloseError 1001 'bye!', got %v", err)
	}
	_ = cClose.Close()

	// Concurrent writes race test.
	cConc, _, err := Dial(context.Background(), base, nil, nil)
	if err != nil {
		t.Fatalf("Dial concurrent: %v", err)
	}
	defer cConc.Close()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = cConc.WriteJSON(map[string]int{"i": idx})
		}(i)
	}
	wg.Wait()
	for i := 0; i < 8; i++ {
		var m map[string]int
		if err := cConc.ReadJSON(&m); err != nil {
			t.Fatalf("ReadJSON %d: %v", i, err)
		}
	}
}
