package cdp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type testWSConn struct {
	raw net.Conn
	br  *bufio.Reader
	mu  sync.Mutex
}

func upgradeTestWS(w http.ResponseWriter, r *http.Request) (*testWSConn, error) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		return nil, errors.New("hijack unsupported")
	}
	raw, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	key := r.Header.Get("Sec-WebSocket-Key")
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + wsAcceptKey(key) + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return &testWSConn{raw: raw, br: rw.Reader}, nil
}

func (c *testWSConn) ReadFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(c.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}
	if length > 0 {
		payload = make([]byte, length)
		if _, err = io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i&3]
			}
		}
	}
	return fin, opcode, payload, nil
}

func (c *testWSConn) WriteFrame(fin bool, opcode byte, payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	b0 := opcode & 0x0f
	if fin {
		b0 |= 0x80
	}
	n := len(payload)
	var hdr []byte
	switch {
	case n < 126:
		hdr = []byte{b0, byte(n)}
	case n <= 65535:
		hdr = make([]byte, 4)
		hdr[0] = b0
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
	default:
		hdr = make([]byte, 10)
		hdr[0] = b0
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
	}
	if _, err := c.raw.Write(hdr); err != nil {
		return err
	}
	if n > 0 {
		_, err := c.raw.Write(payload)
		return err
	}
	return nil
}

func (c *testWSConn) WriteText(payload []byte) error {
	return c.WriteFrame(true, 0x1, payload)
}

func (c *testWSConn) Close() error { return c.raw.Close() }

func TestWSFrameLengthsAndRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgradeTestWS(w, r)
		if err != nil {
			return
		}
		defer ws.Close()
		for {
			_, op, payload, err := ws.ReadFrame()
			if err != nil || op == 0x8 {
				return
			}
			if op == 0x1 {
				if err := ws.WriteText(payload); err != nil {
					return
				}
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := dialWS(ctx, wsURL)
	if err != nil {
		t.Fatalf("dialWS: %v", err)
	}
	defer client.Close()

	for _, size := range []int{12, 4096, 128 * 1024} {
		msg := bytes.Repeat([]byte("a"), size)
		if err := client.WriteText(msg); err != nil {
			t.Fatalf("WriteText(%d): %v", size, err)
		}
		got, err := client.ReadMessage()
		if err != nil {
			t.Fatalf("ReadMessage(%d): %v", size, err)
		}
		if !bytes.Equal(got, msg) {
			t.Fatalf("echo(%d) len=%d, want %d", size, len(got), len(msg))
		}
	}
}

func TestWSFragmentedMessageWithInterleavedPingAndClose(t *testing.T) {
	pongCh := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgradeTestWS(w, r)
		if err != nil {
			return
		}
		defer ws.Close()

		_ = ws.WriteFrame(false, 0x1, []byte("hello "))
		_ = ws.WriteFrame(true, 0x9, []byte("ping-1"))
		_ = ws.WriteFrame(true, 0x0, []byte("world"))

		for {
			_, op, payload, err := ws.ReadFrame()
			if err != nil {
				return
			}
			if op == 0xA {
				pongCh <- payload
				_ = ws.WriteFrame(true, 0x8, nil)
				return
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := dialWS(ctx, wsURL)
	if err != nil {
		t.Fatalf("dialWS: %v", err)
	}
	defer client.Close()

	msg, err := client.ReadMessage()
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if string(msg) != "hello world" {
		t.Fatalf("fragmented msg = %q, want %q", msg, "hello world")
	}

	select {
	case p := <-pongCh:
		if string(p) != "ping-1" {
			t.Fatalf("pong payload = %q, want ping-1", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server never received pong")
	}

	if _, err := client.ReadMessage(); !errors.Is(err, io.EOF) {
		t.Fatalf("after server close err = %v, want io.EOF", err)
	}
}
