// Package cdp implements a minimal, standard-library-only Chrome DevTools
// Protocol (CDP) client and net/http.RoundTripper.
package cdp

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"strings"
	"sync"
)

const (
	wsGUID       = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	maxWSMessage = 64 << 20 // 64 MiB safety cap per WebSocket message
)

type wsConn struct {
	raw       net.Conn
	br        *bufio.Reader
	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    chan struct{}
}

func dialWS(ctx context.Context, rawURL string) (*wsConn, error) {
	u, err := neturl.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("cdp: invalid websocket url %q: %w", rawURL, err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("cdp: unsupported websocket scheme %q", u.Scheme)
	}
	host := u.Host
	if u.Port() == "" {
		if scheme == "wss" {
			host = net.JoinHostPort(u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(u.Hostname(), "80")
		}
	}

	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("cdp: dial %s: %w", host, err)
	}

	stopCancel := context.AfterFunc(ctx, func() {
		_ = raw.Close()
	})
	defer stopCancel()

	if scheme == "wss" {
		tlsConn := tls.Client(raw, &tls.Config{ServerName: u.Hostname()})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("cdp: tls handshake %s: %w", host, err)
		}
		raw = tlsConn
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("cdp: websocket key: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	reqURI := u.RequestURI()
	if reqURI == "" {
		reqURI = "/"
	}
	handshake := fmt.Sprintf(
		"GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		reqURI, u.Host, key,
	)
	if _, err := io.WriteString(raw, handshake); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("cdp: write upgrade: %w", err)
	}

	br := bufio.NewReaderSize(raw, 64*1024)
	req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		_ = raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("cdp: read upgrade response: %w", err)
	}
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = raw.Close()
		return nil, fmt.Errorf("cdp: websocket upgrade failed: HTTP %d", resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		_ = raw.Close()
		return nil, errors.New("cdp: missing Upgrade: websocket header")
	}
	if resp.Header.Get("Sec-WebSocket-Accept") != wsAcceptKey(key) {
		_ = raw.Close()
		return nil, errors.New("cdp: invalid Sec-WebSocket-Accept header")
	}

	return &wsConn{
		raw:    raw,
		br:     br,
		closed: make(chan struct{}),
	}, nil
}

func wsAcceptKey(key string) string {
	h := sha1.Sum([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h[:])
}

func (w *wsConn) WriteText(payload []byte) error {
	return w.writeFrame(0x1, payload)
}

func (w *wsConn) writeFrame(opcode byte, payload []byte) error {
	w.writeMu.Lock()
	defer w.writeMu.Unlock()

	select {
	case <-w.closed:
		return net.ErrClosed
	default:
	}

	n := len(payload)
	var hdrLen int
	switch {
	case n < 126:
		hdrLen = 2
	case n <= 65535:
		hdrLen = 4
	default:
		hdrLen = 10
	}

	frame := make([]byte, hdrLen+4+n)
	frame[0] = 0x80 | (opcode & 0x0f)
	switch {
	case n < 126:
		frame[1] = 0x80 | byte(n)
	case n <= 65535:
		frame[1] = 0x80 | 126
		binary.BigEndian.PutUint16(frame[2:4], uint16(n))
	default:
		frame[1] = 0x80 | 127
		binary.BigEndian.PutUint64(frame[2:10], uint64(n))
	}

	mask := frame[hdrLen : hdrLen+4]
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	body := frame[hdrLen+4:]
	for i := 0; i < n; i++ {
		body[i] = payload[i] ^ mask[i&3]
	}

	_, err := w.raw.Write(frame)
	return err
}

func (w *wsConn) ReadMessage() ([]byte, error) {
	var msg []byte
	inFrag := false

	for {
		fin, opcode, payload, err := w.readFrame()
		if err != nil {
			return nil, err
		}

		switch opcode {
		case 0x8: // Close
			return nil, io.EOF
		case 0x9: // Ping
			_ = w.writeFrame(0xA, payload)
			continue
		case 0xA: // Pong
			continue
		case 0x1, 0x2: // Text / Binary
			if inFrag {
				return nil, errors.New("cdp: unexpected data frame inside fragmented message")
			}
			if fin {
				return payload, nil
			}
			msg = append(msg, payload...)
			inFrag = true
		case 0x0: // Continuation
			if !inFrag {
				return nil, errors.New("cdp: unexpected continuation frame")
			}
			if len(msg)+len(payload) > maxWSMessage {
				return nil, fmt.Errorf("cdp: websocket message exceeds %d bytes", maxWSMessage)
			}
			msg = append(msg, payload...)
			if fin {
				return msg, nil
			}
		default:
			return nil, fmt.Errorf("cdp: unsupported websocket opcode 0x%x", opcode)
		}
	}
}

func (w *wsConn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(w.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0f
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)

	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(w.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > maxWSMessage {
		return false, 0, nil, fmt.Errorf("cdp: websocket frame exceeds %d bytes", maxWSMessage)
	}

	var mask [4]byte
	if masked {
		if _, err = io.ReadFull(w.br, mask[:]); err != nil {
			return false, 0, nil, err
		}
	}

	if length > 0 {
		payload = make([]byte, length)
		if _, err = io.ReadFull(w.br, payload); err != nil {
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

func (w *wsConn) Close() error {
	var closeErr error
	w.closeOnce.Do(func() {
		_ = w.writeFrame(0x8, nil)
		close(w.closed)
		closeErr = w.raw.Close()
	})
	return closeErr
}
