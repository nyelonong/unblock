package cdp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ProtocolError represents a JSON-RPC error returned by Chrome DevTools.
type ProtocolError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    string `json:"data,omitempty"`
}

func (e *ProtocolError) Error() string {
	if e.Data != "" {
		return fmt.Sprintf("cdp: %s (code %d: %s)", e.Message, e.Code, e.Data)
	}
	return fmt.Sprintf("cdp: %s (code %d)", e.Message, e.Code)
}

// Event is an asynchronous CDP notification emitted by the browser or target.
type Event struct {
	SessionID string
	Method    string
	Params    json.RawMessage
}

// Discover resolves an HTTP debug base URL (such as "http://127.0.0.1:9222")
// to its WebSocket debugger URL via /json/version. ws:// and wss:// URLs are
// returned unchanged. When remote Chrome reports a different host (e.g. inside
// a container), the discovered URL's host is rewritten to match debugURL.
func Discover(ctx context.Context, debugURL string) (string, error) {
	trimmed := strings.TrimSpace(debugURL)
	if trimmed == "" {
		return "", errors.New("cdp: empty debug URL")
	}
	lower := strings.ToLower(trimmed)
	if strings.HasPrefix(lower, "ws://") || strings.HasPrefix(lower, "wss://") {
		return trimmed, nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "http://" + trimmed
	}

	base, err := neturl.Parse(trimmed)
	if err != nil || base.Host == "" {
		return "", fmt.Errorf("cdp: invalid debug URL %q", debugURL)
	}

	verURL := *base
	verURL.Path = strings.TrimRight(base.Path, "/") + "/json/version"
	verURL.RawQuery = ""
	verURL.Fragment = ""

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, verURL.String(), nil)
	if err != nil {
		return "", err
	}
	hc := &http.Client{Timeout: 10 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		return "", fmt.Errorf("cdp: discover %s: %w", verURL.String(), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cdp: discover %s returned HTTP %d", verURL.String(), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("cdp: read /json/version: %w", err)
	}

	var info struct {
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.Unmarshal(body, &info); err != nil {
		return "", fmt.Errorf("cdp: parse /json/version: %w", err)
	}
	if info.WebSocketDebuggerURL == "" {
		return "", errors.New("cdp: /json/version missing webSocketDebuggerUrl")
	}

	wsU, err := neturl.Parse(info.WebSocketDebuggerURL)
	if err != nil {
		return "", fmt.Errorf("cdp: invalid webSocketDebuggerUrl %q: %w", info.WebSocketDebuggerURL, err)
	}
	if wsU.Host != base.Host {
		wsU.Host = base.Host
	}
	return wsU.String(), nil
}

type rpcRequest struct {
	ID        int64  `json:"id"`
	SessionID string `json:"sessionId,omitempty"`
	Method    string `json:"method"`
	Params    any    `json:"params,omitempty"`
}

type rpcResponse struct {
	result json.RawMessage
	err    error
}

type subscriber struct {
	sessionID string
	ch        chan Event
}

// Conn manages a multiplexed CDP JSON-RPC session over a single WebSocket.
type Conn struct {
	ws *wsConn

	nextID  atomic.Int64
	nextSub atomic.Uint64

	mu      sync.Mutex
	pending map[int64]chan rpcResponse
	subs    map[uint64]*subscriber

	closed    chan struct{}
	closeOnce sync.Once
}

// Dial connects to a browser WebSocket endpoint (discovering via /json/version
// when debugURL is an HTTP URL).
func Dial(ctx context.Context, debugURL string) (*Conn, error) {
	wsURL, err := Discover(ctx, debugURL)
	if err != nil {
		return nil, err
	}
	ws, err := dialWS(ctx, wsURL)
	if err != nil {
		return nil, err
	}
	c := &Conn{
		ws:      ws,
		pending: make(map[int64]chan rpcResponse),
		subs:    make(map[uint64]*subscriber),
		closed:  make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func (c *Conn) readLoop() {
	defer func() {
		_ = c.Close()
	}()

	for {
		raw, err := c.ws.ReadMessage()
		if err != nil {
			return
		}
		var env struct {
			ID        *int64          `json:"id"`
			SessionID string          `json:"sessionId"`
			Method    string          `json:"method"`
			Params    json.RawMessage `json:"params"`
			Result    json.RawMessage `json:"result"`
			Error     *ProtocolError  `json:"error"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			continue
		}

		if env.ID != nil {
			c.mu.Lock()
			ch := c.pending[*env.ID]
			delete(c.pending, *env.ID)
			c.mu.Unlock()

			if ch != nil {
				var res rpcResponse
				if env.Error != nil {
					res.err = env.Error
				} else {
					res.result = env.Result
				}
				select {
				case ch <- res:
				default:
				}
			}
			continue
		}

		if env.Method == "" {
			continue
		}
		ev := Event{
			SessionID: env.SessionID,
			Method:    env.Method,
			Params:    env.Params,
		}

		c.mu.Lock()
		targets := make([]chan Event, 0, len(c.subs))
		for _, s := range c.subs {
			if s.sessionID == "" || s.sessionID == env.SessionID {
				targets = append(targets, s.ch)
			}
		}
		c.mu.Unlock()

		for _, ch := range targets {
			select {
			case ch <- ev:
			default:
			}
		}
	}
}

// Call invokes a CDP method on sessionID (or the browser target when empty)
// and unmarshals the JSON result into result when non-nil.
func (c *Conn) Call(ctx context.Context, sessionID, method string, params, result any) error {
	id := c.nextID.Add(1)
	raw, err := json.Marshal(rpcRequest{
		ID:        id,
		SessionID: sessionID,
		Method:    method,
		Params:    params,
	})
	if err != nil {
		return err
	}

	ch := make(chan rpcResponse, 1)
	c.mu.Lock()
	select {
	case <-c.closed:
		c.mu.Unlock()
		return net.ErrClosed
	default:
	}
	c.pending[id] = ch
	c.mu.Unlock()

	if err := c.ws.WriteText(raw); err != nil {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return err
	}

	select {
	case res := <-ch:
		if res.err != nil {
			return res.err
		}
		if result != nil && len(res.result) > 0 {
			if err := json.Unmarshal(res.result, result); err != nil {
				return fmt.Errorf("cdp: decode %s result: %w", method, err)
			}
		}
		return nil
	case <-c.closed:
		return net.ErrClosed
	case <-ctx.Done():
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
		return ctx.Err()
	}
}

// Subscribe returns a buffered channel receiving CDP events for sessionID (or
// all sessions when sessionID is empty) and an unsubscribe function.
func (c *Conn) Subscribe(sessionID string) (<-chan Event, func()) {
	subID := c.nextSub.Add(1)
	ch := make(chan Event, 256)

	c.mu.Lock()
	c.subs[subID] = &subscriber{sessionID: sessionID, ch: ch}
	c.mu.Unlock()

	unsub := func() {
		c.mu.Lock()
		delete(c.subs, subID)
		c.mu.Unlock()
	}
	return ch, unsub
}

// Closed returns a channel closed when the underlying WebSocket connection closes.
func (c *Conn) Closed() <-chan struct{} { return c.closed }

// Close terminates the underlying WebSocket connection and fails pending calls.
func (c *Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		err = c.ws.Close()
		c.mu.Lock()
		for id, ch := range c.pending {
			select {
			case ch <- rpcResponse{err: net.ErrClosed}:
			default:
			}
			delete(c.pending, id)
		}
		c.mu.Unlock()
	})
	return err
}
