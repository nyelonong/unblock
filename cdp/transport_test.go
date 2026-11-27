package cdp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type mockCall struct {
	SessionID string
	Method    string
	Params    json.RawMessage
}

type mockCDP struct {
	srv *httptest.Server

	mu            sync.Mutex
	calls         []mockCall
	onNavigate    func(ws *testWSConn, sessionID, url string)
	domHTML       string
	xhrBody       string
	xhrBase64     bool
	cookies       []cdpCookie
	userAgent     string
	nextTargetID  atomic.Int64
	nextSessionID atomic.Int64
	nextContextID atomic.Int64
}

func newMockCDP(t *testing.T) *mockCDP {
	t.Helper()
	m := &mockCDP{
		domHTML:   "<html><body><h1>Rendered</h1></body></html>",
		xhrBody:   `{"items":[{"id":1}]}`,
		userAgent: "Mozilla/5.0 TestChrome/133.0.0.0",
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/json/version", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Intentionally return a different host to exercise Discover's host rewrite.
		_, _ = fmt.Fprintf(w, `{"webSocketDebuggerUrl":"ws://172.17.0.2:9222/devtools/browser/abc"}`)
	})
	mux.HandleFunc("/devtools/browser/abc", func(w http.ResponseWriter, r *http.Request) {
		ws, err := upgradeTestWS(w, r)
		if err != nil {
			return
		}
		defer ws.Close()
		m.serveWS(ws)
	})
	m.srv = httptest.NewServer(mux)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockCDP) serveWS(ws *testWSConn) {
	for {
		_, op, raw, err := ws.ReadFrame()
		if err != nil || op == 0x8 {
			return
		}
		if op != 0x1 {
			continue
		}
		var req struct {
			ID        int64           `json:"id"`
			SessionID string          `json:"sessionId"`
			Method    string          `json:"method"`
			Params    json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			continue
		}

		m.mu.Lock()
		m.calls = append(m.calls, mockCall{SessionID: req.SessionID, Method: req.Method, Params: req.Params})
		domHTML := m.domHTML
		xhrBody := m.xhrBody
		xhrB64 := m.xhrBase64
		cookies := m.cookies
		ua := m.userAgent
		navFn := m.onNavigate
		m.mu.Unlock()

		var res any
		switch req.Method {
		case "Target.createBrowserContext":
			res = map[string]any{"browserContextId": fmt.Sprintf("ctx-%d", m.nextContextID.Add(1))}
		case "Target.disposeBrowserContext":
			res = map[string]any{}
		case "Target.createTarget":
			res = map[string]any{"targetId": fmt.Sprintf("tgt-%d", m.nextTargetID.Add(1))}
		case "Target.closeTarget":
			res = map[string]any{"success": true}
		case "Target.attachToTarget":
			res = map[string]any{"sessionId": fmt.Sprintf("sess-%d", m.nextSessionID.Add(1))}
		case "Page.enable", "Network.enable", "Fetch.enable", "Fetch.failRequest", "Fetch.continueRequest", "Emulation.setUserAgentOverride", "Network.setExtraHTTPHeaders":
			res = map[string]any{}
		case "Page.navigate":
			var p struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(req.Params, &p)
			res = map[string]any{"frameId": "frame-1", "loaderId": "loader-1"}
			reply, _ := json.Marshal(map[string]any{"id": req.ID, "result": res})
			if err := ws.WriteText(reply); err != nil {
				return
			}
			if navFn != nil {
				go navFn(ws, req.SessionID, p.URL)
			}
			continue
		case "DOM.getDocument":
			res = map[string]any{"root": map[string]any{"nodeId": 42}}
		case "DOM.getOuterHTML":
			res = map[string]any{"outerHTML": domHTML}
		case "Network.getResponseBody":
			body := xhrBody
			if xhrB64 {
				body = base64.StdEncoding.EncodeToString([]byte(xhrBody))
			}
			res = map[string]any{"body": body, "base64Encoded": xhrB64}
		case "Network.getCookies":
			res = map[string]any{"cookies": cookies}
		case "Browser.getVersion":
			res = map[string]any{"userAgent": ua}
		default:
			res = map[string]any{}
		}

		reply, _ := json.Marshal(map[string]any{"id": req.ID, "result": res})
		if err := ws.WriteText(reply); err != nil {
			return
		}
	}
}

func (m *mockCDP) emit(ws *testWSConn, sessionID, method string, params any) {
	msg, _ := json.Marshal(map[string]any{
		"sessionId": sessionID,
		"method":    method,
		"params":    params,
	})
	_ = ws.WriteText(msg)
}

func (m *mockCDP) recordedMethods() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.calls))
	for i, c := range m.calls {
		out[i] = c.Method
	}
	return out
}

func (m *mockCDP) callsFor(method string) []mockCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []mockCall
	for _, c := range m.calls {
		if c.Method == method {
			out = append(out, c)
		}
	}
	return out
}

func TestDiscoverAndDial(t *testing.T) {
	m := newMockCDP(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL, err := Discover(ctx, m.srv.URL)
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	wantHost := strings.TrimPrefix(m.srv.URL, "http://")
	if wsURL != "ws://"+wantHost+"/devtools/browser/abc" {
		t.Fatalf("Discover = %q, want host rewritten to %s", wsURL, wantHost)
	}

	conn, err := Dial(ctx, m.srv.URL)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	var ver struct {
		UserAgent string `json:"userAgent"`
	}
	if err := conn.Call(ctx, "", "Browser.getVersion", nil, &ver); err != nil {
		t.Fatalf("Browser.getVersion: %v", err)
	}
	if ver.UserAgent != m.userAgent {
		t.Errorf("UserAgent = %q, want %q", ver.UserAgent, m.userAgent)
	}
}

func TestTransportDOMModeWithStdHTTPClient(t *testing.T) {
	m := newMockCDP(t)
	m.onNavigate = func(ws *testWSConn, sessionID, rawURL string) {
		m.emit(ws, sessionID, "Network.responseReceived", map[string]any{
			"requestId": "req-doc",
			"loaderId":  "loader-1",
			"type":      "Document",
			"response": map[string]any{
				"url":      rawURL + "/redirected",
				"status":   200,
				"protocol": "h2",
				"mimeType": "text/html",
				"headers":  map[string]string{"Content-Type": "text/html; charset=utf-8"},
			},
		})
		m.emit(ws, sessionID, "Page.loadEventFired", map[string]any{"timestamp": 1.0})
	}

	tr := New(Options{DebugURL: m.srv.URL, Timeout: 5 * time.Second})
	defer tr.Close()

	hc := &http.Client{Transport: tr}
	req, _ := http.NewRequest(http.MethodGet, "https://shop.example/search", nil)
	req.Header.Set("X-Test", "1")

	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("hc.Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != 200 || resp.Proto != "HTTP/2.0" || resp.ProtoMajor != 2 {
		t.Fatalf("resp = %d %s", resp.StatusCode, resp.Proto)
	}
	if string(body) != m.domHTML {
		t.Errorf("body = %q, want %q", body, m.domHTML)
	}
	if resp.Request.URL.String() != "https://shop.example/search/redirected" {
		t.Errorf("FinalURL = %q", resp.Request.URL.String())
	}

	methods := m.recordedMethods()
	var closed bool
	for _, meth := range methods {
		if meth == "Runtime.enable" {
			t.Fatal("Runtime.enable must NEVER be called")
		}
		if meth == "Target.closeTarget" {
			closed = true
		}
	}
	if !closed {
		t.Error("Target.closeTarget was not called")
	}
}

func TestTransportXHRInterceptMode(t *testing.T) {
	m := newMockCDP(t)
	m.xhrBody = `{"items":[{"itemid":99,"name":"Keyboard"}]}`
	m.xhrBase64 = true
	m.onNavigate = func(ws *testWSConn, sessionID, _ string) {
		m.emit(ws, sessionID, "Network.responseReceived", map[string]any{
			"requestId": "req-doc",
			"loaderId":  "loader-1",
			"type":      "Document",
			"response":  map[string]any{"url": "https://shopee.test/search", "status": 200, "protocol": "h2"},
		})
		m.emit(ws, sessionID, "Network.responseReceived", map[string]any{
			"requestId": "req-xhr",
			"type":      "XHR",
			"response": map[string]any{
				"url":      "https://shopee.test/api/v4/search/search_items?keyword=kb",
				"status":   200,
				"protocol": "h2",
				"mimeType": "application/json",
				"headers":  map[string]string{"Content-Type": "application/json"},
			},
		})
		m.emit(ws, sessionID, "Network.loadingFinished", map[string]any{"requestId": "req-xhr"})
	}

	tr := New(Options{DebugURL: m.srv.URL, Timeout: 5 * time.Second})
	defer tr.Close()

	ctx := WithConfig(context.Background(), RequestConfig{
		InterceptURLContains: "/api/v4/search/search_items",
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://shopee.test/search?keyword=kb", nil)

	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("XHR intercept Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != m.xhrBody {
		t.Fatalf("intercepted body = %q, want %q", body, m.xhrBody)
	}
	if resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("Content-Type = %q", resp.Header.Get("Content-Type"))
	}
	if !strings.Contains(resp.Request.URL.String(), "/api/v4/search/search_items") {
		t.Errorf("FinalURL = %q", resp.Request.URL.String())
	}
}

func TestTransportBlocksConfiguredResources(t *testing.T) {
	m := newMockCDP(t)
	m.onNavigate = func(ws *testWSConn, sessionID, rawURL string) {
		m.emit(ws, sessionID, "Fetch.requestPaused", map[string]any{
			"requestId":    "pause-img",
			"resourceType": "Image",
		})
		m.emit(ws, sessionID, "Fetch.requestPaused", map[string]any{
			"requestId":    "pause-doc",
			"resourceType": "Document",
		})
		time.Sleep(20 * time.Millisecond)
		m.emit(ws, sessionID, "Network.responseReceived", map[string]any{
			"requestId": "req-doc",
			"loaderId":  "loader-1",
			"type":      "Document",
			"response":  map[string]any{"url": rawURL, "status": 200},
		})
		m.emit(ws, sessionID, "Page.loadEventFired", map[string]any{})
	}

	tr := New(Options{
		DebugURL:       m.srv.URL,
		Timeout:        5 * time.Second,
		BlockResources: DefaultBlockedResources(),
	})
	defer tr.Close()

	resp, err := (&http.Client{Transport: tr}).Get("https://site.test/")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	resp.Body.Close()

	fails := m.callsFor("Fetch.failRequest")
	conts := m.callsFor("Fetch.continueRequest")
	if len(fails) != 1 || !strings.Contains(string(fails[0].Params), `"BlockedByClient"`) {
		t.Fatalf("Fetch.failRequest calls = %+v, want 1 BlockedByClient", fails)
	}
	if len(conts) != 1 || !strings.Contains(string(conts[0].Params), `"pause-doc"`) {
		t.Fatalf("Fetch.continueRequest calls = %+v, want 1 for pause-doc", conts)
	}
}

func TestTransportHarvestCookies(t *testing.T) {
	m := newMockCDP(t)
	m.cookies = []cdpCookie{
		{
			Name:     "cf_clearance",
			Value:    "tok-123",
			Domain:   ".example.com",
			Path:     "/",
			Expires:  1800000000,
			HTTPOnly: true,
			Secure:   true,
			SameSite: "None",
		},
	}
	m.onNavigate = func(ws *testWSConn, sessionID, rawURL string) {
		m.emit(ws, sessionID, "Network.responseReceived", map[string]any{
			"requestId": "req-doc",
			"loaderId":  "loader-1",
			"type":      "Document",
			"response":  map[string]any{"url": rawURL, "status": 200},
		})
		m.emit(ws, sessionID, "Page.loadEventFired", map[string]any{})
	}

	tr := New(Options{DebugURL: m.srv.URL, Timeout: 5 * time.Second})
	defer tr.Close()

	res, err := tr.Harvest(context.Background(), "https://example.com/")
	if err != nil {
		t.Fatalf("Harvest: %v", err)
	}
	if res.UserAgent != m.userAgent {
		t.Errorf("UserAgent = %q, want %q", res.UserAgent, m.userAgent)
	}
	if len(res.Cookies) != 1 {
		t.Fatalf("cookies = %d, want 1", len(res.Cookies))
	}
	ck := res.Cookies[0]
	if ck.Name != "cf_clearance" || ck.Value != "tok-123" || !ck.HttpOnly || !ck.Secure || ck.SameSite != http.SameSiteNoneMode {
		t.Errorf("cookie = %+v", ck)
	}
}

type closeTrackBody struct {
	io.Reader
	closed bool
}

func (b *closeTrackBody) Close() error {
	b.closed = true
	return nil
}

func TestTransportErrorsIsolateContextAndConcurrency(t *testing.T) {
	m := newMockCDP(t)
	m.onNavigate = func(ws *testWSConn, sessionID, rawURL string) {
		m.emit(ws, sessionID, "Network.responseReceived", map[string]any{
			"requestId": "req-doc",
			"loaderId":  "loader-1",
			"type":      "Document",
			"response":  map[string]any{"url": rawURL, "status": 200},
		})
		m.emit(ws, sessionID, "Page.loadEventFired", map[string]any{})
	}

	tr := New(Options{
		DebugURL:       m.srv.URL,
		Timeout:        5 * time.Second,
		IsolateContext: true,
		MaxBody:        12,
	})
	defer tr.Close()

	if _, err := tr.RoundTrip(nil); err == nil {
		t.Error("RoundTrip(nil) should fail")
	}
	tb := &closeTrackBody{Reader: strings.NewReader("x")}
	if _, err := tr.RoundTrip(&http.Request{Method: http.MethodGet, Body: tb}); err == nil {
		t.Error("RoundTrip(nil URL) should fail")
	}
	if !tb.closed {
		t.Error("RoundTrip must close req.Body on error")
	}

	var wg sync.WaitGroup
	hc := &http.Client{Transport: tr}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			resp, err := hc.Get(fmt.Sprintf("https://concurrent.test/%d", n))
			if err != nil {
				t.Errorf("Get %d: %v", n, err)
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.ContentLength != -1 || len(body) != 12 {
				t.Errorf("truncated body len=%d ContentLength=%d", len(body), resp.ContentLength)
			}
		}(i)
	}
	wg.Wait()

	if got := len(m.callsFor("Target.createBrowserContext")); got != 8 {
		t.Errorf("createBrowserContext calls = %d, want 8", got)
	}
	if got := len(m.callsFor("Target.disposeBrowserContext")); got != 8 {
		t.Errorf("disposeBrowserContext calls = %d, want 8", got)
	}
}
