package cdp

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultTimeout is the per-navigation deadline when neither the request
// context nor Options.Timeout sets one.
const DefaultTimeout = 30 * time.Second

// DefaultMaxBody caps rendered HTML or intercepted response bytes (10 MiB).
const DefaultMaxBody = 10 << 20

var _ http.RoundTripper = (*Transport)(nil)

// DefaultBlockedResources returns the standard set of non-essential asset
// resource types to abort via Fetch.enable during scraping.
func DefaultBlockedResources() []string {
	return []string{"Image", "Media", "Font", "Stylesheet"}
}

// Options configures a CDP Transport.
type Options struct {
	// DebugURL is the Chrome remote debugging endpoint, e.g.
	// "http://127.0.0.1:9222" or "ws://127.0.0.1:9222/devtools/browser/...".
	DebugURL string
	// Timeout caps each navigation when the request context has no deadline.
	// Zero means DefaultTimeout.
	Timeout time.Duration
	// MaxBody caps response body bytes. Zero means DefaultMaxBody.
	MaxBody int64
	// BlockResources lists CDP ResourceType values to abort via Fetch.enable
	// (e.g. DefaultBlockedResources()). Empty disables request interception.
	BlockResources []string
	// WaitAfterLoad adds a settle delay after Page.loadEventFired before
	// reading the DOM (useful for SPAs that hydrate shortly after load).
	WaitAfterLoad time.Duration
	// IsolateContext creates and disposes a fresh incognito BrowserContext per
	// request so cookies and storage do not leak across calls.
	IsolateContext bool
	// UserAgent sets a default Emulation.setUserAgentOverride for navigations.
	UserAgent string
}

// RequestConfig customizes a single RoundTrip or Harvest call via WithConfig.
type RequestConfig struct {
	// InterceptURLContains switches the request to XHR interception mode and
	// returns the first response whose URL contains this substring.
	InterceptURLContains string
	// Intercept switches the request to XHR interception mode and returns the
	// first response for which it returns true.
	Intercept func(url string, status int, mimeType string) bool
	// BlockResources overrides Options.BlockResources when non-nil. Pass a
	// non-nil empty slice ([]string{}) to disable blocking for one request.
	BlockResources []string
	// WaitAfterLoad overrides Options.WaitAfterLoad when positive.
	WaitAfterLoad time.Duration
	// UserAgent overrides Options.UserAgent when non-empty.
	UserAgent string
	// MaxBody overrides Options.MaxBody when positive.
	MaxBody int64
}

type configKey struct{}

// WithConfig attaches per-request CDP options to ctx.
func WithConfig(ctx context.Context, cfg RequestConfig) context.Context {
	return context.WithValue(ctx, configKey{}, cfg)
}

func configFromContext(ctx context.Context) (RequestConfig, bool) {
	if ctx == nil {
		return RequestConfig{}, false
	}
	cfg, ok := ctx.Value(configKey{}).(RequestConfig)
	return cfg, ok
}

// HarvestResult holds the rendered document, resolved user-agent, and cookies
// extracted from a browser navigation so callers can seed an unblock.Client.
type HarvestResult struct {
	FinalURL   string
	UserAgent  string
	StatusCode int
	Header     http.Header
	Body       []byte
	Cookies    []*http.Cookie
}

// Transport executes HTTP navigations through a headless or remote Chromium
// instance over raw CDP without calling Runtime.enable.
type Transport struct {
	opts Options

	mu   sync.Mutex
	conn *Conn
}

// New builds a CDP Transport. The WebSocket connection is opened lazily on the
// first request and re-established automatically if closed.
func New(opts Options) *Transport {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = DefaultMaxBody
	}
	return &Transport{opts: opts}
}

// Close closes the underlying browser WebSocket connection, if open.
func (t *Transport) Close() error {
	t.mu.Lock()
	c := t.conn
	t.conn = nil
	t.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (t *Transport) ensureConn(ctx context.Context) (*Conn, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn != nil {
		select {
		case <-t.conn.Closed():
			t.conn = nil
		default:
			return t.conn, nil
		}
	}
	c, err := Dial(ctx, t.opts.DebugURL)
	if err != nil {
		return nil, err
	}
	t.conn = c
	return c, nil
}

// RoundTrip implements net/http.RoundTripper. By default it navigates to req.URL,
// waits for Page.loadEventFired (+ WaitAfterLoad), and returns the rendered DOM
// HTML. When RequestConfig sets Intercept or InterceptURLContains, it captures
// and returns the matching XHR/Fetch response body instead.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("cdp: nil request")
	}
	if req.Body != nil {
		defer req.Body.Close()
	}
	if req.URL == nil {
		return nil, errors.New("cdp: nil request URL")
	}

	out, err := t.navigate(req.Context(), req.URL.String(), req.Header, false)
	if err != nil {
		return nil, err
	}

	proto := out.proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	major, minor, ok := http.ParseHTTPVersion(proto)
	if !ok {
		major, minor = 1, 1
	}

	status := strconv.Itoa(out.statusCode)
	if text := http.StatusText(out.statusCode); text != "" {
		status += " " + text
	}

	outReq := req
	if out.finalURL != "" && out.finalURL != req.URL.String() {
		if finalU, err := neturl.Parse(out.finalURL); err == nil {
			cloned := req.Clone(req.Context())
			cloned.URL = finalU
			outReq = cloned
		}
	}

	contentLength := int64(len(out.body))
	if out.truncated {
		contentLength = -1
	}

	hdr := out.header
	if hdr == nil {
		hdr = http.Header{}
	}

	return &http.Response{
		Status:        status,
		StatusCode:    out.statusCode,
		Proto:         proto,
		ProtoMajor:    major,
		ProtoMinor:    minor,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(out.body)),
		ContentLength: contentLength,
		Request:       outReq,
	}, nil
}

// Harvest navigates to rawURL, collects all browser cookies (including HttpOnly
// clearance cookies) alongside the rendered HTML and User-Agent, and returns
// them so a subsequent unblock.Client can continue at native HTTP speed.
func (t *Transport) Harvest(ctx context.Context, rawURL string) (*HarvestResult, error) {
	if strings.TrimSpace(rawURL) == "" {
		return nil, errors.New("cdp: empty URL")
	}
	out, err := t.navigate(ctx, rawURL, nil, true)
	if err != nil {
		return nil, err
	}
	return &HarvestResult{
		FinalURL:   out.finalURL,
		UserAgent:  out.userAgent,
		StatusCode: out.statusCode,
		Header:     out.header,
		Body:       out.body,
		Cookies:    out.cookies,
	}, nil
}

type navOutcome struct {
	finalURL   string
	userAgent  string
	statusCode int
	proto      string
	header     http.Header
	body       []byte
	truncated  bool
	cookies    []*http.Cookie
}

func (t *Transport) navigate(ctx context.Context, rawURL string, reqHdr http.Header, wantCookies bool) (*navOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	cfg, _ := configFromContext(ctx)

	opCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		opCtx, cancel = context.WithTimeout(ctx, t.opts.Timeout)
		defer cancel()
	}

	conn, err := t.ensureConn(opCtx)
	if err != nil {
		return nil, err
	}

	blockResources := t.opts.BlockResources
	if cfg.BlockResources != nil {
		blockResources = cfg.BlockResources
	}
	blockSet := make(map[string]bool, len(blockResources))
	for _, rt := range blockResources {
		if rt != "" {
			blockSet[strings.ToLower(rt)] = true
		}
	}

	waitAfterLoad := t.opts.WaitAfterLoad
	if cfg.WaitAfterLoad > 0 {
		waitAfterLoad = cfg.WaitAfterLoad
	}

	maxBody := t.opts.MaxBody
	if cfg.MaxBody > 0 {
		maxBody = cfg.MaxBody
	}
	if maxBody <= 0 {
		maxBody = DefaultMaxBody
	}

	ua := cfg.UserAgent
	if ua == "" && reqHdr != nil {
		ua = reqHdr.Get("User-Agent")
	}
	if ua == "" {
		ua = t.opts.UserAgent
	}

	var browserCtxID string
	if t.opts.IsolateContext {
		var bcRes struct {
			BrowserContextID string `json:"browserContextId"`
		}
		if err := conn.Call(opCtx, "", "Target.createBrowserContext", nil, &bcRes); err != nil {
			return nil, fmt.Errorf("cdp: createBrowserContext: %w", err)
		}
		browserCtxID = bcRes.BrowserContextID
		defer func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = conn.Call(cleanCtx, "", "Target.disposeBrowserContext", map[string]any{"browserContextId": browserCtxID}, nil)
		}()
	}

	createParams := map[string]any{"url": "about:blank"}
	if browserCtxID != "" {
		createParams["browserContextId"] = browserCtxID
	}
	var targetRes struct {
		TargetID string `json:"targetId"`
	}
	if err := conn.Call(opCtx, "", "Target.createTarget", createParams, &targetRes); err != nil {
		return nil, fmt.Errorf("cdp: createTarget: %w", err)
	}
	targetID := targetRes.TargetID
	defer func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = conn.Call(cleanCtx, "", "Target.closeTarget", map[string]any{"targetId": targetID}, nil)
	}()

	var attachRes struct {
		SessionID string `json:"sessionId"`
	}
	if err := conn.Call(opCtx, "", "Target.attachToTarget", map[string]any{
		"targetId": targetID,
		"flatten":  true,
	}, &attachRes); err != nil {
		return nil, fmt.Errorf("cdp: attachToTarget: %w", err)
	}
	sessionID := attachRes.SessionID

	events, unsub := conn.Subscribe(sessionID)
	defer unsub()

	fetchCtx, cancelFetch := context.WithCancel(opCtx)
	var fetchWG sync.WaitGroup
	defer func() {
		cancelFetch()
		fetchWG.Wait()
	}()

	// Intentionally never call Runtime.enable here to avoid serialization traps
	// that anti-bot scripts probe to detect CDP automation.
	if err := conn.Call(opCtx, sessionID, "Page.enable", nil, nil); err != nil {
		return nil, fmt.Errorf("cdp: Page.enable: %w", err)
	}
	if err := conn.Call(opCtx, sessionID, "Network.enable", nil, nil); err != nil {
		return nil, fmt.Errorf("cdp: Network.enable: %w", err)
	}
	if ua != "" {
		if err := conn.Call(opCtx, sessionID, "Emulation.setUserAgentOverride", map[string]any{"userAgent": ua}, nil); err != nil {
			return nil, fmt.Errorf("cdp: setUserAgentOverride: %w", err)
		}
	}
	if extra := extraHeadersMap(reqHdr); len(extra) > 0 {
		if err := conn.Call(opCtx, sessionID, "Network.setExtraHTTPHeaders", map[string]any{"headers": extra}, nil); err != nil {
			return nil, fmt.Errorf("cdp: setExtraHTTPHeaders: %w", err)
		}
	}
	if len(blockSet) > 0 {
		fetchEvents, unsubFetch := conn.Subscribe(sessionID)
		fetchWG.Add(1)
		go func() {
			defer fetchWG.Done()
			defer unsubFetch()
			for {
				select {
				case <-fetchCtx.Done():
					return
				case <-conn.Closed():
					return
				case ev := <-fetchEvents:
					if ev.Method != "Fetch.requestPaused" {
						continue
					}
					var p struct {
						RequestID    string `json:"requestId"`
						ResourceType string `json:"resourceType"`
					}
					if err := json.Unmarshal(ev.Params, &p); err != nil || p.RequestID == "" {
						continue
					}
					blocked := blockSet[strings.ToLower(p.ResourceType)]
					fetchWG.Add(1)
					go func() {
						defer fetchWG.Done()
						if blocked {
							_ = conn.Call(fetchCtx, sessionID, "Fetch.failRequest", map[string]any{
								"requestId":   p.RequestID,
								"errorReason": "BlockedByClient",
							}, nil)
							return
						}
						_ = conn.Call(fetchCtx, sessionID, "Fetch.continueRequest", map[string]any{
							"requestId": p.RequestID,
						}, nil)
					}()
				}
			}
		}()
		if err := conn.Call(opCtx, sessionID, "Fetch.enable", map[string]any{
			"patterns": []map[string]any{{"requestStage": "Request"}},
		}, nil); err != nil {
			return nil, fmt.Errorf("cdp: Fetch.enable: %w", err)
		}
	}

	var navRes struct {
		FrameID   string `json:"frameId"`
		LoaderID  string `json:"loaderId"`
		ErrorText string `json:"errorText"`
	}
	if err := conn.Call(opCtx, sessionID, "Page.navigate", map[string]any{"url": rawURL}, &navRes); err != nil {
		return nil, fmt.Errorf("cdp: Page.navigate: %w", err)
	}
	if navRes.ErrorText != "" {
		return nil, fmt.Errorf("cdp: navigate %s: %s", rawURL, navRes.ErrorText)
	}

	interceptMode := cfg.Intercept != nil || cfg.InterceptURLContains != ""

	var (
		docStatus  int
		docProto   string
		docHeaders http.Header
		docURL     = rawURL

		xhrReqID   string
		xhrStatus  int
		xhrProto   string
		xhrHeaders http.Header
		xhrURL     string
	)

	var done bool
	var loadTimer *time.Timer
	var loadTimerCh <-chan time.Time
	defer func() {
		if loadTimer != nil {
			loadTimer.Stop()
		}
	}()

	for !done {
		select {
		case <-opCtx.Done():
			return nil, opCtx.Err()
		case <-conn.Closed():
			return nil, errors.New("cdp: browser connection closed during navigation")
		case <-loadTimerCh:
			done = true
		case ev := <-events:
			switch ev.Method {
			case "Network.responseReceived":
				var p struct {
					RequestID string `json:"requestId"`
					LoaderID  string `json:"loaderId"`
					Type      string `json:"type"`
					Response  struct {
						URL      string            `json:"url"`
						Status   int               `json:"status"`
						Headers  map[string]string `json:"headers"`
						MimeType string            `json:"mimeType"`
						Protocol string            `json:"protocol"`
					} `json:"response"`
				}
				if err := json.Unmarshal(ev.Params, &p); err != nil {
					continue
				}
				if strings.EqualFold(p.Type, "Document") || (navRes.LoaderID != "" && p.LoaderID == navRes.LoaderID) {
					docStatus = p.Response.Status
					docProto = normalizeProto(p.Response.Protocol)
					docHeaders = toHTTPHeader(p.Response.Headers)
					if p.Response.URL != "" {
						docURL = p.Response.URL
					}
				}
				if interceptMode && xhrReqID == "" && matchIntercept(cfg, p.Response.URL, p.Response.Status, p.Response.MimeType) {
					xhrReqID = p.RequestID
					xhrStatus = p.Response.Status
					xhrProto = normalizeProto(p.Response.Protocol)
					xhrHeaders = toHTTPHeader(p.Response.Headers)
					xhrURL = p.Response.URL
				}

			case "Network.loadingFinished":
				if interceptMode && xhrReqID != "" {
					var p struct {
						RequestID string `json:"requestId"`
					}
					if err := json.Unmarshal(ev.Params, &p); err == nil && p.RequestID == xhrReqID {
						done = true
					}
				}

			case "Network.loadingFailed":
				if interceptMode && xhrReqID != "" {
					var p struct {
						RequestID string `json:"requestId"`
						ErrorText string `json:"errorText"`
					}
					if err := json.Unmarshal(ev.Params, &p); err == nil && p.RequestID == xhrReqID {
						return nil, fmt.Errorf("cdp: intercepted request failed: %s", p.ErrorText)
					}
				}

			case "Page.loadEventFired":
				if !interceptMode {
					if waitAfterLoad <= 0 {
						done = true
					} else if loadTimer == nil {
						loadTimer = time.NewTimer(waitAfterLoad)
						loadTimerCh = loadTimer.C
					}
				}
			}
		}
	}

	outcome := &navOutcome{
		finalURL:   docURL,
		userAgent:  ua,
		statusCode: docStatus,
		proto:      docProto,
		header:     docHeaders,
	}

	if interceptMode {
		var bodyRes struct {
			Body          string `json:"body"`
			Base64Encoded bool   `json:"base64Encoded"`
		}
		if err := conn.Call(opCtx, sessionID, "Network.getResponseBody", map[string]any{"requestId": xhrReqID}, &bodyRes); err != nil {
			return nil, fmt.Errorf("cdp: Network.getResponseBody: %w", err)
		}
		var rawBody []byte
		if bodyRes.Base64Encoded {
			rawBody, err = base64.StdEncoding.DecodeString(bodyRes.Body)
			if err != nil {
				return nil, fmt.Errorf("cdp: decode base64 response body: %w", err)
			}
		} else {
			rawBody = []byte(bodyRes.Body)
		}
		outcome.finalURL = xhrURL
		outcome.statusCode = xhrStatus
		outcome.proto = xhrProto
		outcome.header = xhrHeaders
		outcome.body, outcome.truncated = clipBody(rawBody, maxBody)
	} else {
		var docRes struct {
			Root struct {
				NodeID int `json:"nodeId"`
			} `json:"root"`
		}
		if err := conn.Call(opCtx, sessionID, "DOM.getDocument", map[string]any{"depth": 1}, &docRes); err != nil {
			return nil, fmt.Errorf("cdp: DOM.getDocument: %w", err)
		}
		var htmlRes struct {
			OuterHTML string `json:"outerHTML"`
		}
		if err := conn.Call(opCtx, sessionID, "DOM.getOuterHTML", map[string]any{"nodeId": docRes.Root.NodeID}, &htmlRes); err != nil {
			return nil, fmt.Errorf("cdp: DOM.getOuterHTML: %w", err)
		}
		if outcome.statusCode == 0 {
			outcome.statusCode = http.StatusOK
		}
		outcome.body, outcome.truncated = clipBody([]byte(htmlRes.OuterHTML), maxBody)
	}

	if wantCookies {
		var ckRes struct {
			Cookies []cdpCookie `json:"cookies"`
		}
		if err := conn.Call(opCtx, sessionID, "Network.getCookies", nil, &ckRes); err != nil {
			return nil, fmt.Errorf("cdp: Network.getCookies: %w", err)
		}
		outcome.cookies = convertCookies(ckRes.Cookies)

		if outcome.userAgent == "" {
			var verRes struct {
				UserAgent string `json:"userAgent"`
			}
			if err := conn.Call(opCtx, "", "Browser.getVersion", nil, &verRes); err == nil {
				outcome.userAgent = verRes.UserAgent
			}
		}
	}

	return outcome, nil
}

func matchIntercept(cfg RequestConfig, rawURL string, status int, mimeType string) bool {
	if cfg.InterceptURLContains != "" && !strings.Contains(rawURL, cfg.InterceptURLContains) {
		return false
	}
	if cfg.Intercept != nil {
		return cfg.Intercept(rawURL, status, mimeType)
	}
	return cfg.InterceptURLContains != ""
}

func extraHeadersMap(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) == 0 || strings.EqualFold(k, "user-agent") {
			continue
		}
		sep := ", "
		if strings.EqualFold(k, "cookie") {
			sep = "; "
		}
		out[k] = strings.Join(vals, sep)
	}
	return out
}

func toHTTPHeader(m map[string]string) http.Header {
	h := http.Header{}
	for k, v := range m {
		h.Set(k, v)
	}
	return h
}

func normalizeProto(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "h2", "http/2", "http/2.0":
		return "HTTP/2.0"
	case "h3", "http/3", "http/3.0":
		return "HTTP/3.0"
	case "http/1.0":
		return "HTTP/1.0"
	default:
		return "HTTP/1.1"
	}
}

func clipBody(b []byte, maxBody int64) ([]byte, bool) {
	if maxBody > 0 && int64(len(b)) > maxBody {
		return b[:maxBody], true
	}
	return b, false
}

type cdpCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	HTTPOnly bool    `json:"httpOnly"`
	Secure   bool    `json:"secure"`
	SameSite string  `json:"sameSite"`
}

func convertCookies(in []cdpCookie) []*http.Cookie {
	if len(in) == 0 {
		return nil
	}
	out := make([]*http.Cookie, 0, len(in))
	for _, c := range in {
		hc := &http.Cookie{
			Name:     c.Name,
			Value:    c.Value,
			Domain:   c.Domain,
			Path:     c.Path,
			HttpOnly: c.HTTPOnly,
			Secure:   c.Secure,
		}
		if c.Expires > 0 {
			sec := int64(c.Expires)
			nsec := int64((c.Expires - float64(sec)) * 1e9)
			hc.Expires = time.Unix(sec, nsec).UTC()
		}
		switch strings.ToLower(c.SameSite) {
		case "lax":
			hc.SameSite = http.SameSiteLaxMode
		case "strict":
			hc.SameSite = http.SameSiteStrictMode
		case "none":
			hc.SameSite = http.SameSiteNoneMode
		}
		out = append(out, hc)
	}
	return out
}
