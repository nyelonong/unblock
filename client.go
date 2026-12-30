// Package unblock is an HTTP client for Go that looks like a browser at the
// network layer (Chrome-like TLS ClientHello and HTTP/2 fingerprint) and knows
// when it has been blocked.
//
// Three things are handled:
//
//  1. TLS/JA3 and HTTP/2 fingerprints — via bogdanfinn/tls-client, so WAF rules
//     based on fingerprints do not reject the request.
//  2. Automatic HTTP/1.1 fallback when a server rejects HTTP/2 (RST_STREAM),
//     reusing the same TLS fingerprint.
//  3. Block classification — Cloudflare challenges, errors 1009/1010/1015/1020,
//     and third-party WAFs are told apart from one another, because each needs a
//     different follow-up action.
//
// This package does NOT execute JavaScript. A Cloudflare challenge that requires
// JS cannot be bypassed here; Classify only reports that this is what happened.
package unblock

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/http/cookiejar"
	neturl "net/url"
	"strings"
	"sync"
	"time"

	fhttp "github.com/bogdanfinn/fhttp"
	tlsclient "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

// DefaultTimeout is the per-attempt deadline when Options.Timeout is zero.
const DefaultTimeout = 20 * time.Second

// DefaultMaxBody caps how many body bytes are read (5 MiB).
const DefaultMaxBody = 5 << 20

const wafTextCap = 64 << 10

// ErrNoBody is returned when a response carries no usable payload.
var ErrNoBody = errors.New("unblock: empty body")

// ErrDisallowedContentType is returned when Options.AllowedContentTypes rejects
// the response's Content-Type header before reading the body.
var ErrDisallowedContentType = errors.New("unblock: disallowed content-type")

// ErrTooManyRedirects is returned when redirect hops exceed
// Options.MaxRedirects.
var ErrTooManyRedirects = errors.New("unblock: too many redirects")

// Options configures a Client.
type Options struct {
	// Profile names a TLS preset, e.g. "chrome_133" or "firefox_135".
	// Empty means the package default Chrome profile (the newest supported one).
	// See profiles.MappedTLSClients for the full list.
	Profile string

	// Platform selects the OS identity used in User-Agent and Sec-CH-UA-Platform
	// (PlatformWindows, PlatformLinux, PlatformMacOS, or PlatformAuto to match
	// runtime.GOOS). Empty defaults to PlatformWindows.
	Platform string

	// ProxyURL is optional: "http://127.0.0.1:8080" or "socks5://10.0.0.2:1080".
	// It is the only source of a proxy: HTTPS_PROXY and HTTP_PROXY from the
	// environment are ignored on every path.
	ProxyURL string

	// Timeout per attempt. Zero means DefaultTimeout.
	Timeout time.Duration

	// MaxBody caps the number of body bytes read. Zero means DefaultMaxBody.
	MaxBody int64

	// Headers override the browser-consistent defaults derived from Profile
	// (user-agent, sec-ch-ua, accept, sec-fetch-*). Set one only when you know
	// the value stays consistent with the profile's fingerprint.
	Headers map[string]string

	// AllowedContentTypes restricts response media types (e.g. "text/*",
	// "application/json", "*+json"). Disallowed responses close the stream
	// before reading the body and fail with ErrDisallowedContentType. On
	// 202/403/405/429/503, text/html, text/plain, and untyped/empty-body
	// responses are still read (capped at 64 KiB when not explicitly allowed)
	// so WAF block pages can be classified.
	AllowedContentTypes []string

	// ForceHTTP1 disables HTTP/2 negotiation entirely. Useful for servers that
	// tarpit or consistently reject h2.
	ForceHTTP1 bool

	// ProtocolRacing races HTTP/3 (QUIC) and HTTP/2 (TCP) and uses whichever
	// connects first, similar to Chrome's Happy Eyeballs. The client then reuses
	// the winning protocol per host.
	//
	// This is the strongest lever against anti-bot rules that target the HTTP/2
	// fingerprint: measured on a Cloudflare-protected page where every recent
	// profile was blocked over HTTP/2, HTTP/3 answered 200 with both
	// chrome_133 and chrome_150. Requires UDP egress; if QUIC is blocked the
	// client falls back to TCP.
	ProtocolRacing bool

	// InsecureSkipVerify disables certificate verification. Only for internal
	// hosts with self-signed certificates and for tests; it does not affect the
	// fingerprint, only trust.
	InsecureSkipVerify bool

	// DisableRedirects returns 3xx responses directly without following
	// Location.
	DisableRedirects bool

	// MaxRedirects caps how many redirect hops are followed when positive
	// (ignored when DisableRedirects is true). Exceeding the cap fails with
	// ErrTooManyRedirects.
	MaxRedirects int

	// DisableCookies turns off automatic cookie storage and sending on this
	// Client. When false, the primary and HTTP/1.1 fallback transports share one
	// cookie jar.
	DisableCookies bool

	// Dialer opens every TCP connection, so its Control hook sees each resolved
	// address, redirects included. Use it to refuse private networks when the URL
	// comes from a user. QUIC does not use it, so setting Dialer disables HTTP/3
	// and ProtocolRacing. With ProxyURL set, Control sees only the proxy's
	// address: the proxy resolves and connects to the target, so the guard no
	// longer applies to it.
	Dialer *net.Dialer
}

// Request describes an HTTP request with optional per-call headers, referer,
// body, and browser fetch mode.
type Request struct {
	Method      string
	URL         string
	Headers     map[string]string
	Referer     string
	ContentType string
	Body        []byte
	// FetchMode selects FetchModeNavigate ("navigate") or FetchModeCORS
	// ("cors"). Empty defaults to FetchModeCORS when Body != nil,
	// ContentType != "", or Method is POST/PUT/PATCH/DELETE, and
	// FetchModeNavigate otherwise.
	FetchMode string
}

// Response is a fully-read response, truncated at MaxBody.
type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
	FinalURL   string
	// Proto is the negotiated protocol, e.g. "HTTP/2.0" or "HTTP/3.0".
	Proto string

	// Attempts is 1 for the first try, 2 when the HTTP/1.1 fallback was used.
	Attempts int
	// HTTP1 is true when the response came from the HTTP/1.1 fallback path.
	HTTP1 bool
	// Truncated is true when the response body exceeded the read limit and was
	// sliced.
	Truncated bool
	// Trail records each rung attempted when the response came from a Ladder.
	// Direct Client calls leave it nil.
	Trail []AttemptResult
}

// Get returns the value of a response header.
func (r *Response) Get(name string) string { return r.Header.Get(name) }

// Blocked returns block details, or nil when the response is not a block.
func (r *Response) Blocked() *Block { return Classify(r) }

// Client is a fetcher with a browser fingerprint.
type Client struct {
	opts   Options
	jar    tlsclient.CookieJar
	stdJar http.CookieJar
	client tlsclient.HttpClient

	mu sync.Mutex
	h1 tlsclient.HttpClient
}

// New builds a Client. An unusable configuration does not make New fail: the
// client falls back to plain net/http so callers never have to handle an error
// on the construction path.
func New(opts Options) *Client {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxBody <= 0 {
		opts.MaxBody = DefaultMaxBody
	}
	c := &Client{opts: opts}
	if !opts.DisableCookies {
		c.jar = tlsclient.NewCookieJar()
		c.stdJar, _ = cookiejar.New(nil)
	}
	if tc, err := build(opts, opts.ForceHTTP1, c.jar); err == nil {
		c.client = tc
	} else {
		c.client = nil // plain net/http path
	}
	return c
}

// build creates the tls-client transport. It reads connection settings only
// from the transport policy, never from Options directly.
func build(opts Options, forceH1 bool, jar tlsclient.CookieJar) (tlsclient.HttpClient, error) {
	p, err := resolvePolicy(opts, forceH1)
	if err != nil {
		return nil, err
	}
	o := []tlsclient.HttpClientOption{
		tlsclient.WithTimeoutSeconds(int(p.timeout.Seconds()) + 1),
		tlsclient.WithClientProfile(profileByName(opts.Profile)),
	}
	if jar != nil {
		o = append(o, tlsclient.WithCookieJar(jar))
	}
	if p.insecure {
		o = append(o, tlsclient.WithInsecureSkipVerify())
	}
	switch p.redirects {
	case redirectNone:
		o = append(o, tlsclient.WithNotFollowRedirects())
	case redirectCapped:
		o = append(o, tlsclient.WithCustomRedirectFunc(func(_ *fhttp.Request, via []*fhttp.Request) error {
			return p.checkRedirect(len(via))
		}))
	}
	if p.dialer != nil {
		o = append(o, tlsclient.WithDialer(*p.dialer))
	}
	if p.forceH1 {
		o = append(o, tlsclient.WithForceHttp1())
	}
	if p.http3 {
		o = append(o, tlsclient.WithProtocolRacing())
	}
	if p.disableH3 {
		o = append(o, tlsclient.WithDisableHttp3())
	}
	if p.proxyURL != "" {
		o = append(o, tlsclient.WithProxyUrl(p.proxyURL))
	}
	return tlsclient.NewHttpClient(tlsclient.NewNoopLogger(), o...)
}

func profileByName(name string) profiles.ClientProfile {
	if name != "" {
		if p, ok := profiles.MappedTLSClients[name]; ok {
			return p
		}
	}
	return profiles.DefaultClientProfile
}

// Get fetches a URL. Redirects are followed.
func (c *Client) Get(ctx context.Context, url string) (*Response, error) {
	return c.Do(ctx, http.MethodGet, url)
}

// Head sends a HEAD request. Some servers reject HEAD; callers that need a body
// should fall back to Get themselves.
func (c *Client) Head(ctx context.Context, url string) (*Response, error) {
	return c.Do(ctx, http.MethodHead, url)
}

// Do performs the request and returns the full body.
//
// When the first attempt fails because of an HTTP/2 problem (RST_STREAM,
// INTERNAL_ERROR), the request is retried once over HTTP/1.1 with the same TLS
// fingerprint. Half of the time budget is reserved for that second attempt.
func (c *Client) Do(ctx context.Context, method, url string) (*Response, error) {
	return c.DoRequest(ctx, Request{Method: method, URL: url})
}

// Post sends a request with a body using FetchModeCORS defaults, which is what
// JSON endpoints behind a WAF expect (for example YouTube continuation or
// GraphQL calls). The TLS/HTTP fingerprint is the same as for Get.
func (c *Client) Post(ctx context.Context, url, contentType string, body []byte) (*Response, error) {
	return c.DoRequest(ctx, Request{
		Method:      http.MethodPost,
		URL:         url,
		ContentType: contentType,
		Body:        body,
	})
}

// DoRequest performs a request with per-call headers, referer, body, and fetch
// mode, applying the same HTTP/1.1 stream-error fallback as Do.
func (c *Client) DoRequest(ctx context.Context, r Request) (*Response, error) {
	method := strings.ToUpper(strings.TrimSpace(r.Method))
	if method == "" {
		method = http.MethodGet
	}
	mode, err := resolveFetchMode(method, r)
	if err != nil {
		return nil, err
	}
	reqHeaders := buildRequestHeaders(c.opts.Profile, c.opts.Platform, c.opts.Headers, method, r, mode)

	if c.opts.ForceHTTP1 {
		return c.attempt(ctx, method, r.URL, reqHeaders, r.Body, c.clientFor(true), 1)
	}

	// Reserve half the budget for the fallback, so a hanging first attempt does
	// not consume the entire deadline.
	primaryCtx := ctx
	if dl, ok := ctx.Deadline(); ok {
		if remaining := time.Until(dl); remaining > 2*time.Second {
			var cancel context.CancelFunc
			primaryCtx, cancel = context.WithTimeout(ctx, remaining/2)
			defer cancel()
		}
	}

	resp, err := c.attempt(primaryCtx, method, r.URL, reqHeaders, r.Body, c.clientFor(false), 1)
	if err == nil {
		return resp, nil
	}
	if !isHTTP2Error(err) {
		return nil, err
	}
	h1 := c.clientFor(true)
	if h1 == nil {
		return nil, err
	}
	return c.attempt(ctx, method, r.URL, reqHeaders, r.Body, h1, 2)
}

// Cookies returns the cookies currently stored for rawURL, or nil when cookies
// are disabled or rawURL cannot be parsed.
func (c *Client) Cookies(rawURL string) []*http.Cookie {
	if c.opts.DisableCookies {
		return nil
	}
	u, err := neturl.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil
	}
	if c.client != nil && c.jar != nil {
		raw := c.jar.Cookies(u)
		if len(raw) == 0 {
			return nil
		}
		out := make([]*http.Cookie, 0, len(raw))
		for _, ck := range raw {
			if ck != nil {
				out = append(out, fromFHTTPCookie(ck))
			}
		}
		return out
	}
	if c.stdJar != nil {
		return c.stdJar.Cookies(u)
	}
	return nil
}

// SetCookies stores cookies for rawURL in the client's jar. It is a no-op when
// Options.DisableCookies is true or rawURL has no scheme and host.
func (c *Client) SetCookies(rawURL string, cookies []*http.Cookie) {
	if c.opts.DisableCookies || len(cookies) == 0 {
		return
	}
	u, err := neturl.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return
	}
	clean := make([]*http.Cookie, 0, len(cookies))
	fc := make([]*fhttp.Cookie, 0, len(cookies))
	for _, ck := range cookies {
		if ck != nil {
			clean = append(clean, ck)
			fc = append(fc, toFHTTPCookie(ck))
		}
	}
	if c.jar != nil && len(fc) > 0 {
		c.jar.SetCookies(u, fc)
	}
	if c.stdJar != nil && len(clean) > 0 {
		c.stdJar.SetCookies(u, clean)
	}
}

// CloseIdleConnections closes the keep-alive connections the client holds. Call
// it when the client is done, so a short-lived client does not keep sockets
// open until the idle timeout.
func (c *Client) CloseIdleConnections() {
	if c.client != nil {
		c.client.CloseIdleConnections()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h1 != nil {
		c.h1.CloseIdleConnections()
	}
}

func (c *Client) clientFor(forceH1 bool) tlsclient.HttpClient {
	if !forceH1 {
		return c.client
	}
	if c.opts.ForceHTTP1 && c.client != nil {
		return c.client
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.h1 == nil {
		tc, err := build(c.opts, true, c.jar)
		if err != nil {
			return nil
		}
		c.h1 = tc
	}
	return c.h1
}

func (c *Client) attempt(ctx context.Context, method, url string, headers map[string]string, body []byte, client tlsclient.HttpClient, attempt int) (*Response, error) {
	if client == nil {
		return c.stdAttempt(ctx, method, url, headers, body, attempt)
	}

	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := fhttp.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if order := headerOrder(c.opts.Profile); len(order) > 0 {
		req.Header[fhttp.HeaderOrderKey] = order
	}
	if porder := pseudoHeaderOrder(c.opts.Profile); len(porder) > 0 {
		req.Header[fhttp.PHeaderOrderKey] = porder
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	limit, err := checkContentType(method, resp.StatusCode, resp.Header.Get("content-type"), c.opts.AllowedContentTypes, c.opts.MaxBody)
	if err != nil {
		return nil, err
	}
	respBody, truncated, err := readBoundedBody(resp.Body, limit)
	if err != nil {
		return nil, err
	}
	out := &Response{
		StatusCode: resp.StatusCode,
		Header:     http.Header(resp.Header),
		Body:       respBody,
		FinalURL:   url,
		Proto:      resp.Proto,
		Attempts:   attempt,
		HTTP1:      attempt == 2 || c.opts.ForceHTTP1,
		Truncated:  truncated,
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.FinalURL = resp.Request.URL.String()
	}
	return out, nil
}

// stdAttempt is the path without impersonation, used when the TLS client could
// not be built (for example an unsupported profile on a given platform).
func (c *Client) stdAttempt(ctx context.Context, method, url string, headers map[string]string, body []byte, attempt int) (*Response, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, reader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	p, err := resolvePolicy(c.opts, false)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: p.timeout, Jar: c.stdJar}
	switch p.redirects {
	case redirectNone:
		hc.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	case redirectCapped:
		hc.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
			return p.checkRedirect(len(via))
		}
	}
	transport := stdTransport(p)
	hc.Transport = transport
	defer transport.CloseIdleConnections()
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	limit, err := checkContentType(method, resp.StatusCode, resp.Header.Get("Content-Type"), c.opts.AllowedContentTypes, c.opts.MaxBody)
	if err != nil {
		return nil, err
	}
	respBody, truncated, err := readBoundedBody(resp.Body, limit)
	if err != nil {
		return nil, err
	}
	final := url
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
	}
	return &Response{
		StatusCode: resp.StatusCode,
		Header:     resp.Header,
		Body:       respBody,
		FinalURL:   final,
		Proto:      resp.Proto,
		Attempts:   attempt,
		Truncated:  truncated,
	}, nil
}

// stdTransport builds the net/http transport for the policy. The proxy comes
// only from Options.ProxyURL: HTTPS_PROXY and friends are ignored, the same as
// on the tls-client path, so the egress route never depends on which other
// options are set.
func stdTransport(p transportPolicy) *http.Transport {
	transport := &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second}
	// Programs may replace http.DefaultTransport with a wrapper, such as a tracer.
	if def, ok := http.DefaultTransport.(*http.Transport); ok {
		transport = def.Clone()
	}
	transport.Proxy = nil
	// A TLS dial hook on DefaultTransport would bypass the Dialer and ForceHTTP1.
	transport.DialTLSContext = nil
	transport.DialTLS = nil //nolint:staticcheck // deprecated, but Clone still copies it
	if p.proxy != nil {
		transport.Proxy = http.ProxyURL(p.proxy)
	}
	if p.dialer != nil {
		transport.DialContext = p.dialer.DialContext
	}
	if p.insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	if p.forceH1 {
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP1(true)
		// Clone keeps the "h2" ALPN entry that net/http added to DefaultTransport.
		if transport.TLSClientConfig != nil {
			transport.TLSClientConfig.NextProtos = []string{"http/1.1"}
		}
	}
	return transport
}

func readBoundedBody(r io.Reader, limit int64) ([]byte, bool, error) {
	if limit <= 0 {
		limit = DefaultMaxBody
	}
	if limit == math.MaxInt64 {
		b, err := io.ReadAll(r)
		return b, false, err
	}
	buf, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(buf)) > limit {
		return buf[:limit], true, nil
	}
	return buf, false, nil
}

func toFHTTPCookie(c *http.Cookie) *fhttp.Cookie {
	return &fhttp.Cookie{
		Name:       c.Name,
		Value:      c.Value,
		Quoted:     c.Quoted,
		Path:       c.Path,
		Domain:     c.Domain,
		Expires:    c.Expires,
		RawExpires: c.RawExpires,
		MaxAge:     c.MaxAge,
		Secure:     c.Secure,
		HttpOnly:   c.HttpOnly,
		SameSite:   fhttp.SameSite(c.SameSite),
		Raw:        c.Raw,
		Unparsed:   append([]string(nil), c.Unparsed...),
	}
}

func fromFHTTPCookie(c *fhttp.Cookie) *http.Cookie {
	return &http.Cookie{
		Name:       c.Name,
		Value:      c.Value,
		Quoted:     c.Quoted,
		Path:       c.Path,
		Domain:     c.Domain,
		Expires:    c.Expires,
		RawExpires: c.RawExpires,
		MaxAge:     c.MaxAge,
		Secure:     c.Secure,
		HttpOnly:   c.HttpOnly,
		SameSite:   http.SameSite(c.SameSite),
		Raw:        c.Raw,
		Unparsed:   append([]string(nil), c.Unparsed...),
	}
}

func checkContentType(method string, status int, rawCT string, allowed []string, maxBody int64) (int64, error) {
	if len(allowed) == 0 ||
		method == http.MethodHead ||
		status == http.StatusNoContent ||
		status == http.StatusNotModified ||
		(status >= 100 && status < 200) ||
		(status >= 300 && status < 400) {
		return maxBody, nil
	}

	mediaType := ""
	if parsed, _, err := mime.ParseMediaType(rawCT); err == nil {
		mediaType = strings.ToLower(strings.TrimSpace(parsed))
	}
	for _, pat := range allowed {
		if matchMediaType(pat, mediaType) {
			return maxBody, nil
		}
	}

	// Preserve WAF block classification on JSON/API-restricted clients when an
	// upstream WAF returns an HTML, plain-text, or untyped/empty-body challenge
	// or rate-limit response.
	if (status == http.StatusAccepted || status == http.StatusForbidden || status == http.StatusMethodNotAllowed ||
		status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable) &&
		(mediaType == "" || mediaType == "text/html" || mediaType == "text/plain") {
		if maxBody > wafTextCap {
			return wafTextCap, nil
		}
		return maxBody, nil
	}

	if mediaType == "" {
		return 0, fmt.Errorf("%w: %q", ErrDisallowedContentType, rawCT)
	}
	return 0, fmt.Errorf("%w: %s", ErrDisallowedContentType, mediaType)
}

func matchMediaType(pattern, mediaType string) bool {
	if i := strings.IndexByte(pattern, ';'); i >= 0 {
		pattern = pattern[:i]
	}
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return false
	}
	if pattern == "*/*" {
		return true
	}
	if mediaType == "" {
		return false
	}
	if pattern == mediaType {
		return true
	}
	if strings.HasSuffix(pattern, "/*") {
		return strings.HasPrefix(mediaType, pattern[:len(pattern)-1])
	}
	if strings.HasPrefix(pattern, "*+") {
		return strings.HasSuffix(mediaType, pattern[1:])
	}
	if idx := strings.Index(pattern, "/*+"); idx > 0 {
		return strings.HasPrefix(mediaType, pattern[:idx+1]) && strings.HasSuffix(mediaType, pattern[idx+2:])
	}
	return false
}

// isHTTP2Error detects failures typical of HTTP/2 negotiation while ignoring
// local guard errors and request URL substrings wrapped in *url.Error.
func isHTTP2Error(err error) bool {
	if err == nil ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, ErrPrivateAddress) ||
		errors.Is(err, ErrTooManyRedirects) ||
		errors.Is(err, ErrDisallowedContentType) {
		return false
	}
	var ue *neturl.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "internal_error") ||
		strings.Contains(s, "http/2") ||
		strings.Contains(s, "http2") ||
		strings.Contains(s, "stream id")
}
