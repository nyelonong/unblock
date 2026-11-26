package unblock

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestGetRealServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("X-Test", "yes")
		_, _ = w.Write([]byte("<html>hello</html>"))
	}))
	defer srv.Close()

	c := New(Options{Timeout: 5 * time.Second})
	ctx := context.Background()

	resp, err := c.Get(ctx, srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != 200 || string(resp.Body) != "<html>hello</html>" {
		t.Fatalf("unexpected response: %d %q", resp.StatusCode, resp.Body)
	}
	if resp.Get("x-test") != "yes" {
		t.Errorf("header missing: %v", resp.Header)
	}
	if resp.Blocked() != nil {
		t.Errorf("a normal response must not be classified as a block")
	}

	head, err := c.Head(ctx, srv.URL)
	if err != nil {
		t.Fatalf("Head: %v", err)
	}
	if head.StatusCode != 200 {
		t.Errorf("HEAD status = %d", head.StatusCode)
	}
}

func TestMaxBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/exact" {
			_, _ = w.Write([]byte(strings.Repeat("y", 100)))
			return
		}
		_, _ = w.Write([]byte(strings.Repeat("x", 10_000)))
	}))
	defer srv.Close()

	c := New(Options{Timeout: 5 * time.Second, MaxBody: 100})
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(resp.Body) != 100 {
		t.Errorf("body = %d bytes, want 100", len(resp.Body))
	}
	if !resp.Truncated {
		t.Error("Truncated = false, want true when body exceeds MaxBody")
	}

	exact, err := c.Get(context.Background(), srv.URL+"/exact")
	if err != nil {
		t.Fatalf("Get(/exact): %v", err)
	}
	if len(exact.Body) != 100 || exact.Truncated {
		t.Errorf("exact MaxBody response: len=%d truncated=%t, want 100 and false", len(exact.Body), exact.Truncated)
	}
}

func TestHeadersOption(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Custom")))
	}))
	defer srv.Close()

	c := New(Options{Timeout: 5 * time.Second, Headers: map[string]string{"x-custom": "abc"}})
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(resp.Body) != "abc" {
		t.Errorf("header was not sent, body = %q", resp.Body)
	}
}

func TestForceHTTP1(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := New(Options{Timeout: 5 * time.Second, ForceHTTP1: true})
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !resp.HTTP1 {
		t.Error("HTTP1 flag should be true when ForceHTTP1 is set")
	}
}

func TestProtocolRacingOption(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	// httptest serves plain TCP, so racing falls back to HTTP/1.1 or HTTP/2.
	// The assertion is that enabling the option does not break normal requests
	// and that the negotiated protocol is reported.
	c := New(Options{Timeout: 5 * time.Second, ProtocolRacing: true})
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if resp.Proto == "" {
		t.Error("Proto should be reported")
	}
}

func TestClassify(t *testing.T) {
	fixedNow := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name         string
		status       int
		header       map[string]string
		body         string
		wantKind     string
		wantProvider string
		wantCode     string
		wantRetry    time.Duration
	}{
		{
			name:         "challenge via cf-mitigated header",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-mitigated": "challenge", "cf-ray": "abc-JKT"},
			body:         "<html>checking your browser</html>",
			wantKind:     "CF_CHALLENGE",
			wantProvider: "cloudflare",
		},
		{
			name:         "challenge via body marker",
			status:       503,
			header:       map[string]string{"server": "cloudflare"},
			body:         `<script>window._cf_chl_opt={}</script>`,
			wantKind:     "CF_CHALLENGE",
			wantProvider: "cloudflare",
		},
		{
			name:         "firewall rule 1020",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:         "<title>Attention Required! | Cloudflare</title><h2>Error 1020</h2>",
			wantKind:     "CF_BLOCK_1020",
			wantProvider: "cloudflare",
			wantCode:     "1020",
		},
		{
			name:         "browser signature banned 1010",
			status:       403,
			header:       map[string]string{"server": "cloudflare"},
			body:         "<h2>Error 1010</h2>Access denied",
			wantKind:     "CF_BLOCK_1010",
			wantProvider: "cloudflare",
			wantCode:     "1010",
		},
		{
			name:         "cloudflare 429 plain text error code 1015 with retry-after seconds",
			status:       429,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc", "retry-after": "45"},
			body:         "error code: 1015",
			wantKind:     "CF_BLOCK_1015",
			wantProvider: "cloudflare",
			wantCode:     "1015",
			wantRetry:    45 * time.Second,
		},
		{
			name:         "cloudflare 429 rate limited prose with http-date retry-after",
			status:       429,
			header:       map[string]string{"server": "cloudflare", "retry-after": "Thu, 26 Nov 2026 12:02:00 GMT"},
			body:         "<html>You are being rate limited</html>",
			wantKind:     "CF_BLOCK_1015",
			wantProvider: "cloudflare",
			wantCode:     "1015",
			wantRetry:    2 * time.Minute,
		},
		{
			name:         "cloudflare 429 empty body",
			status:       429,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:         "",
			wantKind:     "CF_BLOCK_1015",
			wantProvider: "cloudflare",
			wantCode:     "1015",
		},
		{
			name:     "origin 429 JSON behind cloudflare is not a waf block",
			status:   429,
			header:   map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:     `{"error":"too many requests"}`,
			wantKind: "",
		},
		{
			name:     "origin 429 JSON with timestamp or numeric error behind cloudflare is not a waf block",
			status:   429,
			header:   map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:     `{"message":"error 2026-11-26T12:00:00Z: Error 1001 quota exceeded, error code: 4290"}`,
			wantKind: "",
		},
		{
			name:         "block without an error code",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "x"},
			body:         "<title>Attention Required! | Cloudflare</title>",
			wantKind:     "CF_BLOCK_GENERIC",
			wantProvider: "cloudflare",
		},
		{
			name:         "sucuri waf",
			status:       403,
			header:       map[string]string{"x-sucuri-id": "1234"},
			body:         "blocked",
			wantKind:     "WAF_GENERIC",
			wantProvider: "sucuri",
		},
		{
			name:         "vercel challenge",
			status:       403,
			header:       map[string]string{"x-vercel-mitigated": "challenge"},
			body:         "",
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "vercel",
		},
		{
			name:         "vercel challenge behind cloudflare cdn with empty body",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc", "x-vercel-mitigated": "challenge"},
			body:         "",
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "vercel",
		},
		{
			name:         "aws waf captcha on 405",
			status:       405,
			header:       map[string]string{"x-amzn-waf-action": "captcha"},
			body:         "",
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "aws-waf",
		},
		{
			name:     "aws waf allow header is not a block",
			status:   403,
			header:   map[string]string{"x-amzn-waf-action": "allow"},
			body:     "forbidden",
			wantKind: "",
		},
		{
			name:         "datadome 429 rate limit with huge retry-after clamped",
			status:       429,
			header:       map[string]string{"x-datadome": "protected", "retry-after": "999999999999999999"},
			body:         "rate limit",
			wantKind:     "WAF_RATE_LIMIT",
			wantProvider: "datadome",
			wantRetry:    MaxRetryAfter,
		},
		{
			name:         "perimeterx challenge body",
			status:       403,
			header:       map[string]string{},
			body:         `<div id="px-captcha"></div>`,
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "perimeterx",
		},
		{
			name:     "plain 403 from the origin",
			status:   403,
			header:   map[string]string{},
			body:     "<html>forbidden</html>",
			wantKind: "",
		},
		{
			name:         "403 without a body (HEAD)",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:         "",
			wantKind:     "CF_BLOCK_GENERIC",
			wantProvider: "cloudflare",
		},
		{
			name:     "404 is not a block",
			status:   404,
			header:   map[string]string{"server": "cloudflare"},
			body:     "not found",
			wantKind: "",
		},
		{
			name:     "403 behind cloudflare but not a bot block",
			status:   403,
			header:   map[string]string{"server": "cloudflare"},
			body:     "<html>this page is for members only</html>",
			wantKind: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tc.header {
				h.Set(k, v)
			}
			r := &Response{StatusCode: tc.status, Header: h, Body: []byte(tc.body)}
			got := classifyAt(r, fixedNow)
			if tc.wantKind == "" {
				if got != nil {
					t.Fatalf("Classify = %+v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("Classify = nil, want %s", tc.wantKind)
			}
			if got.Kind != tc.wantKind {
				t.Errorf("kind = %s, want %s", got.Kind, tc.wantKind)
			}
			if got.Provider != tc.wantProvider {
				t.Errorf("provider = %s, want %s", got.Provider, tc.wantProvider)
			}
			if got.Code != tc.wantCode {
				t.Errorf("code = %s, want %s", got.Code, tc.wantCode)
			}
			if got.RetryAfter != tc.wantRetry {
				t.Errorf("retryAfter = %s, want %s", got.RetryAfter, tc.wantRetry)
			}
			if got.Hint == "" {
				t.Error("a block must carry a hint")
			}
		})
	}
}

func TestChallengeAndRateLimited(t *testing.T) {
	if !(&Block{Kind: "CF_CHALLENGE"}).Challenge() {
		t.Error("CF_CHALLENGE should report Challenge() = true")
	}
	if !(&Block{Kind: "WAF_CHALLENGE"}).Challenge() {
		t.Error("WAF_CHALLENGE should report Challenge() = true")
	}
	if (&Block{Kind: "CF_BLOCK_1020"}).Challenge() {
		t.Error("CF_BLOCK_1020 is not a challenge a browser can resolve")
	}
	if !(&Block{Kind: "CF_BLOCK_1015"}).RateLimited() || !(&Block{Kind: "WAF_RATE_LIMIT"}).RateLimited() {
		t.Error("1015 and WAF_RATE_LIMIT should report RateLimited() = true")
	}
	if (&Block{Kind: "CF_BLOCK_1020"}).RateLimited() {
		t.Error("CF_BLOCK_1020 should not report RateLimited() = true")
	}
	var b *Block
	if b.Challenge() || b.RateLimited() {
		t.Error("a nil Block must not panic and must return false")
	}
}

func TestParseRetryAfterEdgeCases(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for _, in := range []string{"", "0", "-5", "-9999999999999999999999999", "not-a-date", "Thu, 26 Nov 2026 11:59:00 GMT"} {
		if got := parseRetryAfter(in, now); got != 0 {
			t.Errorf("parseRetryAfter(%q) = %s, want 0", in, got)
		}
	}
	if got := parseRetryAfter("9999999999999999999999999", now); got != MaxRetryAfter {
		t.Errorf("25-digit Retry-After = %s, want %s", got, MaxRetryAfter)
	}
}

func TestCooldown(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	cd := NewCooldown(50 * time.Millisecond)
	cd.now = func() time.Time { return now }

	if !cd.Allow("example.id") {
		t.Fatal("a new host should be allowed")
	}
	cd.Mark("example.id")
	if cd.Allow("example.id") {
		t.Error("a marked host should be denied")
	}
	if cd.Remaining("example.id") != 50*time.Millisecond {
		t.Errorf("Remaining = %s, want 50ms", cd.Remaining("example.id"))
	}
	if !cd.Allow("other.id") {
		t.Error("other hosts must not be affected")
	}
	cd.Reset("example.id")
	if !cd.Allow("example.id") {
		t.Error("after Reset the host should be allowed again")
	}

	cd.MarkFor("custom.id", 2*time.Minute)
	if cd.Remaining("custom.id") != 2*time.Minute {
		t.Errorf("MarkFor Remaining = %s, want 2m", cd.Remaining("custom.id"))
	}
	now = now.Add(2*time.Minute + time.Millisecond)
	if !cd.Allow("custom.id") {
		t.Error("the cooldown should have expired")
	}
}

func TestCooldownBoundedEviction(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	cd := NewCooldown(time.Hour)
	cd.now = func() time.Time { return now }

	cd.MarkFor("earliest.test", time.Minute)
	for i := 1; i < maxCooldownEntries; i++ {
		cd.MarkFor("host-"+strings.Repeat("a", i%5)+string(rune('0'+i%10))+time.Duration(i).String(), 2*time.Hour)
	}
	cd.MarkFor("overflow.test", 2*time.Hour)

	cd.mu.Lock()
	n := len(cd.until)
	cd.mu.Unlock()
	if n > maxCooldownEntries {
		t.Fatalf("entries = %d, want <= %d", n, maxCooldownEntries)
	}
	if !cd.Allow("earliest.test") {
		t.Error("earliest-expiring host should have been evicted at capacity")
	}
}

func TestHostOf(t *testing.T) {
	cases := map[string]string{
		"https://a.b.c/path":      "a.b.c",
		"http://localhost:8080/x": "localhost",
		"not a url":               "not a url",
	}
	for in, want := range cases {
		if got := HostOf(in); got != want {
			t.Errorf("HostOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMatchMediaTypePatterns(t *testing.T) {
	cases := []struct {
		pattern   string
		mediaType string
		want      bool
	}{
		{"application/json", "application/json", true},
		{"text/*", "text/html", true},
		{"text/*", "application/json", false},
		{"*+json", "application/problem+json", true},
		{"application/*+xml", "application/atom+xml", true},
		{"application/*+xml", "text/xml", false},
		{"*/*", "", true},
		{"text/*", "", false},
	}
	for _, tc := range cases {
		if got := matchMediaType(tc.pattern, tc.mediaType); got != tc.want {
			t.Errorf("matchMediaType(%q, %q) = %t, want %t", tc.pattern, tc.mediaType, got, tc.want)
		}
	}
}

func TestAllowedContentTypesAndWAFException(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/json":
			w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/video":
			w.Header().Set("Content-Type", "video/mp4")
			_, _ = w.Write([]byte("0123456789"))
		case "/waf403":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Cf-Ray", "abc-SIN")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<title>Attention Required! | Cloudflare</title><h2>Error 1020</h2>"))
		case "/waf429-empty":
			w.Header()["Content-Type"] = nil
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Cf-Ray", "abc")
			w.WriteHeader(http.StatusTooManyRequests)
		case "/vercel403-empty":
			w.Header()["Content-Type"] = nil
			w.Header().Set("X-Vercel-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
		case "/untyped-ok":
			w.Header()["Content-Type"] = nil
			_, _ = w.Write([]byte("hello"))
		case "/waf403-huge":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Cf-Ray", "abc-SIN")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<title>Attention Required! | Cloudflare</title><h2>Error 1020</h2>" + strings.Repeat("x", wafTextCap+1024)))
		}
	}))
	defer srv.Close()

	c := New(Options{
		Timeout:             5 * time.Second,
		AllowedContentTypes: []string{"application/json", "*+json"},
	})
	ctx := context.Background()

	okResp, err := c.Get(ctx, srv.URL+"/json")
	if err != nil || string(okResp.Body) != `{"ok":true}` {
		t.Fatalf("Get(/json) = %+v, %v", okResp, err)
	}

	if _, err := c.Get(ctx, srv.URL+"/video"); !errors.Is(err, ErrDisallowedContentType) {
		t.Fatalf("Get(/video) err = %v, want ErrDisallowedContentType", err)
	}

	if _, err := c.Get(ctx, srv.URL+"/untyped-ok"); !errors.Is(err, ErrDisallowedContentType) {
		t.Fatalf("Get(/untyped-ok) err = %v, want ErrDisallowedContentType", err)
	}

	wafResp, err := c.Get(ctx, srv.URL+"/waf403")
	if err != nil {
		t.Fatalf("Get(/waf403): %v", err)
	}
	if b := wafResp.Blocked(); b == nil || b.Kind != "CF_BLOCK_1020" {
		t.Fatalf("JSON-restricted client must still classify 403 HTML WAF block, got %+v", b)
	}

	cf429, err := c.Get(ctx, srv.URL+"/waf429-empty")
	if err != nil {
		t.Fatalf("Get(/waf429-empty): %v", err)
	}
	if b := cf429.Blocked(); b == nil || b.Kind != "CF_BLOCK_1015" {
		t.Fatalf("untyped empty 429 block = %+v, want CF_BLOCK_1015", b)
	}

	vc403, err := c.Get(ctx, srv.URL+"/vercel403-empty")
	if err != nil {
		t.Fatalf("Get(/vercel403-empty): %v", err)
	}
	if b := vc403.Blocked(); b == nil || b.Kind != "WAF_CHALLENGE" || b.Provider != "vercel" {
		t.Fatalf("untyped empty 403 vercel = %+v, want WAF_CHALLENGE (vercel)", b)
	}

	hugeWAF, err := c.Get(ctx, srv.URL+"/waf403-huge")
	if err != nil {
		t.Fatalf("Get(/waf403-huge): %v", err)
	}
	if len(hugeWAF.Body) != wafTextCap || !hugeWAF.Truncated {
		t.Fatalf("huge WAF body = %d bytes, truncated = %t; want %d and true", len(hugeWAF.Body), hugeWAF.Truncated, wafTextCap)
	}
	if b := hugeWAF.Blocked(); b == nil || b.Kind != "CF_BLOCK_1020" {
		t.Fatalf("huge WAF block = %+v, want CF_BLOCK_1020", b)
	}
}

func TestRedirectControls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		step, _ := strconv.Atoi(r.URL.Query().Get("step"))
		if step < 3 {
			http.Redirect(w, r, "/hop?step="+strconv.Itoa(step+1), http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("final"))
	}))
	defer srv.Close()
	ctx := context.Background()

	noRedir := New(Options{Timeout: 5 * time.Second, DisableRedirects: true})
	r0, err := noRedir.Get(ctx, srv.URL+"/hop?step=0")
	if err != nil {
		t.Fatalf("DisableRedirects Get: %v", err)
	}
	if r0.StatusCode != http.StatusFound || r0.Get("Location") != "/hop?step=1" {
		t.Fatalf("DisableRedirects = %d Location=%q, want 302 /hop?step=1", r0.StatusCode, r0.Get("Location"))
	}

	cap2 := New(Options{Timeout: 5 * time.Second, MaxRedirects: 2})
	if _, err := cap2.Get(ctx, srv.URL+"/hop?step=0"); !errors.Is(err, ErrTooManyRedirects) {
		t.Fatalf("3-hop chain with MaxRedirects=2 err = %v, want ErrTooManyRedirects", err)
	}
	r2, err := cap2.Get(ctx, srv.URL+"/hop?step=1")
	if err != nil || string(r2.Body) != "final" {
		t.Fatalf("2-hop chain with MaxRedirects=2 = %+v, %v; want final", r2, err)
	}
}

func TestStdAttemptParityWithProxyTLSAndRedirects(t *testing.T) {
	proxy := newCountingProxy(t)
	var hits atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/done", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("std-ok"))
	}))
	defer target.Close()

	c := &Client{
		opts: Options{
			Timeout:            5 * time.Second,
			MaxBody:            DefaultMaxBody,
			ProxyURL:           proxy.proxyURL(t),
			InsecureSkipVerify: true,
			MaxRedirects:       1,
		},
	}
	resp, err := c.DoRequest(context.Background(), Request{URL: target.URL + "/start"})
	if err != nil || string(resp.Body) != "std-ok" {
		t.Fatalf("stdAttempt = %+v, %v", resp, err)
	}
	if atomic.LoadInt32(&proxy.tunnels) == 0 || hits.Load() != 2 {
		t.Fatalf("proxy tunnels = %d, target hits = %d; want >0 and 2", proxy.tunnels, hits.Load())
	}
}

func TestSharedCookieJarAcrossHTTP1FallbackAndAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "xyz", Path: "/"})
			_, _ = w.Write([]byte("logged-in"))
		case "/me":
			sid := ""
			if ck, err := r.Cookie("sid"); err == nil {
				sid = ck.Value
			}
			seeded := ""
			if ck, err := r.Cookie("seeded"); err == nil {
				seeded = ck.Value
			}
			_, _ = w.Write([]byte(sid + ":" + seeded))
		}
	}))
	defer srv.Close()

	c := New(Options{Timeout: 5 * time.Second})
	ctx := context.Background()

	if _, err := c.Get(ctx, srv.URL+"/login"); err != nil {
		t.Fatalf("Get(/login): %v", err)
	}
	cookies := c.Cookies(srv.URL)
	if len(cookies) != 1 || cookies[0].Name != "sid" || cookies[0].Value != "xyz" {
		t.Fatalf("Cookies() = %+v, want [sid=xyz]", cookies)
	}

	c.SetCookies(srv.URL, []*http.Cookie{{Name: "seeded", Value: "42", Path: "/"}})

	// Force the lazy HTTP/1.1 fallback client directly to prove both transports
	// share the same underlying jar.
	h1Resp, err := c.attempt(ctx, http.MethodGet, srv.URL+"/me", DefaultHeaders("chrome_133"), nil, c.clientFor(true), 2)
	if err != nil {
		t.Fatalf("h1 attempt: %v", err)
	}
	if string(h1Resp.Body) != "xyz:42" {
		t.Fatalf("h1 fallback cookies = %q, want %q", h1Resp.Body, "xyz:42")
	}
}

func TestDisableCookiesSuppressesStorageAndTransmission(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			http.SetCookie(w, &http.Cookie{Name: "track", Value: "1", Path: "/"})
			http.Redirect(w, r, "/echo", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(r.Header.Get("Cookie")))
	}))
	defer srv.Close()

	c := New(Options{Timeout: 5 * time.Second, DisableCookies: true})
	ctx := context.Background()

	c.SetCookies(srv.URL, []*http.Cookie{{Name: "manual", Value: "9", Path: "/"}})
	if got := c.Cookies(srv.URL); got != nil {
		t.Fatalf("Cookies() with DisableCookies = %+v, want nil", got)
	}

	r1, err := c.Get(ctx, srv.URL+"/set")
	if err != nil || len(r1.Body) != 0 {
		t.Fatalf("redirected Get(/set) body = %q, err = %v; want empty Cookie header", r1.Body, err)
	}
	r2, err := c.Get(ctx, srv.URL+"/echo")
	if err != nil || len(r2.Body) != 0 {
		t.Fatalf("repeat Get(/echo) body = %q, err = %v; want empty Cookie header", r2.Body, err)
	}
}

func TestIsHTTP2ErrorUnwrapsURLErrorAndExcludesGuards(t *testing.T) {
	nonH2 := []error{
		nil,
		&neturl.Error{Op: "Get", URL: "https://http2.example/internal_error", Err: ErrPrivateAddress},
		&neturl.Error{Op: "Get", URL: "https://http2.example/x", Err: errors.New("connection refused")},
		&neturl.Error{Op: "Get", URL: "https://http2.example/stream%20id", Err: ErrTooManyRedirects},
		ErrDisallowedContentType,
		context.Canceled,
	}
	for _, err := range nonH2 {
		if isHTTP2Error(err) {
			t.Errorf("isHTTP2Error(%v) = true, want false", err)
		}
	}

	h2 := &neturl.Error{Op: "Get", URL: "https://ok.example/", Err: errors.New("stream ID 1; INTERNAL_ERROR")}
	if !isHTTP2Error(h2) {
		t.Errorf("isHTTP2Error(%v) = false, want true", h2)
	}
}
