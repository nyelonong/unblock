package unblock

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bogdanfinn/tls-client/profiles"
)

// identity returns the authoritative client/version pair for a preset, so tests
// assert against the package instead of hardcoded browser versions.
func identity(name string) (string, string, string) {
	id := profiles.MappedTLSClients[name].GetClientHelloId()
	major, _ := splitVersion(id.Version)
	return id.Client, id.Version, major
}

func TestDefaultHeadersMatchProfile(t *testing.T) {
	for _, name := range []string{"chrome_133", "chrome_144", "brave_146", "opera_90"} {
		client, _, major := identity(name)
		h := DefaultHeaders(name)

		ua := h["user-agent"]
		if ua == "" || strings.Contains(ua, "Go-http-client") {
			t.Errorf("%s: user-agent = %q, must be a browser UA", name, ua)
		}
		if !strings.Contains(ua, "/"+major) {
			t.Errorf("%s: user-agent = %q, want version %s from the profile", name, ua, major)
		}
		// UA and client hints must agree, or the pair looks forged.
		if got := h["sec-ch-ua"]; !strings.Contains(got, `v="`+major+`"`) {
			t.Errorf("%s: sec-ch-ua = %q, want v=%s", name, got, major)
		}
		if got := h["sec-ch-ua"]; !strings.Contains(got, client) {
			t.Errorf("%s: sec-ch-ua = %q, want brand %q", name, got, client)
		}
	}
}

func TestDefaultHeadersFirefoxAndSafari(t *testing.T) {
	ff := DefaultHeaders("firefox_123")
	_, _, ffMajor := identity("firefox_123")
	if !strings.Contains(ff["user-agent"], "Firefox/"+ffMajor) {
		t.Errorf("firefox ua = %q", ff["user-agent"])
	}
	if _, ok := ff["sec-ch-ua"]; ok {
		t.Error("firefox must not send sec-ch-ua")
	}

	sf := DefaultHeaders("safari_16_0")
	id := profiles.MappedTLSClients["safari_16_0"].GetClientHelloId()
	if !strings.Contains(sf["user-agent"], "Version/"+id.Version) {
		t.Errorf("safari ua = %q, want Version/%s", sf["user-agent"], id.Version)
	}

	ios := DefaultHeaders("safari_ios_18_5")
	if !strings.Contains(ios["user-agent"], "iPhone") || !strings.Contains(ios["user-agent"], "Mobile/15E148") {
		t.Errorf("ios ua = %q", ios["user-agent"])
	}
}

func TestDefaultHeadersCommon(t *testing.T) {
	h := DefaultHeaders("chrome_133")
	if h["accept"] == "" || h["accept-language"] == "" {
		t.Error("content negotiation headers must be present")
	}
	// accept-encoding must stay unset: the transport adds it and decompresses.
	// Setting it here leaves the body compressed.
	if _, ok := h["accept-encoding"]; ok {
		t.Error("accept-encoding must be left to the transport")
	}
	if h["sec-fetch-mode"] != "navigate" {
		t.Errorf("sec-fetch-mode = %q", h["sec-fetch-mode"])
	}
}

func TestDefaultHeadersUnknownProfile(t *testing.T) {
	// Non-browser presets must still not leak Go's default user agent.
	for _, name := range []string{"mms_ios_2", "cloudscraper", "tidak_ada_999"} {
		ua := DefaultHeaders(name)["user-agent"]
		if ua == "" || strings.Contains(ua, "Go-http-client") {
			t.Errorf("%s: user-agent = %q", name, ua)
		}
	}
}

func TestDefaultHeadersPSKSuffix(t *testing.T) {
	plain := DefaultHeaders("brave_146")
	psk := DefaultHeaders("brave_146_PSK")
	if plain["user-agent"] != psk["user-agent"] {
		t.Errorf("PSK variant should not change the UA: %q vs %q", plain["user-agent"], psk["user-agent"])
	}
}

func TestBuildRequestHeadersOverridesAndRefererPrecedence(t *testing.T) {
	clientHeaders := map[string]string{
		"ACCEPT-LANGUAGE": "id-ID,id;q=0.9",
		"Referer":         "https://base.example/home",
	}

	h := buildRequestHeaders("chrome_133", "", clientHeaders, http.MethodPost, Request{
		Method:  http.MethodPost,
		URL:     "https://api.example/submit",
		Referer: "https://req.example/form",
	}, FetchModeCORS)
	if h["accept-language"] != "id-ID,id;q=0.9" {
		t.Errorf("override ignored: %q", h["accept-language"])
	}
	if !strings.Contains(h["user-agent"], "Chrome/") {
		t.Error("defaults must survive an override of another header")
	}
	if h["referer"] != "https://req.example/form" {
		t.Errorf("referer = %q, want Request.Referer to beat Options.Headers", h["referer"])
	}
	if h["origin"] != "https://req.example" || h["sec-fetch-site"] != "cross-site" {
		t.Errorf("origin/site = %q / %q", h["origin"], h["sec-fetch-site"])
	}

	h2 := buildRequestHeaders("chrome_133", "", clientHeaders, http.MethodPost, Request{
		Method:  http.MethodPost,
		URL:     "https://api.example/submit",
		Referer: "https://req.example/form",
		Headers: map[string]string{"Referer": "https://explicit.example/step"},
	}, FetchModeCORS)
	if h2["referer"] != "https://explicit.example/step" {
		t.Errorf("explicit Request.Headers Referer = %q, want https://explicit.example/step", h2["referer"])
	}
}

func TestResolveProfileFallsBack(t *testing.T) {
	// A preset that does not exist must degrade to another profile of the same
	// family, never to an empty string.
	got := resolveProfile("chrome_999", "chrome")
	if got == "" {
		t.Fatal("resolveProfile returned an empty name")
	}
	if _, ok := profiles.MappedTLSClients[got]; !ok {
		t.Fatalf("%q is not a known profile", got)
	}
	if client := profiles.MappedTLSClients[got].GetClientHelloId().Client; client != "Chrome" {
		t.Errorf("fallback client = %q, want Chrome", client)
	}
}

func TestDefaultAttemptsUseKnownProfiles(t *testing.T) {
	for _, a := range DefaultAttempts() {
		if _, ok := profiles.MappedTLSClients[a.Profile]; !ok {
			t.Errorf("attempt uses unknown profile %q", a.Profile)
		}
	}
}

func TestBuildRequestHeadersNavigateVsCORS(t *testing.T) {
	navReq := Request{Method: http.MethodGet, URL: "https://api.example.com/home"}
	navMode, err := resolveFetchMode(http.MethodGet, navReq)
	if err != nil || navMode != FetchModeNavigate {
		t.Fatalf("resolveFetchMode(GET) = %q, %v; want %q", navMode, err, FetchModeNavigate)
	}
	nav := buildRequestHeaders("chrome_133", "", nil, http.MethodGet, navReq, navMode)
	if nav["sec-fetch-dest"] != "document" || nav["sec-fetch-mode"] != "navigate" || nav["sec-fetch-site"] != "none" {
		t.Errorf("navigate sec-fetch = %v", nav)
	}
	if nav["sec-fetch-user"] != "?1" || nav["upgrade-insecure-requests"] != "1" {
		t.Errorf("navigate flags missing: %v", nav)
	}

	postReq := Request{
		Method:      http.MethodPost,
		URL:         "https://api.example.com:443/v1/next",
		Referer:     "https://api.example.com/watch?v=1",
		ContentType: "application/json",
		Body:        []byte(`{}`),
	}
	corsMode, err := resolveFetchMode(http.MethodPost, postReq)
	if err != nil || corsMode != FetchModeCORS {
		t.Fatalf("resolveFetchMode(POST) = %q, %v; want %q", corsMode, err, FetchModeCORS)
	}
	cors := buildRequestHeaders("chrome_133", "", map[string]string{"x-client": "base"}, http.MethodPost, postReq, corsMode)
	if cors["accept"] != "*/*" || cors["sec-fetch-dest"] != "empty" || cors["sec-fetch-mode"] != "cors" {
		t.Errorf("cors headers = %v", cors)
	}
	if cors["sec-fetch-site"] != "same-origin" || cors["origin"] != "https://api.example.com" {
		t.Errorf("same-origin derivation = site %q, origin %q", cors["sec-fetch-site"], cors["origin"])
	}
	if _, ok := cors["sec-fetch-user"]; ok {
		t.Error("cors request must omit sec-fetch-user")
	}
	if _, ok := cors["upgrade-insecure-requests"]; ok {
		t.Error("cors request must omit upgrade-insecure-requests")
	}
	if cors["content-type"] != "application/json" || cors["x-client"] != "base" {
		t.Errorf("merged headers = %v", cors)
	}

	crossGet := Request{
		Method:    http.MethodGet,
		URL:       "https://cdn.other.com/data.json",
		Referer:   "https://app.example.com/dashboard",
		FetchMode: FetchModeCORS,
		Headers:   map[string]string{"X-Client": "per-req"},
	}
	cross := buildRequestHeaders("chrome_133", "", map[string]string{"x-client": "base"}, http.MethodGet, crossGet, FetchModeCORS)
	if cross["sec-fetch-site"] != "cross-site" || cross["origin"] != "https://app.example.com" {
		t.Errorf("cross-origin GET cors = site %q, origin %q", cross["sec-fetch-site"], cross["origin"])
	}
	if cross["x-client"] != "per-req" {
		t.Errorf("per-request header override = %q, want per-req", cross["x-client"])
	}

	v6Req := Request{
		Method:  http.MethodPost,
		URL:     "https://[::1]:443/rpc",
		Referer: "https://[::1]/app",
	}
	v6 := buildRequestHeaders("chrome_133", "", nil, http.MethodPost, v6Req, FetchModeCORS)
	if v6["sec-fetch-site"] != "same-origin" || v6["origin"] != "https://[::1]" {
		t.Errorf("IPv6 origin = site %q, origin %q", v6["sec-fetch-site"], v6["origin"])
	}

	if _, err := resolveFetchMode(http.MethodGet, Request{FetchMode: "bogus"}); err == nil {
		t.Error("want error on unsupported FetchMode")
	}
}

func captureWireHeaderOrder(t *testing.T, profile string) []string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	type result struct {
		headers []string
		err     error
	}
	ch := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			ch <- result{err: err}
			return
		}
		defer conn.Close()

		r := bufio.NewReader(conn)
		if _, err := r.ReadString('\n'); err != nil { // request line
			ch <- result{err: err}
			return
		}
		var names []string
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				ch <- result{err: err}
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			if idx := strings.IndexByte(line, ':'); idx > 0 {
				names = append(names, strings.ToLower(strings.TrimSpace(line[:idx])))
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"))
		ch <- result{headers: names}
	}()

	c := New(Options{Profile: profile, ForceHTTP1: true, Timeout: 5 * time.Second})
	resp, err := c.Get(context.Background(), "http://"+ln.Addr().String()+"/test")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("Get(%s) = %+v, %v", profile, resp, err)
	}
	res := <-ch
	if res.err != nil {
		t.Fatalf("wire server(%s): %v", profile, res.err)
	}
	return res.headers
}

func assertOrderBefore(t *testing.T, headers []string, sequence ...string) {
	t.Helper()
	pos := make(map[string]int, len(headers))
	for i, h := range headers {
		if _, exists := pos[h]; !exists {
			pos[h] = i
		}
	}
	for i := 0; i < len(sequence); i++ {
		p, ok := pos[sequence[i]]
		if !ok {
			t.Fatalf("header %q missing from wire headers %v", sequence[i], headers)
		}
		if i > 0 {
			prev := sequence[i-1]
			if pos[prev] >= p {
				t.Errorf("wire order %q (idx %d) should precede %q (idx %d); got %v", prev, pos[prev], sequence[i], p, headers)
			}
		}
	}
}

func TestHeaderOrderOnWire(t *testing.T) {
	chromeHeaders := captureWireHeaderOrder(t, "chrome_133")
	assertOrderBefore(t, chromeHeaders,
		"sec-ch-ua", "user-agent", "accept", "sec-fetch-site", "sec-fetch-dest", "accept-language",
	)
	for _, h := range chromeHeaders {
		if h == "header-order:" || h == "pheader-order:" {
			t.Fatalf("magic fhttp order key %q leaked onto the wire: %v", h, chromeHeaders)
		}
	}

	firefoxHeaders := captureWireHeaderOrder(t, "firefox_123")
	assertOrderBefore(t, firefoxHeaders,
		"user-agent", "accept", "accept-language", "sec-fetch-dest",
	)
}

func TestPseudoHeaderOrderByFamily(t *testing.T) {
	chrome := pseudoHeaderOrder("chrome_133")
	firefox := pseudoHeaderOrder("firefox_123")
	safari := pseudoHeaderOrder("safari_16_0")

	if len(chrome) == 0 || len(firefox) == 0 || len(safari) == 0 {
		t.Fatalf("pseudo-header orders must be non-empty: chrome=%v firefox=%v safari=%v", chrome, firefox, safari)
	}
	if strings.Join(chrome, ",") == strings.Join(firefox, ",") {
		t.Errorf("chrome and firefox pseudo-header orders should differ: %v", chrome)
	}
	if strings.Join(chrome, ",") == strings.Join(safari, ",") {
		t.Errorf("chrome and safari pseudo-header orders should differ: %v", chrome)
	}
}

func TestPlatformHeaders(t *testing.T) {
	linux := DefaultHeadersForPlatform("chrome_133", PlatformLinux)
	if !strings.Contains(linux["user-agent"], "X11; Linux x86_64") || linux["sec-ch-ua-platform"] != `"Linux"` {
		t.Errorf("linux chrome headers = ua=%q plat=%q", linux["user-agent"], linux["sec-ch-ua-platform"])
	}

	mac := DefaultHeadersForPlatform("chrome_133", PlatformMacOS)
	if !strings.Contains(mac["user-agent"], "Macintosh; Intel Mac OS X 10_15_7") || mac["sec-ch-ua-platform"] != `"macOS"` {
		t.Errorf("mac chrome headers = ua=%q plat=%q", mac["user-agent"], mac["sec-ch-ua-platform"])
	}

	win := DefaultHeadersForPlatform("chrome_133", PlatformWindows)
	if !strings.Contains(win["user-agent"], "Windows NT 10.0; Win64; x64") || win["sec-ch-ua-platform"] != `"Windows"` {
		t.Errorf("windows chrome headers = ua=%q plat=%q", win["user-agent"], win["sec-ch-ua-platform"])
	}

	ffLinux := DefaultHeadersForPlatform("firefox_123", PlatformLinux)
	if !strings.Contains(ffLinux["user-agent"], "X11; Linux x86_64") {
		t.Errorf("linux firefox ua = %q", ffLinux["user-agent"])
	}

	// Safari and iOS ignore Platform overrides because their profiles are Apple-only.
	sf := DefaultHeadersForPlatform("safari_16_0", PlatformLinux)
	if !strings.Contains(sf["user-agent"], "Macintosh") {
		t.Errorf("safari ua = %q", sf["user-agent"])
	}
	ios := DefaultHeadersForPlatform("safari_ios_18_5", PlatformLinux)
	if !strings.Contains(ios["user-agent"], "iPhone") {
		t.Errorf("ios ua = %q", ios["user-agent"])
	}

	auto := DefaultHeadersForPlatform("chrome_133", PlatformAuto)
	switch runtime.GOOS {
	case "linux":
		if auto["sec-ch-ua-platform"] != `"Linux"` {
			t.Errorf("auto on linux = %q", auto["sec-ch-ua-platform"])
		}
	case "darwin":
		if auto["sec-ch-ua-platform"] != `"macOS"` {
			t.Errorf("auto on darwin = %q", auto["sec-ch-ua-platform"])
		}
	default:
		if auto["sec-ch-ua-platform"] != `"Windows"` {
			t.Errorf("auto on %s = %q", runtime.GOOS, auto["sec-ch-ua-platform"])
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("User-Agent") + "|" + r.Header.Get("Sec-Ch-Ua-Platform")))
	}))
	defer srv.Close()

	c := New(Options{Profile: "chrome_133", Platform: PlatformLinux, Timeout: 5 * time.Second})
	resp, err := c.Get(context.Background(), srv.URL)
	if err != nil {
		t.Fatalf("Client.Get(PlatformLinux): %v", err)
	}
	if !strings.Contains(string(resp.Body), "X11; Linux x86_64") || !strings.HasSuffix(string(resp.Body), `|"Linux"`) {
		t.Errorf("wire headers = %q", resp.Body)
	}
}
