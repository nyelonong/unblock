package unblock

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type trackingBody struct {
	io.Reader
	closed bool
}

func (b *trackingBody) Close() error {
	b.closed = true
	return nil
}

func TestClientRoundTripWithStdHTTPClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.Header().Set("X-Mode", r.Header.Get("Sec-Fetch-Mode"))
			w.Header().Set("X-UA", r.Header.Get("User-Agent"))
			w.Header().Set("X-Custom", r.Header.Get("X-Custom"))
			w.Header().Set("X-Cookie", r.Header.Get("Cookie"))
			_, _ = w.Write([]byte("hello-final"))
		case "/post":
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Mode", r.Header.Get("Sec-Fetch-Mode"))
			w.Header().Set("X-CT", r.Header.Get("Content-Type"))
			w.Header().Set("X-Ref", r.Header.Get("Referer"))
			_, _ = w.Write(raw)
		case "/huge":
			_, _ = w.Write([]byte(strings.Repeat("z", 100)))
		}
	}))
	defer srv.Close()

	rt := New(Options{Timeout: 5 * time.Second})
	hc := &http.Client{Transport: rt}

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Custom", "val1")
	req.Header.Add("Cookie", "a=1")
	req.Header.Add("Cookie", "b=2")

	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("hc.Do(GET): %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "hello-final" {
		t.Fatalf("GET = %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Mode") != FetchModeNavigate {
		t.Errorf("Sec-Fetch-Mode = %q, want %q", resp.Header.Get("X-Mode"), FetchModeNavigate)
	}
	if !strings.Contains(resp.Header.Get("X-UA"), "Chrome/") {
		t.Errorf("User-Agent = %q, want Chrome UA", resp.Header.Get("X-UA"))
	}
	if resp.Header.Get("X-Custom") != "val1" {
		t.Errorf("X-Custom = %q, want val1", resp.Header.Get("X-Custom"))
	}
	if resp.Header.Get("X-Cookie") != "a=1; b=2" {
		t.Errorf("Cookie = %q, want a=1; b=2", resp.Header.Get("X-Cookie"))
	}
	if resp.Request.URL.String() != srv.URL+"/final" {
		t.Errorf("resp.Request.URL = %q, want %q", resp.Request.URL.String(), srv.URL+"/final")
	}
	if req.URL.String() != srv.URL+"/start" {
		t.Errorf("caller req.URL mutated to %q", req.URL.String())
	}

	// POST with JSON body and Referer closes request body and uses CORS mode.
	tb := &trackingBody{Reader: strings.NewReader(`{"ok":true}`)}
	postReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/post", nil)
	postReq.Body = tb
	postReq.Header.Set("Content-Type", "application/json")
	postReq.Header.Set("Referer", srv.URL+"/app")

	postResp, err := hc.Do(postReq)
	if err != nil {
		t.Fatalf("hc.Do(POST): %v", err)
	}
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if !tb.closed {
		t.Error("RoundTrip must close req.Body")
	}
	if string(postBody) != `{"ok":true}` {
		t.Errorf("POST echoed = %q", postBody)
	}
	if postResp.Header.Get("X-Mode") != FetchModeCORS || postResp.Header.Get("X-CT") != "application/json" || postResp.Header.Get("X-Ref") != srv.URL+"/app" {
		t.Errorf("POST headers = mode=%q ct=%q ref=%q", postResp.Header.Get("X-Mode"), postResp.Header.Get("X-CT"), postResp.Header.Get("X-Ref"))
	}

	// GET with http.NoBody stays navigate mode.
	noBodyReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/final", http.NoBody)
	noBodyResp, err := hc.Do(noBodyReq)
	if err != nil {
		t.Fatalf("hc.Do(GET http.NoBody): %v", err)
	}
	noBodyResp.Body.Close()
	if noBodyResp.Header.Get("X-Mode") != FetchModeNavigate {
		t.Errorf("GET with http.NoBody Sec-Fetch-Mode = %q, want %q", noBodyResp.Header.Get("X-Mode"), FetchModeNavigate)
	}

	// nil request and nil URL errors (and req.Body still closed on error).
	if _, err := rt.RoundTrip(nil); err == nil {
		t.Error("RoundTrip(nil) should fail")
	}
	errBody := &trackingBody{Reader: strings.NewReader("x")}
	if _, err := rt.RoundTrip(&http.Request{Method: http.MethodGet, Body: errBody}); err == nil {
		t.Error("RoundTrip with nil URL should fail")
	}
	if !errBody.closed {
		t.Error("RoundTrip must close req.Body even on error")
	}

	// Truncated response sets ContentLength = -1.
	truncHC := &http.Client{Transport: New(Options{Timeout: 5 * time.Second, MaxBody: 10})}
	truncResp, err := truncHC.Get(srv.URL + "/huge")
	if err != nil {
		t.Fatalf("truncated Get: %v", err)
	}
	truncBytes, _ := io.ReadAll(truncResp.Body)
	truncResp.Body.Close()
	if truncResp.ContentLength != -1 || len(truncBytes) != 10 {
		t.Errorf("truncated response: ContentLength=%d len=%d; want -1 and 10", truncResp.ContentLength, len(truncBytes))
	}
}

func TestLadderRoundTrip(t *testing.T) {
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			}
			return &fakeFetcher{resp: blockedResp()}
		})

	hc := &http.Client{Transport: l}
	resp, err := hc.Get(ladderURL)
	if err != nil {
		t.Fatalf("Ladder RoundTrip Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "<html>ok</html>" {
		t.Fatalf("resp = %d %q", resp.StatusCode, body)
	}
	if resp.Proto != "HTTP/3.0" || resp.ProtoMajor != 3 || resp.ProtoMinor != 0 {
		t.Errorf("proto = %q (%d.%d), want HTTP/3.0 (3.0)", resp.Proto, resp.ProtoMajor, resp.ProtoMinor)
	}

	blockedLadder := NewLadder(Options{}).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakeFetcher{resp: blockedResp()}
		})
	blockedHC := &http.Client{Transport: blockedLadder}
	_, err = blockedHC.Get(ladderURL)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v, want ErrBlocked", err)
	}
	var be *BlockedError
	if !errors.As(err, &be) || be.Block == nil || be.Block.Kind != "CF_BLOCK_GENERIC" {
		t.Fatalf("err = %v, want *BlockedError(CF_BLOCK_GENERIC)", err)
	}
}

func TestRoundTripWithDisableRedirectsLetsStdClientFollow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("at-b"))
	}))
	defer srv.Close()

	var seenVia int
	hc := &http.Client{
		Transport: New(Options{
			DisableRedirects: true,
			DisableCookies:   true,
			Timeout:          5 * time.Second,
		}),
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			seenVia = len(via)
			return nil
		},
	}

	resp, err := hc.Get(srv.URL + "/a")
	if err != nil {
		t.Fatalf("hc.Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "at-b" || seenVia != 1 {
		t.Fatalf("body=%q seenVia=%d; want at-b and 1", body, seenVia)
	}
}
