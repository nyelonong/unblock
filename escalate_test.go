package unblock

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type closeNotifyBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *closeNotifyBody) Close() error {
	b.closed.Store(true)
	return nil
}

func TestEscalatePassesThroughNormalResponseWithoutFallback(t *testing.T) {
	var fallbackCalls atomic.Int32
	esc := NewEscalate(EscalateOptions{
		Primary: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("normal-ok")),
				Request:    r,
			}, nil
		}),
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			fallbackCalls.Add(1)
			return nil, errors.New("should not be called")
		}),
	})

	resp, err := (&http.Client{Transport: esc}).Get("https://example.test/ok")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "normal-ok" || fallbackCalls.Load() != 0 {
		t.Fatalf("body=%q fallbackCalls=%d", body, fallbackCalls.Load())
	}
}

func TestEscalateDoesNotTriggerOnNonChallengeWAFAndPreservesBody(t *testing.T) {
	var fallbackCalls atomic.Int32
	rawBody := "<title>Attention Required! | Cloudflare</title><h2>Error 1020</h2>" + strings.Repeat("a", 9000)
	primaryBody := &closeNotifyBody{Reader: strings.NewReader(rawBody)}

	esc := NewEscalate(EscalateOptions{
		Primary: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"ray-1"}},
				Body:       primaryBody,
				Request:    r,
			}, nil
		}),
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			fallbackCalls.Add(1)
			return nil, nil
		}),
	})

	resp, err := (&http.Client{Transport: esc}).Get("https://example.test/1020")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if fallbackCalls.Load() != 0 {
		t.Fatalf("CF_BLOCK_1020 must not escalate, fallbackCalls=%d", fallbackCalls.Load())
	}
	if string(got) != rawBody {
		t.Fatalf("restored body len=%d, want %d", len(got), len(rawBody))
	}
	if !primaryBody.closed.Load() {
		t.Error("closing restored body must close original primary body")
	}
}

func TestEscalateOnPrimaryChallengeResponse(t *testing.T) {
	primaryBody := &closeNotifyBody{Reader: strings.NewReader("Just a moment...")}
	var fallbackCalls atomic.Int32

	esc := NewEscalate(EscalateOptions{
		Primary: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Mitigated": []string{"challenge"}},
				Body:       primaryBody,
				Request:    r,
			}, nil
		}),
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			fallbackCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("solved-by-browser")),
				Request:    r,
			}, nil
		}),
	})

	resp, err := (&http.Client{Transport: esc}).Get("https://example.test/chl")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if !primaryBody.closed.Load() {
		t.Error("primary challenge body must be closed on escalation")
	}
	if fallbackCalls.Load() != 1 || string(body) != "solved-by-browser" {
		t.Fatalf("fallbackCalls=%d body=%q", fallbackCalls.Load(), body)
	}
}

func TestEscalateWithLadderBlockedError(t *testing.T) {
	challengeLadder := NewLadder(Options{}).WithFetcherFactory(func(Attempt) Fetcher {
		return &fakeFetcher{resp: &Response{
			StatusCode: 403,
			Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Mitigated": []string{"challenge"}},
			Body:       []byte("Just a moment..."),
		}}
	})
	var fallbackCalls atomic.Int32
	esc := NewEscalate(EscalateOptions{
		Primary: challengeLadder,
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			fallbackCalls.Add(1)
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("browser-ok")),
				Request:    r,
			}, nil
		}),
	})

	resp, err := (&http.Client{Transport: esc}).Get(ladderURL)
	if err != nil {
		t.Fatalf("challenge ladder Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if fallbackCalls.Load() != 1 || string(body) != "browser-ok" {
		t.Fatalf("fallbackCalls=%d body=%q", fallbackCalls.Load(), body)
	}

	// IP-bound block (1009) from Ladder must NOT escalate.
	ipLadder := NewLadder(Options{}).WithFetcherFactory(func(Attempt) Fetcher {
		return &fakeFetcher{resp: &Response{
			StatusCode: 403,
			Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"abc"}},
			Body:       []byte("<h2>Error 1009</h2>Access denied"),
		}}
	})
	var ipFallbackCalls atomic.Int32
	escIP := NewEscalate(EscalateOptions{
		Primary: ipLadder,
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			ipFallbackCalls.Add(1)
			return nil, nil
		}),
	})
	if _, err := (&http.Client{Transport: escIP}).Get(ladderURL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("1009 Get err = %v, want ErrBlocked", err)
	}
	if ipFallbackCalls.Load() != 0 {
		t.Fatalf("ipFallbackCalls=%d, want 0", ipFallbackCalls.Load())
	}
}

func TestEscalateHarvestSeedsClientAndRetries(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ck, err := r.Cookie("cf_clearance")
		if err != nil || ck.Value != "cleared" {
			w.Header().Set("Server", "cloudflare")
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Just a moment..."))
			return
		}
		_, _ = w.Write([]byte("unlocked-by-cookie"))
	}))
	defer srv.Close()

	client := New(Options{Timeout: 5 * time.Second})
	var harvestCalls atomic.Int32

	// Mode 1: Harvest returns cookies with nil resp -> Escalate seeds client and retries Primary.
	escRetry := NewEscalate(EscalateOptions{
		Primary: client,
		Harvest: func(_ context.Context, _ string) ([]*http.Cookie, *http.Response, error) {
			harvestCalls.Add(1)
			return []*http.Cookie{{Name: "cf_clearance", Value: "cleared", Path: "/"}}, nil, nil
		},
	})

	resp, err := (&http.Client{Transport: escRetry}).Get(srv.URL + "/data")
	if err != nil {
		t.Fatalf("harvest+retry Get: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "unlocked-by-cookie" || harvestCalls.Load() != 1 {
		t.Fatalf("body=%q harvestCalls=%d", body, harvestCalls.Load())
	}

	// Subsequent call hits Primary directly with the seeded cookie (no Harvest call).
	resp2, err := (&http.Client{Transport: escRetry}).Get(srv.URL + "/data")
	if err != nil {
		t.Fatalf("follow-up Get: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "unlocked-by-cookie" || harvestCalls.Load() != 1 {
		t.Fatalf("follow-up body=%q harvestCalls=%d", body2, harvestCalls.Load())
	}

	// Mode 2: Harvest returns an already-fetched *http.Response directly while still seeding cookies.
	client2 := New(Options{Timeout: 5 * time.Second})
	escDirect := NewEscalate(EscalateOptions{
		Primary: client2,
		Harvest: func(_ context.Context, _ string) ([]*http.Cookie, *http.Response, error) {
			return []*http.Cookie{{Name: "cf_clearance", Value: "cleared", Path: "/"}}, &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{},
				Body:       io.NopCloser(strings.NewReader("from-harvest-resp")),
			}, nil
		},
	})
	resp3, err := (&http.Client{Transport: escDirect}).Get(srv.URL + "/direct")
	if err != nil {
		t.Fatalf("harvest direct Get: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if string(body3) != "from-harvest-resp" {
		t.Fatalf("direct body = %q", body3)
	}
	if cks := client2.Cookies(srv.URL); len(cks) != 1 || cks[0].Value != "cleared" {
		t.Fatalf("client2 cookies = %+v, want cf_clearance=cleared", cks)
	}
}

func TestEscalateDoesNotReplayPostAndSupportsCustomPredicate(t *testing.T) {
	var fallbackCalls atomic.Int32
	esc := NewEscalate(EscalateOptions{
		Primary: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Mitigated": []string{"challenge"}},
				Body:       io.NopCloser(strings.NewReader("Just a moment...")),
				Request:    r,
			}, nil
		}),
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			fallbackCalls.Add(1)
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: r}, nil
		}),
	})

	postResp, err := (&http.Client{Transport: esc}).Post("https://example.test/api", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusForbidden || fallbackCalls.Load() != 0 {
		t.Fatalf("POST escalated: status=%d fallbackCalls=%d", postResp.StatusCode, fallbackCalls.Load())
	}

	escCustom := NewEscalate(EscalateOptions{
		Primary: rtFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"ray-1"}},
				Body:       io.NopCloser(strings.NewReader("<h2>Error 1020</h2>")),
				Request:    r,
			}, nil
		}),
		Fallback: rtFunc(func(r *http.Request) (*http.Response, error) {
			fallbackCalls.Add(1)
			return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("custom-ok")), Request: r}, nil
		}),
		ShouldEscalate: func(b *Block) bool { return b.Kind == "CF_BLOCK_1020" },
	})
	customResp, err := (&http.Client{Transport: escCustom}).Get("https://example.test/custom")
	if err != nil {
		t.Fatalf("custom Get: %v", err)
	}
	customBody, _ := io.ReadAll(customResp.Body)
	customResp.Body.Close()
	if fallbackCalls.Load() != 1 || string(customBody) != "custom-ok" {
		t.Fatalf("custom escalation: calls=%d body=%q", fallbackCalls.Load(), customBody)
	}
}
