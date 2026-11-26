package unblock

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const ladderURL = "https://client.test/"

type fakeFetcher struct {
	resp  *Response
	err   error
	calls *int
}

func (f *fakeFetcher) Get(_ context.Context, _ string) (*Response, error) {
	if f.calls != nil {
		*f.calls++
	}
	return f.resp, f.err
}

func (f *fakeFetcher) Head(ctx context.Context, url string) (*Response, error) {
	return f.Get(ctx, url)
}

func blockedResp() *Response {
	return &Response{
		StatusCode: 403,
		Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"abc-FRA"}},
		Body:       []byte("<title>Attention Required! | Cloudflare</title>Sorry, you have been blocked"),
		FinalURL:   ladderURL,
		Proto:      "HTTP/2.0",
	}
}

func okResp(proto string) *Response {
	return &Response{
		StatusCode: 200,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
		Body:       []byte("<html>ok</html>"),
		FinalURL:   ladderURL,
		Proto:      proto,
	}
}

func TestLadderStopsAtFirstAnswer(t *testing.T) {
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			}
			return &fakeFetcher{resp: blockedResp()}
		})

	resp, err := l.Get(context.Background(), ladderURL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Errorf("status = %d", resp.StatusCode)
	}
	if resp.Proto != "HTTP/3.0" {
		t.Errorf("proto = %q", resp.Proto)
	}
	trail := l.Last()
	if len(trail) != 2 {
		t.Fatalf("attempts = %d, want 2", len(trail))
	}
	if trail[0].BlockKind == "" || !trail[1].OK {
		t.Errorf("trail incomplete: %+v", trail)
	}
	if !trail[1].ProtocolRacing {
		t.Error("second rung should be the HTTP/3 one")
	}
	if l.Winner() == nil {
		t.Error("Winner should be set")
	}
}

func TestLadderAllBlocked(t *testing.T) {
	l := NewLadder(Options{}, DefaultAttempts()...).
		WithFetcherFactory(func(a Attempt) Fetcher {
			return &fakeFetcher{resp: blockedResp()}
		})

	_, err := l.Get(context.Background(), ladderURL)
	if err == nil {
		t.Fatal("want an error when every rung is blocked")
	}
	if !errors.Is(err, ErrBlocked) {
		t.Errorf("err = %v, want ErrBlocked", err)
	}
	var be *BlockedError
	if !errors.As(err, &be) {
		t.Fatalf("err = %T, want *BlockedError", err)
	}
	if be.Block == nil || be.Block.Kind != "CF_BLOCK_GENERIC" {
		t.Errorf("block = %+v", be.Block)
	}
	if len(be.Attempts) != len(DefaultAttempts()) {
		t.Errorf("attempts = %d, want %d", len(be.Attempts), len(DefaultAttempts()))
	}
	if l.Winner() != nil {
		t.Error("Winner must be nil when nothing worked")
	}
}

// An origin answer — even a 404 — ends the walk: the site responded, so changing
// fingerprints cannot help.
func TestLadderStopsOnOriginStatus(t *testing.T) {
	var calls int
	l := NewLadder(Options{}).WithFetcherFactory(func(a Attempt) Fetcher {
		return &fakeFetcher{resp: &Response{StatusCode: 404, Header: http.Header{}, Body: []byte("nf"), FinalURL: ladderURL}, calls: &calls}
	})

	resp, err := l.Get(context.Background(), ladderURL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if resp.StatusCode != 404 {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
	if len(l.Last()) != 1 {
		t.Errorf("attempts = %d, want 1", len(l.Last()))
	}
}

func TestLadderMaxAttempts(t *testing.T) {
	l := NewLadder(Options{}, DefaultAttempts()...).
		WithMaxAttempts(2).
		WithFetcherFactory(func(a Attempt) Fetcher { return &fakeFetcher{resp: blockedResp()} })

	_, err := l.Get(context.Background(), ladderURL)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("err = %v", err)
	}
	if len(l.Last()) != 2 {
		t.Errorf("attempts = %d, want 2", len(l.Last()))
	}
}

func TestLadderCooldown(t *testing.T) {
	cd := NewCooldown(50 * time.Millisecond)
	l := NewLadder(Options{}, DefaultAttempts()...).
		WithMaxAttempts(1).
		WithCooldown(cd).
		WithFetcherFactory(func(a Attempt) Fetcher { return &fakeFetcher{resp: blockedResp()} })

	_, err := l.Get(context.Background(), ladderURL)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("first call: %v", err)
	}
	if cd.Allow(HostOf(ladderURL)) {
		t.Error("host should be parked after a block")
	}

	_, err = l.Get(context.Background(), ladderURL)
	var ce *CooldownError
	if !errors.As(err, &ce) {
		t.Fatalf("second call err = %v, want *CooldownError", err)
	}
}

func TestDefaultAttemptsOrder(t *testing.T) {
	a := DefaultAttempts()
	if len(a) < 4 {
		t.Fatalf("want at least 4 rungs, got %d", len(a))
	}
	if a[0].Profile != "chrome_133" || a[0].ForceHTTP1 || a[0].ProtocolRacing {
		t.Errorf("rung 1 = %+v, want chrome_133 over h2", a[0])
	}
	if !a[1].ProtocolRacing {
		t.Errorf("rung 2 = %+v, want HTTP/3 racing", a[1])
	}
	if !a[2].ForceHTTP1 {
		t.Errorf("rung 3 = %+v, want HTTP/1.1", a[2])
	}
	if a[3].Profile == a[0].Profile {
		t.Errorf("rung 4 = %+v, want a different engine", a[3])
	}
}

func TestAttemptString(t *testing.T) {
	cases := map[string]Attempt{
		"chrome_133 over HTTP/2":    {Profile: "chrome_133"},
		"chrome_133 racing HTTP/3":  {Profile: "chrome_133", ProtocolRacing: true},
		"firefox_123 over HTTP/1.1": {Profile: "firefox_123", ForceHTTP1: true},
	}
	for want, a := range cases {
		if got := a.String(); got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}

type fakePoster struct {
	fakeFetcher
	bodies *[]string
}

func (f *fakePoster) Post(ctx context.Context, url, contentType string, body []byte) (*Response, error) {
	*f.bodies = append(*f.bodies, contentType+" "+string(body))
	return f.Get(ctx, url)
}

func TestLadderPostResendsBodyOnNextRung(t *testing.T) {
	var bodies []string
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakePoster{fakeFetcher: fakeFetcher{resp: okResp("HTTP/3.0")}, bodies: &bodies}
			}
			return &fakePoster{fakeFetcher: fakeFetcher{resp: blockedResp()}, bodies: &bodies}
		})

	resp, err := l.Post(context.Background(), ladderURL, "application/json", []byte(`{"q":1}`))
	if err != nil || resp.Proto != "HTTP/3.0" {
		t.Fatalf("Post = %+v, %v", resp, err)
	}
	if len(bodies) != 2 || bodies[0] != `application/json {"q":1}` || bodies[1] != bodies[0] {
		t.Fatalf("bodies sent = %q, want the same body on both rungs", bodies)
	}
	if trail := l.Last(); len(trail) != 2 || trail[0].BlockKind == "" || !trail[1].OK {
		t.Fatalf("trail = %+v", trail)
	}
}

func TestLadderPostStopsAtOriginAnswer(t *testing.T) {
	var bodies []string
	l := NewLadder(Options{}).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakePoster{fakeFetcher: fakeFetcher{resp: &Response{StatusCode: 500, Header: http.Header{}}}, bodies: &bodies}
		})

	resp, err := l.Post(context.Background(), ladderURL, "application/json", nil)
	if err != nil || resp.StatusCode != 500 || len(bodies) != 1 {
		t.Fatalf("Post = %+v, %v after %d requests", resp, err, len(bodies))
	}
}

func TestLadderPostBlockParksHostForGet(t *testing.T) {
	var bodies []string
	l := NewLadder(Options{}).
		WithCooldown(NewCooldown(time.Hour)).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakePoster{fakeFetcher: fakeFetcher{resp: blockedResp()}, bodies: &bodies}
		})

	_, err := l.Post(context.Background(), ladderURL, "application/json", nil)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Post err = %v, want ErrBlocked", err)
	}
	var cool *CooldownError
	if _, err := l.Get(context.Background(), ladderURL); !errors.As(err, &cool) {
		t.Fatalf("Get after blocked Post err = %v, want CooldownError", err)
	}
}

func TestLadderPostNeedsPoster(t *testing.T) {
	calls := 0
	l := NewLadder(Options{}).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakeFetcher{resp: okResp("HTTP/2.0"), calls: &calls}
		})

	_, err := l.Post(context.Background(), ladderURL, "application/json", nil)
	if err == nil || calls != 0 {
		t.Fatalf("Post err = %v after %d requests, want an error and no request", err, calls)
	}
}

func TestLadderPostKeepsTrailWhenARungCannotPost(t *testing.T) {
	var bodies []string
	l := NewLadder(Options{}).
		WithCooldown(NewCooldown(time.Hour)).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			}
			return &fakePoster{fakeFetcher: fakeFetcher{resp: blockedResp()}, bodies: &bodies}
		})

	if _, err := l.Post(context.Background(), ladderURL, "application/json", nil); err == nil {
		t.Fatal("Post through a rung without Poster succeeded")
	}
	if trail := l.Last(); len(trail) != 1 || trail[0].BlockKind == "" || l.Winner() != nil {
		t.Fatalf("trail = %+v, winner = %v", trail, l.Winner())
	}
	var cool *CooldownError
	if _, err := l.Get(context.Background(), ladderURL); !errors.As(err, &cool) {
		t.Fatalf("Get after the blocked rung err = %v, want CooldownError", err)
	}
}

func TestLadderRemembersWinningRungPerHost(t *testing.T) {
	var h2Calls atomic.Int32
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			}
			h2Calls.Add(1)
			return &fakeFetcher{resp: blockedResp()}
		})

	resp1, err := l.Get(context.Background(), "https://alpha.test/page-1")
	if err != nil {
		t.Fatalf("first Get: %v", err)
	}
	if len(resp1.Trail) != 2 || resp1.Trail[0].OK || !resp1.Trail[1].OK {
		t.Fatalf("first Trail = %+v, want [blocked, ok]", resp1.Trail)
	}
	if got := h2Calls.Load(); got != 1 {
		t.Fatalf("h2Calls after first Get = %d, want 1", got)
	}
	if l.WinnerFor("https://alpha.test/page-2") == nil {
		t.Fatal("WinnerFor(alpha.test) = nil, want cached fetcher")
	}

	resp2, err := l.Get(context.Background(), "https://alpha.test/page-2")
	if err != nil {
		t.Fatalf("second Get: %v", err)
	}
	if len(resp2.Trail) != 1 || !resp2.Trail[0].ProtocolRacing || !resp2.Trail[0].OK {
		t.Fatalf("second Trail = %+v, want single HTTP/3 winner rung", resp2.Trail)
	}
	if got := h2Calls.Load(); got != 1 {
		t.Fatalf("h2Calls after warm Get = %d, want 1 (rung 0 should be bypassed)", got)
	}

	resp3, err := l.Get(context.Background(), "https://beta.test/page-1")
	if err != nil {
		t.Fatalf("other host Get: %v", err)
	}
	if len(resp3.Trail) != 2 || h2Calls.Load() != 2 {
		t.Fatalf("other host Trail = %+v, h2Calls = %d, want 2 rungs and h2Calls=2", resp3.Trail, h2Calls.Load())
	}
}

func TestLadderFallsBackWhenRememberedWinnerBlocks(t *testing.T) {
	var blockH3 atomic.Bool
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			switch {
			case a.ProtocolRacing:
				if blockH3.Load() {
					return &fakeFetcher{resp: blockedResp()}
				}
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			case a.ForceHTTP1:
				return &fakeFetcher{resp: okResp("HTTP/1.1")}
			default:
				return &fakeFetcher{resp: blockedResp()}
			}
		})

	if _, err := l.Get(context.Background(), "https://drift.test/1"); err != nil {
		t.Fatalf("warm-up Get: %v", err)
	}

	blockH3.Store(true)
	resp2, err := l.Get(context.Background(), "https://drift.test/2")
	if err != nil {
		t.Fatalf("fallback Get: %v", err)
	}
	if resp2.Proto != "HTTP/1.1" || len(resp2.Trail) != 3 {
		t.Fatalf("fallback resp = proto %q, trail %+v; want HTTP/1.1 after 3 rungs", resp2.Proto, resp2.Trail)
	}

	resp3, err := l.Get(context.Background(), "https://drift.test/3")
	if err != nil {
		t.Fatalf("updated winner Get: %v", err)
	}
	if resp3.Proto != "HTTP/1.1" || len(resp3.Trail) != 1 || !resp3.Trail[0].ForceHTTP1 {
		t.Fatalf("updated winner resp = proto %q, trail %+v; want single HTTP/1.1 rung", resp3.Proto, resp3.Trail)
	}
}

func TestLadderFallsBackOnWinnerErrorAndEvictsWhenAllFail(t *testing.T) {
	var failH3 atomic.Bool
	var blockAll atomic.Bool
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if blockAll.Load() {
				return &fakeFetcher{resp: blockedResp()}
			}
			switch {
			case a.ProtocolRacing:
				if failH3.Load() {
					return &fakeFetcher{err: errors.New("quic timeout")}
				}
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			case a.ForceHTTP1:
				return &fakeFetcher{resp: okResp("HTTP/1.1")}
			default:
				return &fakeFetcher{resp: blockedResp()}
			}
		})

	if _, err := l.Get(context.Background(), "https://err-drift.test/1"); err != nil {
		t.Fatalf("warm-up Get: %v", err)
	}

	failH3.Store(true)
	resp, err := l.Get(context.Background(), "https://err-drift.test/2")
	if err != nil || resp.Proto != "HTTP/1.1" || len(resp.Trail) != 3 {
		t.Fatalf("error-fallback resp = %+v, err = %v; want HTTP/1.1 after 3 rungs", resp, err)
	}
	if resp.Trail[0].Error == "" {
		t.Errorf("first rung in trail = %+v, want recorded transport error", resp.Trail[0])
	}

	blockAll.Store(true)
	if _, err := l.Get(context.Background(), "https://err-drift.test/3"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("all-blocked Get err = %v, want ErrBlocked", err)
	}
	if l.WinnerFor("https://err-drift.test/3") != nil {
		t.Error("broken winner should be evicted when every rung fails")
	}
}

func TestLadderWinnerTTLExpiryAndDisable(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	l := NewLadder(Options{}).
		WithWinnerTTL(10 * time.Minute).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: okResp("HTTP/3.0")}
			}
			return &fakeFetcher{resp: blockedResp()}
		})
	l.now = func() time.Time { return now }

	if _, err := l.Get(context.Background(), ladderURL); err != nil {
		t.Fatalf("initial Get: %v", err)
	}
	if l.WinnerFor(ladderURL) == nil {
		t.Fatal("winner should be cached before TTL expiry")
	}

	now = now.Add(10*time.Minute + time.Second)
	if l.WinnerFor(ladderURL) != nil {
		t.Fatal("winner should expire once TTL elapses")
	}
	resp, err := l.Get(context.Background(), ladderURL)
	if err != nil || len(resp.Trail) != 2 {
		t.Fatalf("post-expiry Get trail = %+v, err = %v; want 2 rungs", resp.Trail, err)
	}

	l.WithWinnerTTL(0)
	if l.WinnerFor(ladderURL) != nil {
		t.Fatal("WithWinnerTTL(0) should clear cached winners")
	}
	respDisabled, err := l.Get(context.Background(), ladderURL)
	if err != nil || len(respDisabled.Trail) != 2 || l.WinnerFor(ladderURL) != nil {
		t.Fatalf("disabled TTL trail = %+v, winner = %v; want 2 rungs and no cached winner", respDisabled.Trail, l.WinnerFor(ladderURL))
	}
}

func TestLadderWinnerBoundedEviction(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	l := NewLadder(Options{}).
		WithWinnerTTL(time.Minute).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakeFetcher{resp: okResp("HTTP/2.0")}
		})
	l.now = func() time.Time { return now }

	if _, err := l.Get(context.Background(), "https://earliest.test/"); err != nil {
		t.Fatalf("earliest Get: %v", err)
	}
	l.WithWinnerTTL(time.Hour)
	for i := 1; i <= maxHostWinners; i++ {
		host := "https://host-" + time.Duration(i).String() + ".test/"
		if _, err := l.Get(context.Background(), host); err != nil {
			t.Fatalf("Get(%s): %v", host, err)
		}
	}

	l.mu.Lock()
	n := len(l.winners)
	l.mu.Unlock()
	if n > maxHostWinners {
		t.Fatalf("winners = %d, want <= %d", n, maxHostWinners)
	}
	if l.WinnerFor("https://earliest.test/") != nil {
		t.Error("earliest-expiring winner should have been evicted at capacity")
	}
}

func TestLadderShortCircuitsIPBoundBlocks(t *testing.T) {
	cases := []struct {
		name     string
		first    *Response
		wantKind string
	}{
		{
			name: "cf country block 1009",
			first: &Response{
				StatusCode: 403,
				Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"abc"}},
				Body:       []byte("<h2>Error 1009</h2>Access denied"),
			},
			wantKind: "CF_BLOCK_1009",
		},
		{
			name: "cf rate limit 429 1015",
			first: &Response{
				StatusCode: 429,
				Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Ray": []string{"abc"}},
				Body:       []byte("error code: 1015"),
			},
			wantKind: "CF_BLOCK_1015",
		},
		{
			name: "third-party waf 429 rate limit",
			first: &Response{
				StatusCode: 429,
				Header:     http.Header{"X-Datadome": []string{"protected"}},
				Body:       []byte("rate limited"),
			},
			wantKind: "WAF_RATE_LIMIT",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			l := NewLadder(Options{}).
				WithFetcherFactory(func(a Attempt) Fetcher {
					if a.ProtocolRacing {
						return &fakeFetcher{resp: okResp("HTTP/3.0"), calls: &calls}
					}
					return &fakeFetcher{resp: tc.first, calls: &calls}
				})

			_, err := l.Get(context.Background(), ladderURL)
			var be *BlockedError
			if !errors.As(err, &be) {
				t.Fatalf("err = %v, want *BlockedError", err)
			}
			if be.Block.Kind != tc.wantKind {
				t.Errorf("kind = %s, want %s", be.Block.Kind, tc.wantKind)
			}
			if calls != 1 || len(be.Attempts) != 1 {
				t.Errorf("calls = %d, attempts = %d; want 1 (IP-bound blocks must not hammer remaining rungs)", calls, len(be.Attempts))
			}
		})
	}

	t.Run("cf challenge still tries http3 rung", func(t *testing.T) {
		challenge := &Response{
			StatusCode: 403,
			Header:     http.Header{"Server": []string{"cloudflare"}, "Cf-Mitigated": []string{"challenge"}},
			Body:       []byte("Just a moment..."),
		}
		l := NewLadder(Options{}).
			WithFetcherFactory(func(a Attempt) Fetcher {
				if a.ProtocolRacing {
					return &fakeFetcher{resp: okResp("HTTP/3.0")}
				}
				return &fakeFetcher{resp: challenge}
			})

		resp, err := l.Get(context.Background(), ladderURL)
		if err != nil || resp.Proto != "HTTP/3.0" || len(resp.Trail) != 2 {
			t.Fatalf("resp = %+v, err = %v; want HTTP/3 recovery on rung 2", resp, err)
		}
	})
}

func TestLadderCooldownHonorsRetryAfter(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	cd := NewCooldown(6 * time.Hour)
	cd.now = func() time.Time { return now }

	rateLimited := &Response{
		StatusCode: 429,
		Header:     http.Header{"Server": []string{"cloudflare"}, "Retry-After": []string{"90"}},
		Body:       []byte("error code: 1015"),
	}
	l := NewLadder(Options{}).
		WithCooldown(cd).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakeFetcher{resp: rateLimited}
		})
	l.now = func() time.Time { return now }

	if _, err := l.Get(context.Background(), ladderURL); !errors.Is(err, ErrBlocked) {
		t.Fatalf("Get err = %v, want ErrBlocked", err)
	}
	if got := cd.Remaining(HostOf(ladderURL)); got != 90*time.Second {
		t.Fatalf("cooldown remaining = %s, want 90s from Retry-After", got)
	}
}

func TestLadderConcurrentTrailIsolation(t *testing.T) {
	sharedH2 := okResp("HTTP/2.0")
	sharedH3 := okResp("HTTP/3.0")

	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: sharedH3}
			}
			return &fakeFetcher{resp: sharedH2}
		})

	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			url := "https://concurrent.test/"
			if id%2 == 1 {
				url = "https://concurrent-alt.test/"
			}
			resp, err := l.Get(context.Background(), url)
			if err != nil {
				t.Errorf("Get(%s): %v", url, err)
				return
			}
			if len(resp.Trail) != 1 || !resp.Trail[0].OK {
				t.Errorf("unexpected Trail: %+v", resp.Trail)
				return
			}
			resp.Trail[0].Error = "caller-local"
			_ = l.Last()
		}(i)
	}
	wg.Wait()
}

func TestLadderCanceledContextPreservesWinnerAndStopsEarly(t *testing.T) {
	var calls int
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeFetcher{resp: okResp("HTTP/3.0"), calls: &calls}
			}
			return &fakeFetcher{resp: blockedResp(), calls: &calls}
		})
	if _, err := l.Get(context.Background(), ladderURL); err != nil {
		t.Fatalf("seed Get: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var canceledCalls int
	l.WithFetcherFactory(func(Attempt) Fetcher {
		return &fakeFetcher{err: ctx.Err(), calls: &canceledCalls}
	})

	if _, err := l.Get(ctx, ladderURL); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Get err = %v, want context.Canceled", err)
	}
	if canceledCalls != 1 {
		t.Errorf("canceledCalls = %d, want 1 (must not walk remaining rungs after cancellation)", canceledCalls)
	}
	if l.WinnerFor(ladderURL) == nil {
		t.Error("caller context cancellation must not evict a working host winner")
	}
}

type fakeRequester struct {
	fakeFetcher
	seen *[]Request
}

func (f *fakeRequester) DoRequest(ctx context.Context, req Request) (*Response, error) {
	*f.seen = append(*f.seen, req)
	return f.Get(ctx, req.URL)
}

func TestLadderDoRequestPropagatesPerCallOptions(t *testing.T) {
	var seen []Request
	l := NewLadder(Options{}).
		WithFetcherFactory(func(a Attempt) Fetcher {
			if a.ProtocolRacing {
				return &fakeRequester{fakeFetcher: fakeFetcher{resp: okResp("HTTP/3.0")}, seen: &seen}
			}
			return &fakeRequester{fakeFetcher: fakeFetcher{resp: blockedResp()}, seen: &seen}
		})

	req := Request{
		Method:      http.MethodPost,
		URL:         ladderURL,
		Referer:     "https://client.test/watch",
		Headers:     map[string]string{"X-Token": "abc"},
		ContentType: "application/json",
		Body:        []byte(`{"id":7}`),
	}
	resp, err := l.DoRequest(context.Background(), req)
	if err != nil || resp.Proto != "HTTP/3.0" {
		t.Fatalf("DoRequest = %+v, %v", resp, err)
	}
	if len(seen) != 2 || seen[1].Referer != req.Referer || seen[1].Headers["X-Token"] != "abc" {
		t.Fatalf("seen requests = %+v", seen)
	}

	var badCalls int
	cd := NewCooldown(time.Hour)
	lBad := NewLadder(Options{}).
		WithCooldown(cd).
		WithFetcherFactory(func(Attempt) Fetcher {
			return &fakeFetcher{resp: okResp("HTTP/2.0"), calls: &badCalls}
		})
	if _, err := lBad.DoRequest(context.Background(), Request{URL: ladderURL, FetchMode: "invalid"}); err == nil {
		t.Fatal("want error on invalid FetchMode")
	}
	if badCalls != 0 || !cd.Allow(HostOf(ladderURL)) {
		t.Errorf("invalid FetchMode must fail before calling fetchers or marking cooldown (calls=%d)", badCalls)
	}
}
