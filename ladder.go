package unblock

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bogdanfinn/tls-client/profiles"
)

// DefaultWinnerTTL is how long NewLadder remembers which rung answered for a
// host before starting from rung 0 again.
const DefaultWinnerTTL = time.Hour

const maxHostWinners = 4096

// Attempt is one fetch strategy: a TLS profile plus the protocol controls that
// matter when a WAF rejects a fingerprint.
type Attempt struct {
	Profile        string `json:"profile"`
	ForceHTTP1     bool   `json:"http1,omitempty"`
	ProtocolRacing bool   `json:"http3,omitempty"`
}

// AttemptResult records what one rung did.
type AttemptResult struct {
	Attempt
	HTTPStatus int    `json:"http_status,omitempty"`
	Proto      string `json:"proto,omitempty"`
	BlockKind  string `json:"block_kind,omitempty"`
	Error      string `json:"error,omitempty"`
	OK         bool   `json:"ok,omitempty"`
}

// Fetcher is the surface the ladder needs. *Client satisfies it.
type Fetcher interface {
	Get(ctx context.Context, url string) (*Response, error)
	Head(ctx context.Context, url string) (*Response, error)
}

// Poster is the extra surface Ladder.Post needs from each rung when the rung
// does not implement Requester. *Client satisfies both.
type Poster interface {
	Post(ctx context.Context, url, contentType string, body []byte) (*Response, error)
}

// Requester is the per-request surface Ladder.DoRequest uses when a rung
// supports full Request options. *Client satisfies it.
type Requester interface {
	DoRequest(ctx context.Context, req Request) (*Response, error)
}

// DefaultAttempts is the measured starting order.
//
// Basis: 17 profiles, one WAF-protected page, single GET each.
//   - HTTP/2 was rejected for every recent profile.
//   - Racing HTTP/3 answered 200 for chrome_133 and chrome_150 while HTTP/2 was
//     blocked for both, so the protocol is a stronger lever than the profile.
//   - HTTP/1.1 carried chrome_133, chrome_144, firefox_123, and brave_146.
//   - chrome_144 and chrome_150 share a JA3N hash yet behaved differently, so the
//     HTTP/2 settings fingerprint is part of what the WAF sees.
//
// Order: mainstream Chrome over h2, the same profile racing h3, the same profile
// over h1.1, then another engine for when Chrome-shaped traffic is blocked
// wholesale. Ties break on how common the browser version is in the wild, not on
// release date.
func DefaultAttempts() []Attempt {
	chrome := resolveProfile(preferredChrome, "chrome")
	firefox := resolveProfile(preferredFirefox, "firefox")
	return []Attempt{
		{Profile: chrome},
		{Profile: chrome, ProtocolRacing: true},
		{Profile: chrome, ForceHTTP1: true},
		{Profile: firefox, ForceHTTP1: true},
	}
}

// The measured picks. These are lookup keys, not copies of the profiles: if the
// package drops a version, resolveProfile degrades to the newest preset of the
// same family instead of falling back to an unrelated default.
const (
	preferredChrome  = "chrome_133"
	preferredFirefox = "firefox_123"
)

func resolveProfile(preferred, family string) string {
	if _, ok := profiles.MappedTLSClients[preferred]; ok {
		return preferred
	}
	best, bestMajor := "", -1
	for name, p := range profiles.MappedTLSClients {
		if !strings.HasPrefix(name, family+"_") ||
			strings.Contains(name, "_PSK") || strings.Contains(name, "_PQ") {
			continue
		}
		major, _ := splitVersion(p.GetClientHelloId().Version)
		n, err := strconv.Atoi(major)
		if err != nil {
			continue
		}
		if n > bestMajor {
			best, bestMajor = name, n
		}
	}
	if best != "" {
		return best
	}
	return preferred
}

// ErrBlocked is returned when every rung was blocked by a WAF.
var ErrBlocked = errors.New("unblock: every attempt was blocked")

// BlockedError carries the last block plus the full trail.
type BlockedError struct {
	Block    *Block
	Attempts []AttemptResult
}

func (e *BlockedError) Error() string {
	kind := "unknown"
	if e.Block != nil {
		kind = e.Block.Kind
	}
	return fmt.Sprintf("%s (%s after %d attempt(s))", ErrBlocked.Error(), kind, len(e.Attempts))
}

func (e *BlockedError) Unwrap() error { return ErrBlocked }

// CooldownError is returned when the host is still parked.
type CooldownError struct {
	Host      string
	Remaining time.Duration
}

func (e *CooldownError) Error() string {
	return fmt.Sprintf("unblock: host %s is cooling down for %s", e.Host, e.Remaining.Round(time.Second))
}

type hostWinner struct {
	index   int
	fetcher Fetcher
	until   time.Time
}

// Ladder walks attempts in order and stops at the first answer that is not a
// WAF block. A fingerprint-sensitive block moves to the next rung; an IP-bound
// block (country or rate limit) or any origin response — 200, 404, even 500 —
// ends the walk immediately.
type Ladder struct {
	base      Options
	attempts  []Attempt
	max       int
	cool      *Cooldown
	winnerTTL time.Duration
	factory   func(Attempt) Fetcher
	now       func() time.Time

	mu      sync.Mutex
	clients map[string]Fetcher
	winners map[string]hostWinner
	last    []AttemptResult
	winner  Fetcher
}

// NewLadder builds a Ladder on top of base options with per-host winner memory
// enabled for DefaultWinnerTTL. Attempts that carry an empty Profile inherit
// nothing from base: a ladder rung is a complete strategy, so set Profile
// explicitly, or start from DefaultAttempts.
func NewLadder(base Options, attempts ...Attempt) *Ladder {
	if len(attempts) == 0 {
		attempts = DefaultAttempts()
	}
	copied := append([]Attempt(nil), attempts...)
	return &Ladder{
		base:      base,
		attempts:  copied,
		max:       len(copied),
		winnerTTL: DefaultWinnerTTL,
		clients:   map[string]Fetcher{},
		winners:   map[string]hostWinner{},
	}
}

func (l *Ladder) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// WithMaxAttempts caps how many rungs are tried.
func (l *Ladder) WithMaxAttempts(n int) *Ladder {
	if n > 0 {
		l.max = n
	}
	return l
}

// WithCooldown parks a host after a block, so repeated checks do not escalate it.
func (l *Ladder) WithCooldown(c *Cooldown) *Ladder {
	l.cool = c
	return l
}

// WithWinnerTTL sets how long the ladder remembers a host's winning rung so
// follow-up requests try it before rung 0. A non-positive duration disables
// per-host winner memory and clears stored winners.
func (l *Ladder) WithWinnerTTL(d time.Duration) *Ladder {
	l.mu.Lock()
	defer l.mu.Unlock()
	if d <= 0 {
		l.winnerTTL = 0
		clear(l.winners)
		return l
	}
	l.winnerTTL = d
	return l
}

// WithFetcherFactory overrides how a rung is served. Intended for tests.
func (l *Ladder) WithFetcherFactory(f func(Attempt) Fetcher) *Ladder {
	l.factory = f
	return l
}

// Get fetches a URL, walking the ladder.
func (l *Ladder) Get(ctx context.Context, url string) (*Response, error) {
	return l.DoRequest(ctx, Request{Method: http.MethodGet, URL: url})
}

// Head sends a HEAD request, walking the ladder.
func (l *Ladder) Head(ctx context.Context, url string) (*Response, error) {
	return l.DoRequest(ctx, Request{Method: http.MethodHead, URL: url})
}

// Post sends a request with a body, walking the ladder, with the same cooldown
// and trail as Get.
//
// The next rung resends the same body after a WAF block. A block is answered
// by the WAF before the origin sees the request, but use Post only for requests
// that are safe to repeat, such as read-only JSON APIs: the ladder cannot tell
// whether a request that failed in transit reached the origin, and Client
// already resends over HTTP/1.1 after an HTTP/2 failure.
func (l *Ladder) Post(ctx context.Context, url, contentType string, body []byte) (*Response, error) {
	return l.DoRequest(ctx, Request{
		Method:      http.MethodPost,
		URL:         url,
		ContentType: contentType,
		Body:        body,
	})
}

// DoRequest walks the ladder with per-request headers, referer, body, and
// fetch mode. Repeat-safety caveats match Post whenever req carries a body or
// non-idempotent method.
func (l *Ladder) DoRequest(ctx context.Context, req Request) (*Response, error) {
	return l.do(ctx, req)
}

// Winner returns the fetcher that produced the most recent successful response.
// Prefer WinnerFor when a single Ladder is shared across concurrent hosts.
func (l *Ladder) Winner() Fetcher {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.winner
}

// WinnerFor returns the remembered winning fetcher for a host or URL while its
// TTL remains valid, or nil when none is cached.
func (l *Ladder) WinnerFor(host string) Fetcher {
	_, f, ok := l.lookupWinner(HostOf(host))
	if !ok {
		return nil
	}
	return f
}

// CloseIdleConnections closes the keep-alive connections of every rung's
// client. Call it when a short-lived ladder is done.
func (l *Ladder) CloseIdleConnections() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, f := range l.clients {
		if c, ok := f.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	}
}

// Last returns the trail of the most recent walk. Prefer Response.Trail and
// BlockedError.Attempts when a single Ladder is shared across goroutines.
func (l *Ladder) Last() []AttemptResult {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]AttemptResult, len(l.last))
	copy(out, l.last)
	return out
}

func (l *Ladder) do(ctx context.Context, req Request) (*Response, error) {
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = http.MethodGet
	}
	if _, err := resolveFetchMode(method, req); err != nil {
		return nil, err
	}

	url := req.URL
	host := HostOf(url)
	if l.cool != nil && !l.cool.Allow(host) {
		return nil, &CooldownError{Host: host, Remaining: l.cool.Remaining(host)}
	}
	if len(l.attempts) == 0 {
		l.record(nil, nil)
		return nil, errors.New("unblock: no attempts configured")
	}

	needsRequester := len(req.Headers) > 0 || req.Referer != "" || req.FetchMode != ""
	order := l.attemptOrder(host)
	results := make([]AttemptResult, 0, len(order))
	var lastBlock *Block
	var lastErr error
	tried := 0

	for _, idx := range order {
		if tried >= l.max {
			break
		}
		a := l.attempts[idx]
		// QUIC cannot traverse an HTTP CONNECT tunnel. Racing with an egress
		// configured would connect directly and leak the caller's real IP, so a
		// racing rung is skipped entirely rather than silently downgraded.
		if a.ProtocolRacing && l.base.ProxyURL != "" {
			results = append(results, AttemptResult{
				Attempt: a,
				Error:   "skipped: HTTP/3 cannot travel through a CONNECT proxy",
			})
			continue
		}
		if a.ProtocolRacing && l.base.Dialer != nil {
			results = append(results, AttemptResult{
				Attempt: a,
				Error:   "skipped: HTTP/3 does not go through Options.Dialer",
			})
			continue
		}
		tried++

		f := l.fetcherFor(a)
		ar := AttemptResult{Attempt: a}
		if ar.Profile == "" {
			ar.Profile = "(default)"
		}

		var resp *Response
		var err error
		if rq, ok := f.(Requester); ok {
			resp, err = rq.DoRequest(ctx, req)
		} else if needsRequester {
			l.clearWinner(host)
			l.record(results, nil)
			l.parkHost(host, lastBlock)
			return nil, fmt.Errorf("unblock: the fetcher for %s cannot execute custom Request options", a)
		} else {
			switch method {
			case http.MethodHead:
				if req.Body != nil || req.ContentType != "" {
					l.clearWinner(host)
					l.record(results, nil)
					l.parkHost(host, lastBlock)
					return nil, fmt.Errorf("unblock: the fetcher for %s cannot send HEAD with body options", a)
				}
				resp, err = f.Head(ctx, url)
			case http.MethodPost:
				p, ok := f.(Poster)
				if !ok {
					l.clearWinner(host)
					l.record(results, nil)
					l.parkHost(host, lastBlock)
					return nil, fmt.Errorf("unblock: the fetcher for %s cannot send POST requests", a)
				}
				resp, err = p.Post(ctx, url, req.ContentType, req.Body)
			case http.MethodGet:
				if req.Body != nil || req.ContentType != "" {
					l.clearWinner(host)
					l.record(results, nil)
					l.parkHost(host, lastBlock)
					return nil, fmt.Errorf("unblock: the fetcher for %s cannot send GET with body options", a)
				}
				resp, err = f.Get(ctx, url)
			default:
				l.clearWinner(host)
				l.record(results, nil)
				l.parkHost(host, lastBlock)
				return nil, fmt.Errorf("unblock: the fetcher for %s cannot send %s requests", a, method)
			}
		}

		if err != nil {
			ar.Error = err.Error()
			results = append(results, ar)
			lastErr = err
			if ctx.Err() != nil {
				break
			}
			continue
		}

		ar.HTTPStatus = resp.StatusCode
		ar.Proto = resp.Proto
		if b := classifyAt(resp, l.clock()); b != nil {
			ar.BlockKind = b.Kind
			results = append(results, ar)
			lastBlock = b
			lastErr = nil
			if b.ipBoundBlock() {
				break
			}
			continue
		}

		ar.OK = true
		results = append(results, ar)
		l.saveWinner(host, idx, f)
		l.record(results, f)

		// Copy Response before attaching Trail so custom Fetchers that reuse a
		// shared *Response pointer across calls cannot race on Trail.
		out := *resp
		out.Trail = results
		return &out, nil
	}

	if ctx.Err() == nil || lastBlock != nil {
		l.clearWinner(host)
	}
	l.record(results, nil)
	l.parkHost(host, lastBlock)
	if lastBlock != nil {
		return nil, &BlockedError{Block: lastBlock, Attempts: results}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("unblock: no attempts configured")
}

func (l *Ladder) attemptOrder(host string) []int {
	n := len(l.attempts)
	order := make([]int, 0, n)
	if winIdx, _, ok := l.lookupWinner(host); ok && winIdx > 0 && winIdx < n {
		order = append(order, winIdx)
		for i := 0; i < n; i++ {
			if i != winIdx {
				order = append(order, i)
			}
		}
		return order
	}
	for i := 0; i < n; i++ {
		order = append(order, i)
	}
	return order
}

func (l *Ladder) lookupWinner(host string) (int, Fetcher, bool) {
	now := l.clock()
	key := hostKey(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.winnerTTL <= 0 {
		return 0, nil, false
	}
	w, ok := l.winners[key]
	if !ok {
		return 0, nil, false
	}
	if now.After(w.until) || w.index < 0 || w.index >= len(l.attempts) {
		delete(l.winners, key)
		return 0, nil, false
	}
	return w.index, w.fetcher, true
}

func (l *Ladder) saveWinner(host string, idx int, f Fetcher) {
	now := l.clock()
	key := hostKey(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.winnerTTL <= 0 {
		return
	}
	if _, exists := l.winners[key]; !exists && len(l.winners) >= maxHostWinners {
		l.evictWinnersLocked(now)
	}
	l.winners[key] = hostWinner{
		index:   idx,
		fetcher: f,
		until:   now.Add(l.winnerTTL),
	}
}

func (l *Ladder) clearWinner(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.winners, hostKey(host))
}

func (l *Ladder) evictWinnersLocked(now time.Time) {
	var oldestKey string
	var oldestUntil time.Time
	for k, w := range l.winners {
		if !w.until.After(now) {
			delete(l.winners, k)
			continue
		}
		if oldestKey == "" || w.until.Before(oldestUntil) {
			oldestKey = k
			oldestUntil = w.until
		}
	}
	if len(l.winners) >= maxHostWinners && oldestKey != "" {
		delete(l.winners, oldestKey)
	}
}

func (l *Ladder) parkHost(host string, b *Block) {
	if l.cool == nil || b == nil {
		return
	}
	if b.RetryAfter > 0 {
		d := b.RetryAfter
		if d > MaxRetryAfter {
			d = MaxRetryAfter
		}
		l.cool.MarkFor(host, d)
		return
	}
	l.cool.Mark(host)
}

func (l *Ladder) record(results []AttemptResult, winner Fetcher) {
	var copied []AttemptResult
	if results != nil {
		copied = append([]AttemptResult(nil), results...)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.last = copied
	l.winner = winner
}

func (l *Ladder) fetcherFor(a Attempt) Fetcher {
	if l.factory != nil {
		return l.factory(a)
	}
	key := fmt.Sprintf("%s|%t|%t", a.Profile, a.ForceHTTP1, a.ProtocolRacing)
	l.mu.Lock()
	defer l.mu.Unlock()
	if f, ok := l.clients[key]; ok {
		return f
	}
	opts := l.base
	opts.Profile = a.Profile
	opts.ForceHTTP1 = a.ForceHTTP1
	opts.ProtocolRacing = a.ProtocolRacing
	f := New(opts)
	l.clients[key] = f
	return f
}

// String renders one attempt for logs: profile plus protocol.
func (a Attempt) String() string {
	switch {
	case a.ForceHTTP1:
		return a.Profile + " over HTTP/1.1"
	case a.ProtocolRacing:
		return a.Profile + " racing HTTP/3"
	default:
		return a.Profile + " over HTTP/2"
	}
}
