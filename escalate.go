package unblock

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/nyelonong/unblock/classify"
)

var _ http.RoundTripper = (*Escalate)(nil)

const escalatePeekLimit = 8000

// EscalateOptions configures a two-tier Escalate http.RoundTripper.
type EscalateOptions struct {
	// Primary handles requests first (typically *Client, *Ladder, or
	// http.DefaultTransport). Nil defaults to http.DefaultTransport.
	Primary http.RoundTripper

	// Fallback serves requests when Primary encounters a JS/captcha challenge.
	// Optional when Harvest is set.
	Fallback http.RoundTripper

	// Harvest solves a JS/captcha challenge once for rawURL, returning cookies
	// to seed into Primary and an optional already-fetched *http.Response. When
	// resp is nil, Escalate retries Primary once after seeding cookies.
	Harvest func(ctx context.Context, rawURL string) (cookies []*http.Cookie, resp *http.Response, err error)

	// CookieSetter stores harvested cookies on Primary. If nil and Primary
	// implements SetCookies(string, []*http.Cookie) (such as *Client), it is
	// wired automatically.
	CookieSetter func(rawURL string, cookies []*http.Cookie)

	// ShouldEscalate decides whether a classified block triggers escalation.
	// Defaults to (*Block).Challenge().
	ShouldEscalate func(b *Block) bool

	// Classify inspects non-2xx WAF responses from Primary. Defaults to
	// classify.Classify.
	Classify func(status int, header http.Header, body []byte) *Block
}

// Escalate is an http.RoundTripper that sends requests through Primary and
// escalates safe GET/HEAD navigations to Fallback or Harvest only when Primary
// hits a JS/captcha challenge.
type Escalate struct {
	opts         EscalateOptions
	cookieSetter func(rawURL string, cookies []*http.Cookie)
}

// NewEscalate builds an Escalate RoundTripper.
func NewEscalate(opts EscalateOptions) *Escalate {
	if opts.Primary == nil {
		opts.Primary = http.DefaultTransport
	}
	if opts.ShouldEscalate == nil {
		opts.ShouldEscalate = func(b *Block) bool { return b.Challenge() }
	}
	if opts.Classify == nil {
		opts.Classify = classify.Classify
	}
	setter := opts.CookieSetter
	if setter == nil {
		if jar, ok := opts.Primary.(interface {
			SetCookies(rawURL string, cookies []*http.Cookie)
		}); ok {
			setter = jar.SetCookies
		}
	}
	return &Escalate{opts: opts, cookieSetter: setter}
}

// RoundTrip implements net/http.RoundTripper.
func (e *Escalate) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("unblock: nil request")
	}

	canEscalate := isSafeNavigation(req.Method) && (e.opts.Harvest != nil || e.opts.Fallback != nil)
	resp, err := e.opts.Primary.RoundTrip(req)
	if err != nil {
		var be *BlockedError
		if canEscalate && errors.As(err, &be) && be.Block != nil && e.opts.ShouldEscalate(be.Block) {
			return e.escalate(req)
		}
		return nil, err
	}
	if resp == nil || !canEscalate || !isWAFStatus(resp.StatusCode) {
		return resp, nil
	}

	var peek []byte
	if resp.Body != nil {
		peek, err = io.ReadAll(io.LimitReader(resp.Body, escalatePeekLimit))
		if err != nil {
			_ = resp.Body.Close()
			return nil, err
		}
	}

	if b := e.opts.Classify(resp.StatusCode, resp.Header, peek); b != nil && e.opts.ShouldEscalate(b) {
		if resp.Body != nil {
			_ = resp.Body.Close()
		}
		return e.escalate(req)
	}

	if resp.Body != nil {
		resp.Body = &peekedReadCloser{
			Reader: io.MultiReader(bytes.NewReader(peek), resp.Body),
			closer: resp.Body,
		}
	}
	return resp, nil
}

func (e *Escalate) escalate(req *http.Request) (*http.Response, error) {
	if e.opts.Harvest != nil {
		cookies, hResp, err := e.opts.Harvest(req.Context(), req.URL.String())
		if err != nil {
			return nil, err
		}
		if len(cookies) > 0 && e.cookieSetter != nil {
			e.cookieSetter(req.URL.String(), cookies)
		}
		if hResp != nil {
			return hResp, nil
		}
		return e.opts.Primary.RoundTrip(cloneForRetry(req))
	}
	return e.opts.Fallback.RoundTrip(cloneForRetry(req))
}

func cloneForRetry(req *http.Request) *http.Request {
	cloned := req.Clone(req.Context())
	cloned.Body = nil
	cloned.GetBody = nil
	return cloned
}

func isSafeNavigation(method string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	return m == "" || m == http.MethodGet || m == http.MethodHead
}

func isWAFStatus(status int) bool {
	switch status {
	case http.StatusAccepted,
		http.StatusForbidden,
		http.StatusMethodNotAllowed,
		http.StatusTooManyRequests,
		http.StatusServiceUnavailable:
		return true
	default:
		return false
	}
}

type peekedReadCloser struct {
	io.Reader
	closer io.Closer
}

func (p *peekedReadCloser) Close() error {
	return p.closer.Close()
}
