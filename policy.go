package unblock

import (
	"net"
	neturl "net/url"
	"time"
)

// transportPolicy holds every connection-level decision that Options implies.
//
// resolvePolicy is the only code that reads the connection fields of Options
// (ProxyURL, Dialer, InsecureSkipVerify, redirects, HTTP/3, HTTP/1.1, Timeout).
// The tls-client transport (build), the net/http fallback (stdTransport) and
// the Ladder read the policy instead. A new connection option therefore has
// one place to be wired, and TestTransportOptionsChangeThePolicy fails until
// it is.
type transportPolicy struct {
	proxyURL string      // "" means direct
	proxy    *neturl.URL // parsed proxyURL; nil means direct
	dialer   *net.Dialer
	insecure bool
	timeout  time.Duration

	redirects    redirectMode
	maxRedirects int // only for redirectCapped

	forceH1 bool
	// http3 is true only when QUIC racing is requested and nothing forbids it.
	// See http3Blocked.
	http3 bool
	// disableH3 tells tls-client to turn HTTP/3 off explicitly.
	disableH3 bool
}

type redirectMode int

const (
	redirectFollow redirectMode = iota // library default
	redirectNone                       // return the 3xx response as is
	redirectCapped                     // follow at most maxRedirects hops
)

// resolvePolicy derives the transport policy from opts. forceH1 also forces
// HTTP/1.1 when opts.ForceHTTP1 is false (the HTTP/1.1 fallback client).
func resolvePolicy(opts Options, forceH1 bool) (transportPolicy, error) {
	p := transportPolicy{
		proxyURL: opts.ProxyURL,
		dialer:   opts.Dialer,
		insecure: opts.InsecureSkipVerify,
		timeout:  opts.Timeout,
		forceH1:  forceH1 || opts.ForceHTTP1,
	}
	if opts.ProxyURL != "" {
		u, err := neturl.Parse(opts.ProxyURL)
		if err != nil {
			return transportPolicy{}, err
		}
		p.proxy = u
	}

	switch {
	case opts.DisableRedirects:
		p.redirects = redirectNone
	case opts.MaxRedirects > 0:
		p.redirects = redirectCapped
		p.maxRedirects = opts.MaxRedirects
	}

	blocked := http3Blocked(opts) != ""
	p.http3 = opts.ProtocolRacing && !p.forceH1 && !blocked
	p.disableH3 = p.forceH1 || blocked
	return p, nil
}

// http3Blocked reports why QUIC must not be used with these options, or ""
// when it may be. QUIC cannot travel through an HTTP CONNECT proxy, so racing
// with a proxy would connect directly and leak the caller's real IP. QUIC also
// bypasses net.Dialer, so a Dialer's Control hook (for example PublicDialer)
// would not see those connections.
func http3Blocked(opts Options) string {
	switch {
	case opts.ProxyURL != "":
		return "skipped: HTTP/3 cannot travel through a CONNECT proxy"
	case opts.Dialer != nil:
		return "skipped: HTTP/3 does not go through Options.Dialer"
	}
	return ""
}

// checkRedirect returns the error that stops a redirect chain after via hops,
// or nil to keep following. Only meaningful for redirectCapped.
func (p transportPolicy) checkRedirect(via int) error {
	if p.redirects == redirectCapped && via > p.maxRedirects {
		return ErrTooManyRedirects
	}
	return nil
}
