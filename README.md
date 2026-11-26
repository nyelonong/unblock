# unblock

A Go HTTP client that **looks like a browser** at the network layer, and **knows when it has been blocked**.

```go
c := unblock.New(unblock.Options{})
resp, err := c.Get(ctx, "https://example.com")
if b := resp.Blocked(); b != nil {
    fmt.Println(b.Kind, b.Provider, b.Hint) // CF_CHALLENGE / CF_BLOCK_1020 / WAF_GENERIC / ...
}
```

Three things are handled, and one deliberately is not.

## 1. TLS/JA3 and HTTP/2 fingerprints

`net/http`, `requests`, and `httpx` all share a recognisable fingerprint. On an HTTPS connection the client sends a TLS ClientHello carrying cipher suites, extension order, elliptic curves, and ALPN — WAFs hash that into JA3/JA4. On top of it sits the HTTP/2 fingerprint: `SETTINGS` values, `WINDOW_UPDATE`, pseudo-header order.

`unblock` uses [`bogdanfinn/tls-client`](https://github.com/bogdanfinn/tls-client) (ClientHello via uTLS, h2 via fhttp) so the fingerprint matches a real Chrome, Safari, or Firefox:

```go
c := unblock.New(unblock.Options{
    Profile: "chrome_133", // empty = newest supported Chrome profile
})
```

Conceptually the same as `curl_cffi` in Python, without a separate process.

## 2. Headers follow the fingerprint

`tls-client` fingerprints the handshake and the HTTP/2 frames, but it leaves the
headers alone. A bare client therefore sends `Go-http-client/2.0` **with a Chrome
TLS fingerprint** — a mismatch any WAF will flag, and the kind of thing you only
notice by looking at what the server actually receives.

`unblock` derives a consistent header set from the profile:

| Header | Source |
|---|---|
| `user-agent` | the profile's browser and version |
| `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform` | same version, Chromium-family only |
| `accept`, `accept-language`, `accept-encoding` | navigation defaults |
| `sec-fetch-dest/mode/site/user`, `upgrade-insecure-requests` | navigation defaults |

So **no manual user-agent**. `unblock.DefaultHeaders("chrome_133")` is exported if
you need the set. Override through `Options.Headers` only when the value stays
consistent with the profile — `accept-language` is safe; a hand-written
user-agent that disagrees with `sec-ch-ua` and the TLS fingerprint is worse than
sending nothing at all.

## 3. Automatic HTTP/1.1 fallback

Some servers reject HTTP/2 negotiation with `RST_STREAM` (`stream ID 1; INTERNAL_ERROR`) even though TLS succeeded. `unblock` detects that error shape and retries **once** over HTTP/1.1 with the same TLS fingerprint.

The first attempt only gets half the time budget, so the retry is not starved by a hanging first try. `Response.Attempts` and `Response.HTTP1` report which path was used.

```go
resp, _ := c.Get(ctx, url)
fmt.Println(resp.Attempts) // 1, or 2 when the fallback was used
```

Force HTTP/1.1 always with `Options.ForceHTTP1`.

## 4. HTTP/3 protocol racing

Rules that block the HTTP/2 fingerprint usually do not apply to HTTP/3, which
has its own fingerprint surface. `ProtocolRacing` starts QUIC and TCP in
parallel and keeps whichever connects first, then reuses it per host:

```go
c := unblock.New(unblock.Options{ProtocolRacing: true})
```

Measured on a Cloudflare-protected page where **every** recent profile was
blocked over HTTP/2 (`403`), protocol racing returned `200` over HTTP/3 — with
`chrome_133` *and* with `chrome_150`. It is the single strongest lever here:
stronger than changing profiles, and stronger than forcing HTTP/1.1.

Needs UDP egress. If QUIC is blocked, the client falls back to TCP; `Response.Proto`
reports what actually answered (`HTTP/3.0`, `HTTP/2.0`, `HTTP/1.1`).

On Linux, quic-go warns about a small UDP receive buffer. Raise it for stable
throughput:

```bash
sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000
```

### HTTP/3 cannot travel through a proxy

HTTP `CONNECT` tunnels **TCP**. QUIC runs on **UDP**, so a racing rung with
`ProxyURL` set does not degrade to h2 over the proxy — it connects directly and
leaves your real exit IP exposed.

`unblock` therefore ignores `ProtocolRacing` when a proxy is configured, and a
ladder records such rungs as `skipped` instead of running them.

Need h3 *and* an egress? The tunnel has to carry UDP: WireGuard, SOCKS5 UDP
ASSOCIATE, or MASQUE (CONNECT-UDP). An HTTP proxy cannot do it, no matter how it
is configured.

## 5. The ladder: one call, several attempts

A single fetch is a gamble on one fingerprint. `Ladder` walks an ordered list of
attempts and stops at the first rung that gets an answer:

```go
l := unblock.NewLadder(unblock.Options{Timeout: 20 * time.Second}).
    WithMaxAttempts(4).
    WithWinnerTTL(time.Hour).
    WithCooldown(unblock.NewCooldown(6 * time.Hour))

resp, err := l.Get(ctx, url)
resp, err = l.Post(ctx, apiURL, "application/json", body) // read-only APIs only

for _, a := range resp.Trail {        // concurrency-safe trail for this call
    fmt.Println(a.String(), a.Proto, a.HTTPStatus, a.BlockKind)
}
```

Default order (`DefaultAttempts`): `chrome_133` over HTTP/2 → the same profile
racing HTTP/3 → the same profile over HTTP/1.1 → `firefox_123` over HTTP/1.1.

Rules that make it predictable:

- A fingerprint-sensitive WAF block (`CF_CHALLENGE`, `CF_BLOCK_1010`,
  `CF_BLOCK_1020`, `WAF_GENERIC`, ...) means "try the next rung".
- An IP-bound block (`CF_BLOCK_1009` country block, `CF_BLOCK_1015` or
  `WAF_RATE_LIMIT` rate limit) stops the walk immediately — switching profiles
  on the same IP cannot help and only extends the block.
- Any answer from the origin — 200, 404, even 500 — ends the walk. Changing
  fingerprints cannot fix a page that does not exist.
- Per-host winner memory (`DefaultWinnerTTL = 1h`, disable with
  `WithWinnerTTL(0)`) starts follow-up requests to the same host at the last
  winning rung, and falls back to the remaining rungs if it stops working.
- `Response.Trail` carries the per-call rung trail safely across goroutines;
  `WinnerFor(host)` returns that host's cached winner (`Last()` and `Winner()`
  still report the most recent walk).
- All tried rungs blocked → `*BlockedError` (wraps `ErrBlocked`) carrying the
  last block and the full trail. The ladder never invents a verdict.
- `WithCooldown` parks a host after a block (honoring `Block.RetryAfter` when
  the WAF sends `Retry-After`); the next call returns `*CooldownError` instead
  of hammering.
- `WithFetcherFactory` swaps how a rung is served (tests). For `Post`, the
  fetcher must also implement `Poster`.
- `Post` walks the same rungs and shares winner memory and cooldown. The next
  rung resends the body after a block, so use it only for requests that are safe
  to repeat.

Cost: a healthy site costs 1 request; a WAF-protected one costs 2 on the first
visit (HTTP/3 wins) and 1 on follow-up visits while winner memory is warm.

## 6. Block classification

Different situations hide behind HTTP 403, 429, and 503, and each needs a different action. `Classify` tells them apart from headers and body, with no extra requests:

| `Kind` | Marker | What to do |
|---|---|---|
| `CF_CHALLENGE` | `cf-mitigated: challenge`, `_cf_chl_opt`, `Just a moment` | needs a browser that executes JS |
| `CF_BLOCK_1010` | `Error 1010` / `error code: 1010` | browser signature banned: use a TLS profile, not a spoofed UA |
| `CF_BLOCK_1009` | `Error 1009` / `error code: 1009` | country block: needs a local proxy |
| `CF_BLOCK_1015` | `Error 1015` / `error code: 1015` / CF `429` | rate limited: add a cooldown (`RetryAfter` when sent) |
| `CF_BLOCK_1020` | `Error 1020` / `error code: 1020` | firewall rule rejected the ASN/datacenter |
| `WAF_CHALLENGE` | `x-vercel-mitigated: challenge`, `x-amzn-waf-action: challenge`/`captcha`, DataDome/PerimeterX captcha | third-party JS/captcha challenge (`b.Provider` names the vendor) |
| `WAF_RATE_LIMIT` | `429` with third-party WAF headers (`x-datadome`, `x-sucuri-id`, ...) | third-party WAF rate limit (`b.RateLimited() == true`) |
| `WAF_GENERIC` | `403`/`503` with `x-sucuri-id`, `x-datadome`, `x-akamai-request-id`, `x-iinfo`, `x-amzn-waf-action: block`, `x-vercel-mitigated` | third-party WAF block (`b.Provider` names the vendor) |

Note that a block is a statement about *this* request: same URL, same profile,
different protocol can answer `200`. Before concluding a host is unreachable,
try `ProtocolRacing` (HTTP/3) and `ForceHTTP1`.

```go
b := unblock.Classify(resp)
if b != nil {
    log.Printf("blocked: %s (%s, ray %s) — %s", b.Kind, b.Provider, b.RayID, b.Hint)
}
if b.Challenge() {
    // managed JS/captcha challenge (Cloudflare or third-party WAF)
}
if b.RateLimited() {
    // back off for b.RetryAfter or a host cooldown window
}
```

Plain origin `403` and `429` responses (a normal "forbidden" page, a login wall, or an application JSON quota error behind Cloudflare CDN) are intentionally **not** treated as WAF blocks.

## Per-host cooldown

Cloudflare blocks are sticky: hammering the same host within a short window tends to escalate the block. `Cooldown` buys distance, and `MarkFor` honors upstream `Retry-After` durations when available:

```go
cd := unblock.NewCooldown(6 * time.Hour)
host := unblock.HostOf(url)

if !cd.Allow(host) {
    return fmt.Errorf("host %s is cooling down for %s", host, cd.Remaining(host))
}
resp, err := c.Get(ctx, url)
if b := resp.Blocked(); b != nil {
    cd.MarkFor(host, b.RetryAfter) // falls back to 6h when RetryAfter is 0
}
```

## Fetching URLs your users typed

A server that fetches a user-supplied URL must not let it reach internal
addresses (SSRF). Pass a `net.Dialer` whose `Control` hook refuses them; it runs
after DNS resolution on every TCP connection, redirects included:

```go
c := unblock.New(unblock.Options{
    Dialer: &net.Dialer{Control: func(_, address string, _ syscall.RawConn) error {
        host, _, _ := net.SplitHostPort(address)
        ip := net.ParseIP(host)
        if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
            ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
            return fmt.Errorf("%s is not public", host)
        }
        return nil
    }},
})
```

QUIC does not go through the dialer, so a `Dialer` disables HTTP/3: the client
ignores `ProtocolRacing`, and a ladder records racing rungs as `skipped`.

With `ProxyURL` set, `Control` sees only the proxy's address. The proxy resolves
and connects to the target itself, so the guard has to live in the proxy.

## What this does NOT do

**It does not execute JavaScript.** A managed Cloudflare challenge (Turnstile, the "Checking your browser" page that computes a token) still cannot be bypassed — fingerprints only win against rules that are purely TLS/h2 based.

The package tells you that this is what happened (`CF_CHALLENGE`) instead of pretending to solve it. For that you need a real browser: FlareSolverr, [`go-rod`](https://github.com/go-rod/rod), or the end user's own browser.

Also out of scope: IP reputation and behaviour. A datacenter IP is often blocked even with a perfect fingerprint — use `Options.ProxyURL` to leave that IP behind.

## Install

```bash
go get github.com/nyelonong/unblock
```

Requires Go 1.25+ (`tls-client` v1.16.0 or newer).

## API

```go
func New(opts Options) *Client
func (c *Client) Get(ctx context.Context, url string) (*Response, error)
func (c *Client) Head(ctx context.Context, url string) (*Response, error)
func (c *Client) Do(ctx context.Context, method, url string) (*Response, error)
func (c *Client) Post(ctx context.Context, url, contentType string, body []byte) (*Response, error)
func (c *Client) CloseIdleConnections()

func DefaultHeaders(profile string) map[string]string
func Classify(r *Response) *Block
func (b *Block) Challenge() bool
func (b *Block) RateLimited() bool
func HostOf(rawURL string) string
func NewCooldown(window time.Duration) *Cooldown
func (c *Cooldown) Mark(host string)
func (c *Cooldown) MarkFor(host string, d time.Duration)

func NewLadder(base Options, attempts ...Attempt) *Ladder
func DefaultAttempts() []Attempt
func (l *Ladder) WithMaxAttempts(n int) *Ladder
func (l *Ladder) WithWinnerTTL(d time.Duration) *Ladder
func (l *Ladder) WithCooldown(c *Cooldown) *Ladder
func (l *Ladder) WithFetcherFactory(f func(Attempt) Fetcher) *Ladder
func (l *Ladder) Get(ctx context.Context, url string) (*Response, error)
func (l *Ladder) Head(ctx context.Context, url string) (*Response, error)
func (l *Ladder) Post(ctx context.Context, url, contentType string, body []byte) (*Response, error)
func (l *Ladder) Winner() Fetcher
func (l *Ladder) WinnerFor(host string) Fetcher
func (l *Ladder) Last() []AttemptResult
func (l *Ladder) CloseIdleConnections()
```

`Options`: `Profile`, `ProxyURL`, `Timeout`, `MaxBody`, `Headers`, `ForceHTTP1`, `ProtocolRacing`, `InsecureSkipVerify`, `Dialer`.

`Response`: `StatusCode`, `Header`, `Body`, `FinalURL`, `Proto`, `Attempts`, `HTTP1`, `Trail`, plus `Get(header)` and `Blocked()`.

## Test

```bash
go test ./...
```

Covers a real httptest server, body limits, custom headers, `ForceHTTP1`, WAF block/challenge/rate-limit classification variants, per-host winner memory, and cooldown behaviour.

## License

MIT — see [LICENSE](LICENSE).
