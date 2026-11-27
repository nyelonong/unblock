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

## 2. Headers follow the fingerprint and fetch mode

`tls-client` fingerprints the handshake and the HTTP/2 frames, but it leaves the
headers alone. A bare client therefore sends `Go-http-client/2.0` **with a Chrome
TLS fingerprint** — a mismatch any WAF will flag, and the kind of thing you only
notice by looking at what the server actually receives.

`unblock` derives a consistent header set **and wire header order** (`Header-Order:` and HTTP/2 `PHeader-Order:`) from the profile and the request's
fetch mode (`FetchModeNavigate` for `GET`/`HEAD`, `FetchModeCORS` for `Post` and
API payloads):

| Header | `navigate` (`GET`/`HEAD`) | `cors` (`Post` / subresource API) |
|---|---|---|
| `user-agent` | profile's browser and version | same |
| `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform` | same version, Chromium-family only | same |
| `accept` | navigation `text/html,...` | `*/*` |
| `sec-fetch-dest` / `sec-fetch-mode` | `document` / `navigate` | `empty` / `cors` |
| `sec-fetch-site` | `none` (`same-origin` / `cross-site` with `Referer`) | `same-origin` (`cross-site` when `Referer`/`Origin` differs) |
| `sec-fetch-user`, `upgrade-insecure-requests` | `?1` (except iOS), `1` | omitted |

For per-request headers (`Authorization`, `If-None-Match`), `Referer`, or
explicit `FetchMode` overrides without creating a new `Client`, use `DoRequest`:

```go
resp, err := c.DoRequest(ctx, unblock.Request{
    Method:      http.MethodPost,
    URL:         "https://example.com/api/graphql",
    Referer:     "https://example.com/app",
    Headers:     map[string]string{"x-csrf-token": token},
    ContentType: "application/json",
    Body:        payload,
})
```

`unblock.DefaultHeaders("chrome_133")` returns the navigation defaults if you
need the raw map (`DefaultHeadersForPlatform` or `Options.Platform` — `PlatformAuto`, `PlatformLinux`, `PlatformMacOS`, `PlatformWindows` — lets the UA and `Sec-CH-UA-Platform` match your Linux/macOS host instead of defaulting to Windows). Override through `Options.Headers` or `Request.Headers` only
when the value stays consistent with the profile.

### Standard `net/http.RoundTripper` and Challenge Escalation

Both `*Client` and `*Ladder` implement `http.RoundTripper`, so `unblock` can drop straight into `&http.Client{Transport: ...}` or any standard `http.RoundTripper` middleware chain without coupling your packages to `unblock.Response`. Wrap it with `NewEscalate` to fall back to `cdp.Transport` (or harvest clearance cookies back into `Client`) only when a request hits a JS/captcha challenge:

```go
l := unblock.NewLadder(unblock.Options{
    Platform:         unblock.PlatformAuto,
    DisableRedirects: true, // let http.Client own redirects and cookies when desired
    DisableCookies:   true,
})
esc := unblock.NewEscalate(unblock.EscalateOptions{
    Primary:  l,
    Fallback: cdpTr, // only called on Block.Challenge()
})
hc := &http.Client{Transport: esc}
resp, err := hc.Get("https://example.com")
```

## 3. Automatic HTTP/1.1 fallback, body guards, and cookies

Some servers reject HTTP/2 negotiation with `RST_STREAM` (`stream ID 1; INTERNAL_ERROR`) even though TLS succeeded. `unblock` detects that error shape and retries **once** over HTTP/1.1 with the same TLS fingerprint and the **same cookie jar**.

The first attempt only gets half the time budget, so the retry is not starved by a hanging first try. `Response.Attempts` and `Response.HTTP1` report which path was used.

```go
resp, _ := c.Get(ctx, url)
fmt.Println(resp.Attempts, resp.Truncated) // Attempts: 1 or 2; Truncated: true if body exceeded MaxBody
```

- **Body caps & media types:** `Options.MaxBody` caps read bytes (`5 MiB` default) and sets `Response.Truncated = true` when sliced. `Options.AllowedContentTypes` (e.g. `[]string{"text/*", "application/json", "*+json"}`) closes unwanted binary streams (`video/mp4`, archives) before reading the body (`ErrDisallowedContentType`), while still allowing `text/html`, `text/plain`, and untyped/empty-body responses on `202`/`403`/`405`/`429`/`503` (capped at 64 KiB) so WAF block classification continues to work.
- **Redirects:** `Options.DisableRedirects` returns `3xx` responses directly; `Options.MaxRedirects` caps hops (`ErrTooManyRedirects`).
- **Cookies:** Enabled by default and shared across HTTP/2, HTTP/3, and HTTP/1.1 fallback (`c.Cookies(url)`, `c.SetCookies(url, cookies)`). Set `Options.DisableCookies: true` for stateless fetching.
- **Force HTTP/1.1:** Set `Options.ForceHTTP1: true` when a host consistently tarpits HTTP/2.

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
resp, err = l.DoRequest(ctx, unblock.Request{URL: apiURL, Referer: url, Headers: hdrs})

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
- `WithFetcherFactory` swaps how a rung is served (tests). Custom fetchers can
  implement `Poster` and `Requester`.
- `Post` and `DoRequest` walk the same rungs and share winner memory and
  cooldown. Use them only for requests that are safe to repeat.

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

If you already use `net/http` or another HTTP client and only want WAF block classification without pulling in `tls-client` or `quic-go`, import the zero-dependency `github.com/nyelonong/unblock/classify` subpackage (standard library only):

```go
if b := classify.Classify(resp.StatusCode, resp.Header, body); b != nil {
    log.Printf("blocked: %s (%s)", b.Kind, b.Hint)
}
```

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
addresses (SSRF). `PublicDialer()` refuses loopback, RFC 1918 private networks,
link-local/cloud metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv4-mapped
IPv6, NAT64, 6to4, multicast, and reserved ranges after DNS resolution on every
TCP connection, redirects included:

```go
c := unblock.New(unblock.Options{
    Dialer:              unblock.PublicDialer(),
    AllowedContentTypes: []string{"text/*", "application/json", "*+json", "*+xml"},
    MaxRedirects:        5,
})
```

QUIC does not go through the dialer, so a `Dialer` disables HTTP/3: the client
ignores `ProtocolRacing`, and a ladder records racing rungs as `skipped`.

With `ProxyURL` set, `Control` sees only the proxy's address. The proxy resolves
and connects to the target itself, so the guard has to live in the proxy.

## What this does NOT do

**It does not execute JavaScript.** A managed Cloudflare challenge (Turnstile, the "Checking your browser" page that computes a token) still cannot be bypassed — fingerprints only win against rules that are purely TLS/h2 based.

The package tells you that this is what happened (`CF_CHALLENGE`) instead of pretending to solve it. For JS-rendered pages or managed challenges, use the zero-dependency `github.com/nyelonong/unblock/cdp` subpackage (an `http.RoundTripper` over raw Chrome DevTools Protocol) against a local or Docker Chromium instance:

```bash
# On a Linux VPS, run Chromium bound to localhost only:
docker run -d --name chrome --shm-size=1g -p 127.0.0.1:9222:9222 chromedp/headless-shell:latest
```

```go
tr := cdp.New(cdp.Options{
    DebugURL:       "http://127.0.0.1:9222",
    BlockResources: cdp.DefaultBlockedResources(), // abort images/media/fonts/css
    IsolateContext: true,
})
defer tr.Close()

// 1) Rendered DOM via standard http.Client:
hc := &http.Client{Transport: tr}
resp, err := hc.Get("https://example.com")

// 2) Or intercept a JS-signed XHR JSON response directly:
ctx = cdp.WithConfig(ctx, cdp.RequestConfig{InterceptURLContains: "/api/v4/search/search_items"})
req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://shopee.co.id/search?keyword=keyboard", nil)
apiResp, err := hc.Do(req)

// 3) Or solve a challenge once and hand cookies + UA back to unblock.Client:
hr, err := tr.Harvest(ctx, "https://example.com")
client.SetCookies(hr.FinalURL, hr.Cookies)
```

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
func (c *Client) DoRequest(ctx context.Context, r Request) (*Response, error)
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error)
func (c *Client) Cookies(rawURL string) []*http.Cookie
func (c *Client) SetCookies(rawURL string, cookies []*http.Cookie)
func (c *Client) CloseIdleConnections()

func DefaultHeaders(profile string) map[string]string
func DefaultHeadersForPlatform(profile, platform string) map[string]string
func NewEscalate(opts EscalateOptions) *Escalate
func (e *Escalate) RoundTrip(req *http.Request) (*http.Response, error)
func PublicDialer() *net.Dialer
func Classify(r *Response) *Block
func (b *Block) Challenge() bool
func (b *Block) RateLimited() bool
func (b *Block) IPBound() bool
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
func (l *Ladder) DoRequest(ctx context.Context, req Request) (*Response, error)
func (l *Ladder) RoundTrip(req *http.Request) (*http.Response, error)
func (l *Ladder) Winner() Fetcher
func (l *Ladder) WinnerFor(host string) Fetcher
func (l *Ladder) Last() []AttemptResult
func (l *Ladder) CloseIdleConnections()
```

`Options`: `Profile`, `Platform`, `ProxyURL`, `Timeout`, `MaxBody`, `Headers`, `AllowedContentTypes`, `ForceHTTP1`, `ProtocolRacing`, `InsecureSkipVerify`, `DisableRedirects`, `MaxRedirects`, `DisableCookies`, `Dialer`.

`Request`: `Method`, `URL`, `Headers`, `Referer`, `ContentType`, `Body`, `FetchMode`.

`Response`: `StatusCode`, `Header`, `Body`, `FinalURL`, `Proto`, `Attempts`, `HTTP1`, `Truncated`, `Trail`, plus `Get(header)` and `Blocked()`.

Zero-dependency classification subpackage (`github.com/nyelonong/unblock/classify`):

```go
const MaxRetryAfter = 24 * time.Hour
type Block struct { ... }
func Classify(status int, header http.Header, body []byte) *Block
func ClassifyAt(status int, header http.Header, body []byte, now time.Time) *Block
func (b *Block) Challenge() bool
func (b *Block) RateLimited() bool
func (b *Block) IPBound() bool
```

## Test

```bash
go test ./...
```

Covers a real httptest server, body limits and truncation, media-type and redirect guards, `PublicDialer()` SSRF prefixes, fetch-mode headers, shared cookie jars, `ForceHTTP1`, WAF block/challenge/rate-limit classification variants, per-host winner memory, and cooldown behaviour.

## License

MIT — see [LICENSE](LICENSE).
