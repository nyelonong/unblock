// Package classify inspects HTTP responses and classifies WAF and anti-bot
// blocks using only the Go standard library.
package classify

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MaxRetryAfter caps upstream Retry-After headers so a malformed or hostile
// value cannot park a host indefinitely.
const MaxRetryAfter = 24 * time.Hour

// Cloudflare emits 1xxx codes either as plain-text edge bodies ("error code:
// 1015") or inside HTML error headings ("<h2>Error 1020</h2>"). Requiring
// explicit "error code:" or HTML/block markers keeps origin JSON errors behind
// Cloudflare CDN (e.g. `{"message":"error 2026-11-26..."}`) from matching.
var (
	cfPlainCodeRe = regexp.MustCompile(`(?i)\berror[ ]+code:[ ]*(1\d{3})\b`)
	cfHTMLCodeRe  = regexp.MustCompile(`\bError[ ]?(1\d{3})\b`)
)

// Block describes a single WAF or anti-bot blocking event.
type Block struct {
	// Kind is the category: CF_CHALLENGE, CF_BLOCK_1009, CF_BLOCK_1010,
	// CF_BLOCK_1015, CF_BLOCK_1020, CF_BLOCK_GENERIC, WAF_CHALLENGE,
	// WAF_RATE_LIMIT, or WAF_GENERIC.
	Kind string `json:"kind"`
	// Provider identifies the WAF vendor when known (e.g. "cloudflare",
	// "sucuri", "akamai", "datadome", "imperva", "aws-waf", "vercel",
	// "perimeterx").
	Provider string `json:"provider,omitempty"`
	// Code is the vendor error code when present (e.g. "1020").
	Code string `json:"code,omitempty"`
	// RayID helps when contacting WAF support or the site owner.
	RayID string `json:"ray_id,omitempty"`
	// Server is the value of the Server header.
	Server string `json:"server,omitempty"`
	// RetryAfter is the parsed Retry-After duration when the response carries a
	// positive value, capped at MaxRetryAfter.
	RetryAfter time.Duration `json:"retry_after,omitempty"`
	// Hint suggests the next action.
	Hint string `json:"hint,omitempty"`
}

// Challenge reports whether this block can be resolved by a browser that
// executes JavaScript (FlareSolverr, go-rod, or the end user's browser).
func (b *Block) Challenge() bool {
	return b != nil && (b.Kind == "CF_CHALLENGE" || b.Kind == "WAF_CHALLENGE")
}

// RateLimited reports whether this block is a rate limit where immediate
// retries from the same IP tend to extend the block.
func (b *Block) RateLimited() bool {
	return b != nil && (b.Kind == "CF_BLOCK_1015" || b.Kind == "WAF_RATE_LIMIT")
}

// IPBound reports whether switching TLS profiles or HTTP versions on the same
// client IP cannot resolve the block (country block or rate limit). Challenges
// and signature/firewall blocks remain retryable across protocols because
// HTTP/2-scoped WAF rules frequently let HTTP/3 or HTTP/1.1 pass.
func (b *Block) IPBound() bool {
	return b != nil && (b.Kind == "CF_BLOCK_1009" || b.RateLimited())
}

// Classify inspects an HTTP status, headers, and body and reports whether the
// response is a WAF/anti-bot block. It returns nil when it is not a block.
func Classify(status int, header http.Header, body []byte) *Block {
	return ClassifyAt(status, header, body, time.Now())
}

// ClassifyAt behaves like Classify using now as the reference clock when
// evaluating HTTP-date Retry-After headers.
func ClassifyAt(status int, header http.Header, body []byte, now time.Time) *Block {
	server := header.Get("server")
	ray := header.Get("cf-ray")
	retryAfter := parseRetryAfter(header.Get("retry-after"), now)
	isCF := strings.EqualFold(server, "cloudflare") || ray != ""

	bodyStr := string(body)
	if len(bodyStr) > 8000 {
		bodyStr = bodyStr[:8000]
	}

	if isCF && (status == 403 || status == 429 || status == 503) {
		challenge := strings.EqualFold(header.Get("cf-mitigated"), "challenge") ||
			containsFold(bodyStr, "_cf_chl_opt") ||
			containsFold(bodyStr, "__cf_chl") ||
			containsFold(bodyStr, "Just a moment") ||
			containsFold(bodyStr, "cf-challenge")
		if challenge {
			return &Block{
				Kind:       "CF_CHALLENGE",
				Provider:   "cloudflare",
				RayID:      ray,
				Server:     server,
				RetryAfter: retryAfter,
				Hint:       "managed challenge: needs a browser that executes JS (FlareSolverr / go-rod), or verification through the user's own browser",
			}
		}

		rateLimited := containsFold(bodyStr, "you are being rate limited")
		blockedPage := rateLimited ||
			containsFold(bodyStr, "Attention Required") ||
			containsFold(bodyStr, "you have been blocked") ||
			containsFold(bodyStr, "cf-error-details") ||
			containsFold(bodyStr, "Access denied")
		code := ""
		if m := cfPlainCodeRe.FindStringSubmatch(bodyStr); len(m) == 2 {
			code = m[1]
		} else if blockedPage || containsFold(bodyStr, ">error") {
			if m := cfHTMLCodeRe.FindStringSubmatch(bodyStr); len(m) == 2 {
				code = m[1]
			}
		}
		if code == "" && (rateLimited || (status == 429 && blockedPage)) {
			code = "1015"
		}
		if blockedPage || code != "" {
			return &Block{
				Kind:       "CF_BLOCK_" + orDefault(code, "GENERIC"),
				Provider:   "cloudflare",
				Code:       code,
				RayID:      ray,
				Server:     server,
				RetryAfter: retryAfter,
				Hint:       cfHint(code),
			}
		}
	}

	// AWS WAF Challenge and Captcha actions use 202 and 405 in addition to
	// 403/429/503; non-blocking actions ("allow", "count") mean the origin
	// answered and must not be classified as WAF blocks.
	switch strings.ToLower(strings.TrimSpace(header.Get("x-amzn-waf-action"))) {
	case "challenge", "captcha":
		return &Block{
			Kind:       "WAF_CHALLENGE",
			Provider:   "aws-waf",
			Server:     server,
			RetryAfter: retryAfter,
			Hint:       "managed challenge: needs a browser that executes JS, or verification through the user's own browser",
		}
	case "block":
		return thirdPartyBlock("aws-waf", status, server, retryAfter)
	}

	if status == 403 || status == 429 || status == 503 {
		if vm := strings.ToLower(strings.TrimSpace(header.Get("x-vercel-mitigated"))); vm != "" {
			if vm == "challenge" {
				return &Block{
					Kind:       "WAF_CHALLENGE",
					Provider:   "vercel",
					Server:     server,
					RetryAfter: retryAfter,
					Hint:       "managed challenge: needs a browser that executes JS, or verification through the user's own browser",
				}
			}
			return thirdPartyBlock("vercel", status, server, retryAfter)
		}

		for _, m := range []struct {
			header   string
			provider string
		}{
			{"x-sucuri-id", "sucuri"},
			{"x-sucuri-block", "sucuri"},
			{"x-akamai-request-id", "akamai"},
			{"x-datadome", "datadome"},
			{"x-iinfo", "imperva"},
			{"x-px-blocked", "perimeterx"},
		} {
			if header.Get(m.header) != "" {
				if m.provider == "datadome" && containsFold(bodyStr, "captcha-delivery.com") {
					return &Block{
						Kind:       "WAF_CHALLENGE",
						Provider:   "datadome",
						Server:     server,
						RetryAfter: retryAfter,
						Hint:       "managed challenge: needs a browser that executes JS, or verification through the user's own browser",
					}
				}
				return thirdPartyBlock(m.provider, status, server, retryAfter)
			}
		}

		if containsFold(bodyStr, "_pxCaptcha") || containsFold(bodyStr, "px-captcha") {
			return &Block{
				Kind:       "WAF_CHALLENGE",
				Provider:   "perimeterx",
				Server:     server,
				RetryAfter: retryAfter,
				Hint:       "managed challenge: needs a browser that executes JS, or verification through the user's own browser",
			}
		}
	}

	// Check Cloudflare bodyless fallbacks after explicit third-party WAF headers
	// so origins behind Cloudflare CDN (e.g. Vercel challenge with an empty body)
	// keep their specific provider classification.
	if isCF && (status == 403 || status == 429 || status == 503) {
		trimmed := strings.TrimSpace(bodyStr)
		// On 429, require an empty body so short JSON quota errors from an origin
		// behind Cloudflare CDN (e.g. `{"error":"too many requests"}`) stay nil.
		if status == 429 && trimmed == "" {
			return &Block{
				Kind:       "CF_BLOCK_1015",
				Provider:   "cloudflare",
				Code:       "1015",
				RayID:      ray,
				Server:     server,
				RetryAfter: retryAfter,
				Hint:       cfHint("1015"),
			}
		}
		if (status == 403 || status == 503) && len(trimmed) < 32 {
			return &Block{
				Kind:       "CF_BLOCK_GENERIC",
				Provider:   "cloudflare",
				RayID:      ray,
				Server:     server,
				RetryAfter: retryAfter,
				Hint:       "empty body (HEAD or stripped response): retry with GET to tell a challenge from a block",
			}
		}
	}
	return nil
}

func thirdPartyBlock(provider string, status int, server string, retryAfter time.Duration) *Block {
	if status == 429 {
		return &Block{
			Kind:       "WAF_RATE_LIMIT",
			Provider:   provider,
			Server:     server,
			RetryAfter: retryAfter,
			Hint:       "rate limited by WAF: add a per-host cooldown",
		}
	}
	return &Block{
		Kind:       "WAF_GENERIC",
		Provider:   provider,
		Server:     server,
		RetryAfter: retryAfter,
		Hint:       "third-party WAF rejected the request; needs a residential proxy or a real browser",
	}
}

// parseRetryAfter parses RFC 9110 Retry-After values (delay-seconds or
// HTTP-date) and clamps positive results to MaxRetryAfter.
func parseRetryAfter(raw string, now time.Time) time.Duration {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	// Compare in seconds before multiplying so large integers cannot overflow
	// time.Duration; positive integers exceeding int64 clamp to MaxRetryAfter.
	if secs, err := strconv.ParseInt(raw, 10, 64); err == nil || (errors.Is(err, strconv.ErrRange) && !strings.HasPrefix(raw, "-")) {
		if secs <= 0 {
			return 0
		}
		if secs > int64(MaxRetryAfter/time.Second) {
			return MaxRetryAfter
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > MaxRetryAfter {
			return MaxRetryAfter
		}
		return d
	}
	return 0
}

func cfHint(code string) string {
	switch code {
	case "1009":
		return "country block: needs a proxy in the target country"
	case "1010":
		return "browser signature banned: use a real TLS profile instead of a spoofed user-agent"
	case "1015":
		return "rate limited: add a per-host cooldown"
	case "1020":
		return "firewall rule rejected the ASN/datacenter: needs a residential proxy"
	default:
		return "WAF rejected the request: try a residential proxy or a real browser"
	}
}

func containsFold(haystack, needle string) bool {
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

func orDefault(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
