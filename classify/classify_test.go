package classify

import (
	"net/http"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	fixedNow := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name         string
		status       int
		header       map[string]string
		body         string
		wantKind     string
		wantProvider string
		wantCode     string
		wantRetry    time.Duration
	}{
		{
			name:         "challenge via cf-mitigated header",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-mitigated": "challenge", "cf-ray": "abc-JKT"},
			body:         "<html>checking your browser</html>",
			wantKind:     "CF_CHALLENGE",
			wantProvider: "cloudflare",
		},
		{
			name:         "challenge via body marker",
			status:       503,
			header:       map[string]string{"server": "cloudflare"},
			body:         `<script>window._cf_chl_opt={}</script>`,
			wantKind:     "CF_CHALLENGE",
			wantProvider: "cloudflare",
		},
		{
			name:         "firewall rule 1020",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:         "<title>Attention Required! | Cloudflare</title><h2>Error 1020</h2>",
			wantKind:     "CF_BLOCK_1020",
			wantProvider: "cloudflare",
			wantCode:     "1020",
		},
		{
			name:         "browser signature banned 1010",
			status:       403,
			header:       map[string]string{"server": "cloudflare"},
			body:         "<h2>Error 1010</h2>Access denied",
			wantKind:     "CF_BLOCK_1010",
			wantProvider: "cloudflare",
			wantCode:     "1010",
		},
		{
			name:         "cloudflare 429 plain text error code 1015 with retry-after seconds",
			status:       429,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc", "retry-after": "45"},
			body:         "error code: 1015",
			wantKind:     "CF_BLOCK_1015",
			wantProvider: "cloudflare",
			wantCode:     "1015",
			wantRetry:    45 * time.Second,
		},
		{
			name:         "cloudflare 429 rate limited prose with http-date retry-after",
			status:       429,
			header:       map[string]string{"server": "cloudflare", "retry-after": "Thu, 26 Nov 2026 12:02:00 GMT"},
			body:         "<html>You are being rate limited</html>",
			wantKind:     "CF_BLOCK_1015",
			wantProvider: "cloudflare",
			wantCode:     "1015",
			wantRetry:    2 * time.Minute,
		},
		{
			name:         "cloudflare 429 empty body",
			status:       429,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:         "",
			wantKind:     "CF_BLOCK_1015",
			wantProvider: "cloudflare",
			wantCode:     "1015",
		},
		{
			name:     "origin 429 JSON behind cloudflare is not a waf block",
			status:   429,
			header:   map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:     `{"error":"too many requests"}`,
			wantKind: "",
		},
		{
			name:     "origin 429 JSON with timestamp or numeric error behind cloudflare is not a waf block",
			status:   429,
			header:   map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:     `{"message":"error 2026-11-26T12:00:00Z: Error 1001 quota exceeded, error code: 4290"}`,
			wantKind: "",
		},
		{
			name:         "block without an error code",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "x"},
			body:         "<title>Attention Required! | Cloudflare</title>",
			wantKind:     "CF_BLOCK_GENERIC",
			wantProvider: "cloudflare",
		},
		{
			name:         "sucuri waf",
			status:       403,
			header:       map[string]string{"x-sucuri-id": "1234"},
			body:         "blocked",
			wantKind:     "WAF_GENERIC",
			wantProvider: "sucuri",
		},
		{
			name:         "vercel challenge",
			status:       403,
			header:       map[string]string{"x-vercel-mitigated": "challenge"},
			body:         "",
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "vercel",
		},
		{
			name:         "vercel challenge behind cloudflare cdn with empty body",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc", "x-vercel-mitigated": "challenge"},
			body:         "",
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "vercel",
		},
		{
			name:         "aws waf captcha on 405",
			status:       405,
			header:       map[string]string{"x-amzn-waf-action": "captcha"},
			body:         "",
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "aws-waf",
		},
		{
			name:     "aws waf allow header is not a block",
			status:   403,
			header:   map[string]string{"x-amzn-waf-action": "allow"},
			body:     "forbidden",
			wantKind: "",
		},
		{
			name:         "datadome 429 rate limit with huge retry-after clamped",
			status:       429,
			header:       map[string]string{"x-datadome": "protected", "retry-after": "999999999999999999"},
			body:         "rate limit",
			wantKind:     "WAF_RATE_LIMIT",
			wantProvider: "datadome",
			wantRetry:    MaxRetryAfter,
		},
		{
			name:         "perimeterx challenge body",
			status:       403,
			header:       map[string]string{},
			body:         `<div id="px-captcha"></div>`,
			wantKind:     "WAF_CHALLENGE",
			wantProvider: "perimeterx",
		},
		{
			name:     "plain 403 from the origin",
			status:   403,
			header:   map[string]string{},
			body:     "<html>forbidden</html>",
			wantKind: "",
		},
		{
			name:         "403 without a body (HEAD)",
			status:       403,
			header:       map[string]string{"server": "cloudflare", "cf-ray": "abc"},
			body:         "",
			wantKind:     "CF_BLOCK_GENERIC",
			wantProvider: "cloudflare",
		},
		{
			name:     "404 is not a block",
			status:   404,
			header:   map[string]string{"server": "cloudflare"},
			body:     "not found",
			wantKind: "",
		},
		{
			name:     "403 behind cloudflare but not a bot block",
			status:   403,
			header:   map[string]string{"server": "cloudflare"},
			body:     "<html>this page is for members only</html>",
			wantKind: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			for k, v := range tc.header {
				h.Set(k, v)
			}
			got := ClassifyAt(tc.status, h, []byte(tc.body), fixedNow)
			if tc.wantKind == "" {
				if got != nil {
					t.Fatalf("ClassifyAt = %+v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("ClassifyAt = nil, want %s", tc.wantKind)
			}
			if got.Kind != tc.wantKind {
				t.Errorf("kind = %s, want %s", got.Kind, tc.wantKind)
			}
			if got.Provider != tc.wantProvider {
				t.Errorf("provider = %s, want %s", got.Provider, tc.wantProvider)
			}
			if got.Code != tc.wantCode {
				t.Errorf("code = %s, want %s", got.Code, tc.wantCode)
			}
			if got.RetryAfter != tc.wantRetry {
				t.Errorf("retryAfter = %s, want %s", got.RetryAfter, tc.wantRetry)
			}
			if got.Hint == "" {
				t.Error("a block must carry a hint")
			}
		})
	}
}

func TestClassifyNilHeaderAndBody(t *testing.T) {
	if got := Classify(403, nil, nil); got != nil {
		t.Fatalf("Classify(403, nil, nil) = %+v, want nil", got)
	}
	got := Classify(403, nil, []byte(`<div id="px-captcha"></div>`))
	if got == nil || got.Kind != "WAF_CHALLENGE" || got.Provider != "perimeterx" {
		t.Fatalf("Classify(403, nil, px-captcha) = %+v, want WAF_CHALLENGE (perimeterx)", got)
	}
}

func TestBlockPredicates(t *testing.T) {
	if !(&Block{Kind: "CF_CHALLENGE"}).Challenge() {
		t.Error("CF_CHALLENGE should report Challenge() = true")
	}
	if !(&Block{Kind: "WAF_CHALLENGE"}).Challenge() {
		t.Error("WAF_CHALLENGE should report Challenge() = true")
	}
	if (&Block{Kind: "CF_BLOCK_1020"}).Challenge() {
		t.Error("CF_BLOCK_1020 is not a challenge a browser can resolve")
	}

	if !(&Block{Kind: "CF_BLOCK_1015"}).RateLimited() || !(&Block{Kind: "WAF_RATE_LIMIT"}).RateLimited() {
		t.Error("1015 and WAF_RATE_LIMIT should report RateLimited() = true")
	}
	if (&Block{Kind: "CF_BLOCK_1020"}).RateLimited() {
		t.Error("CF_BLOCK_1020 should not report RateLimited() = true")
	}

	for _, kind := range []string{"CF_BLOCK_1009", "CF_BLOCK_1015", "WAF_RATE_LIMIT"} {
		if !(&Block{Kind: kind}).IPBound() {
			t.Errorf("%s should report IPBound() = true", kind)
		}
	}
	for _, kind := range []string{"CF_CHALLENGE", "WAF_CHALLENGE", "CF_BLOCK_1020"} {
		if (&Block{Kind: kind}).IPBound() {
			t.Errorf("%s should report IPBound() = false", kind)
		}
	}

	var b *Block
	if b.Challenge() || b.RateLimited() || b.IPBound() {
		t.Error("a nil Block must not panic and must return false")
	}
}

func TestParseRetryAfterEdgeCases(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	for _, in := range []string{"", "0", "-5", "-9999999999999999999999999", "not-a-date", "Thu, 26 Nov 2026 11:59:00 GMT"} {
		if got := parseRetryAfter(in, now); got != 0 {
			t.Errorf("parseRetryAfter(%q) = %s, want 0", in, got)
		}
	}
	if got := parseRetryAfter("9999999999999999999999999", now); got != MaxRetryAfter {
		t.Errorf("25-digit Retry-After = %s, want %s", got, MaxRetryAfter)
	}
}
