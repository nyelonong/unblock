package unblock

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"

	"github.com/bogdanfinn/tls-client/profiles"
)

const (
	// FetchModeNavigate selects top-level browser document navigation headers.
	FetchModeNavigate = "navigate"
	// FetchModeCORS selects subresource fetch/XHR headers (used for JSON/API calls).
	FetchModeCORS = "cors"

	// PlatformWindows selects Windows User-Agent and Sec-CH-UA-Platform tokens (default).
	PlatformWindows = "windows"
	// PlatformLinux selects Linux User-Agent and Sec-CH-UA-Platform tokens.
	PlatformLinux = "linux"
	// PlatformMacOS selects macOS User-Agent and Sec-CH-UA-Platform tokens.
	PlatformMacOS = "macos"
	// PlatformAuto matches runtime.GOOS so HTTP headers agree with the host TCP stack.
	PlatformAuto = "auto"
)

// defaultAccept is the navigation Accept header recent Chromium sends.
const defaultAccept = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"

// profileIdentity reads the browser name and version straight out of the
// profiles package. The name string ("chrome_133") is only a lookup key; the
// authoritative Client/Version pair comes from the profile itself, so this keeps
// working when the package adds or renames presets.
func profileIdentity(profile string) (client, version string) {
	p := profiles.DefaultClientProfile
	if v, ok := profiles.MappedTLSClients[profile]; ok {
		p = v
	}
	id := p.GetClientHelloId()
	return id.Client, id.Version
}

// splitVersion turns "16.0" or "146_PSK" into a major/minor pair.
func splitVersion(v string) (major, minor string) {
	v = strings.ToUpper(v)
	v = strings.TrimSuffix(v, "_PSK")
	v = strings.TrimSuffix(v, "_PQ")
	if i := strings.IndexAny(v, "._"); i >= 0 {
		return v[:i], v[i+1:]
	}
	return v, "0"
}

// DefaultHeaders returns a browser-consistent navigation header set for a TLS
// profile.
//
// tls-client fingerprints the handshake and the HTTP/2 frames but leaves the
// headers alone, so without this the wire says "Go-http-client/2.0" while the
// fingerprint claims Chrome — a mismatch any WAF will flag. The browser name and
// version are read from the profile (GetClientHelloId), never guessed from the
// profile string.
//
// accept-encoding is deliberately absent: the transport adds its own and
// decompresses the body. Setting it here leaves the response compressed, which
// silently shrinks the HTML and breaks substring checks.
func DefaultHeaders(profile string) map[string]string {
	return DefaultHeadersForPlatform(profile, "")
}

// DefaultHeadersForPlatform returns browser-consistent navigation headers for
// a TLS profile and OS platform (PlatformWindows, PlatformLinux, PlatformMacOS,
// or PlatformAuto). Empty defaults to PlatformWindows.
func DefaultHeadersForPlatform(profile, platform string) map[string]string {
	client, version := profileIdentity(profile)
	major, minor := splitVersion(version)
	plat := resolvePlatform(platform)
	secPlatform := secCHPlatform(plat)

	h := map[string]string{
		"accept":                    defaultAccept,
		"accept-language":           "en-US,en;q=0.9",
		"sec-fetch-dest":            "document",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-site":            "none",
		"sec-fetch-user":            "?1",
		"upgrade-insecure-requests": "1",
	}

	switch strings.ToLower(client) {
	case "ios":
		h["user-agent"] = "Mozilla/5.0 (iPhone; CPU iPhone OS " + major + "_" + minor +
			" like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/" + major + "." + minor +
			" Mobile/15E148 Safari/604.1"
		delete(h, "sec-fetch-user")

	case "safari":
		h["user-agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/" +
			major + "." + minor + " Safari/605.1.15"

	case "firefox":
		h["user-agent"] = "Mozilla/5.0 (" + firefoxOSToken(plat) + "; rv:" + major +
			".0) Gecko/20100101 Firefox/" + major + ".0"

	case "brave":
		h["user-agent"] = chromeUAForPlatform(major, plat)
		h["sec-ch-ua"] = `"Brave";v="` + major + `", "Chromium";v="` + major + `", "Not(A:Brand";v="24"`
		h["sec-ch-ua-mobile"] = "?0"
		h["sec-ch-ua-platform"] = secPlatform

	case "opera":
		h["user-agent"] = chromeUAForPlatform(major, plat) + " OPR/" + major + ".0.0.0"
		h["sec-ch-ua"] = `"Opera";v="` + major + `", "Chromium";v="` + major + `", "Not(A:Brand";v="24"`
		h["sec-ch-ua-mobile"] = "?0"
		h["sec-ch-ua-platform"] = secPlatform

	case "chrome", "chromium":
		h["user-agent"] = chromeUAForPlatform(major, plat)
		h["sec-ch-ua"] = `"Chromium";v="` + major + `", "Not(A:Brand";v="24", "Google Chrome";v="` + major + `"`
		h["sec-ch-ua-mobile"] = "?0"
		h["sec-ch-ua-platform"] = secPlatform

	default:
		// Non-browser presets (mobile SDKs, cloudscraper, ...) have no honest UA
		// template, so borrow the package default identity instead of inventing one.
		defVersion := profiles.DefaultClientProfile.GetClientHelloId().Version
		dmajor, _ := splitVersion(defVersion)
		h["user-agent"] = chromeUAForPlatform(dmajor, plat)
		h["sec-ch-ua"] = `"Chromium";v="` + dmajor + `", "Not(A:Brand";v="24", "Google Chrome";v="` + dmajor + `"`
		h["sec-ch-ua-mobile"] = "?0"
		h["sec-ch-ua-platform"] = secPlatform
	}
	return h
}

func resolvePlatform(platform string) string {
	switch strings.ToLower(strings.TrimSpace(platform)) {
	case PlatformAuto:
		switch runtime.GOOS {
		case "linux":
			return PlatformLinux
		case "darwin":
			return PlatformMacOS
		default:
			return PlatformWindows
		}
	case PlatformLinux:
		return PlatformLinux
	case PlatformMacOS, "darwin", "mac":
		return PlatformMacOS
	default:
		return PlatformWindows
	}
}

func secCHPlatform(plat string) string {
	switch plat {
	case PlatformLinux:
		return `"Linux"`
	case PlatformMacOS:
		return `"macOS"`
	default:
		return `"Windows"`
	}
}

func chromeOSToken(plat string) string {
	switch plat {
	case PlatformLinux:
		return "X11; Linux x86_64"
	case PlatformMacOS:
		return "Macintosh; Intel Mac OS X 10_15_7"
	default:
		return "Windows NT 10.0; Win64; x64"
	}
}

func firefoxOSToken(plat string) string {
	switch plat {
	case PlatformLinux:
		return "X11; Linux x86_64"
	case PlatformMacOS:
		return "Macintosh; Intel Mac OS X 10.15"
	default:
		return "Windows NT 10.0; Win64; x64"
	}
}

func chromeUA(major string) string {
	return chromeUAForPlatform(major, PlatformWindows)
}

func chromeUAForPlatform(major, plat string) string {
	return "Mozilla/5.0 (" + chromeOSToken(plat) + ") AppleWebKit/537.36 (KHTML, like Gecko) Chrome/" +
		major + ".0.0.0 Safari/537.36"
}

// headerOrder returns the lowercase wire header order matching the profile's
// browser family for fhttp.HeaderOrderKey.
func headerOrder(profile string) []string {
	client, _ := profileIdentity(profile)
	switch strings.ToLower(client) {
	case "firefox":
		return []string{
			"host",
			"user-agent",
			"accept",
			"accept-language",
			"accept-encoding",
			"referer",
			"content-type",
			"content-length",
			"origin",
			"connection",
			"cookie",
			"upgrade-insecure-requests",
			"sec-fetch-dest",
			"sec-fetch-mode",
			"sec-fetch-site",
			"sec-fetch-user",
			"priority",
			"pragma",
			"cache-control",
		}
	case "safari", "ios":
		return []string{
			"host",
			"sec-fetch-dest",
			"user-agent",
			"accept",
			"referer",
			"sec-fetch-site",
			"sec-fetch-mode",
			"accept-language",
			"accept-encoding",
			"content-type",
			"content-length",
			"origin",
			"priority",
			"cookie",
			"connection",
			"upgrade-insecure-requests",
		}
	default:
		return []string{
			"host",
			"connection",
			"content-length",
			"pragma",
			"cache-control",
			"sec-ch-ua",
			"sec-ch-ua-mobile",
			"sec-ch-ua-platform",
			"upgrade-insecure-requests",
			"origin",
			"content-type",
			"user-agent",
			"accept",
			"sec-fetch-site",
			"sec-fetch-mode",
			"sec-fetch-user",
			"sec-fetch-dest",
			"referer",
			"accept-encoding",
			"accept-language",
			"cookie",
		}
	}
}

// pseudoHeaderOrder returns a fresh copy of the profile's HTTP/2 pseudo-header
// order for fhttp.PHeaderOrderKey.
func pseudoHeaderOrder(profile string) []string {
	porder := profileByName(profile).GetPseudoHeaderOrder()
	if len(porder) == 0 {
		return nil
	}
	return append([]string(nil), porder...)
}

func resolveFetchMode(method string, req Request) (string, error) {
	if raw := strings.ToLower(strings.TrimSpace(req.FetchMode)); raw != "" {
		if raw == FetchModeNavigate || raw == FetchModeCORS {
			return raw, nil
		}
		return "", fmt.Errorf("unblock: unsupported fetch mode %q", req.FetchMode)
	}
	if req.Body != nil || req.ContentType != "" {
		return FetchModeCORS, nil
	}
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return FetchModeCORS, nil
	default:
		return FetchModeNavigate, nil
	}
}

// buildRequestHeaders computes browser-consistent headers for a single request,
// adjusting Accept, Sec-Fetch-*, and Origin for navigate vs cors mode before
// applying Client-level and Request-level overrides.
func buildRequestHeaders(profile, platform string, clientHeaders map[string]string, method string, req Request, mode string) map[string]string {
	h := DefaultHeadersForPlatform(profile, platform)
	if mode == FetchModeCORS {
		h["accept"] = "*/*"
		h["sec-fetch-dest"] = "empty"
		h["sec-fetch-mode"] = "cors"
		// Browsers never send sec-fetch-site: none, sec-fetch-user, or
		// upgrade-insecure-requests on subresource fetch/XHR calls.
		h["sec-fetch-site"] = "same-origin"
		delete(h, "sec-fetch-user")
		delete(h, "upgrade-insecure-requests")
	}

	effectiveRef := req.Referer
	if effectiveRef == "" {
		if v, ok := lookupFold(req.Headers, "referer"); ok {
			effectiveRef = v
		} else if v, ok := lookupFold(clientHeaders, "referer"); ok {
			effectiveRef = v
		}
	}

	tScheme, tHost, tPort, _, targetOK := originParts(req.URL)
	if effectiveRef != "" {
		h["referer"] = effectiveRef
		if rScheme, rHost, rPort, rOrigin, refOK := originParts(effectiveRef); refOK && targetOK {
			same := rScheme == tScheme && rHost == tHost && rPort == tPort
			if same {
				h["sec-fetch-site"] = "same-origin"
			} else {
				h["sec-fetch-site"] = "cross-site"
			}
			// Fetch spec: browsers attach Origin on cross-origin CORS requests and
			// on all non-GET/HEAD CORS requests.
			if mode == FetchModeCORS && (!same || (method != http.MethodGet && method != http.MethodHead)) {
				h["origin"] = rOrigin
			}
		}
	} else if mode == FetchModeCORS && targetOK {
		if orig, ok := lookupFold(req.Headers, "origin"); ok {
			if oScheme, oHost, oPort, _, oOK := originParts(orig); oOK && (oScheme != tScheme || oHost != tHost || oPort != tPort) {
				h["sec-fetch-site"] = "cross-site"
			}
		} else if orig, ok := lookupFold(clientHeaders, "origin"); ok {
			if oScheme, oHost, oPort, _, oOK := originParts(orig); oOK && (oScheme != tScheme || oHost != tHost || oPort != tPort) {
				h["sec-fetch-site"] = "cross-site"
			}
		}
	}

	for k, v := range clientHeaders {
		h[strings.ToLower(k)] = v
	}
	if req.Referer != "" {
		if _, overridden := lookupFold(req.Headers, "referer"); !overridden {
			h["referer"] = req.Referer
		}
	}
	for k, v := range req.Headers {
		h[strings.ToLower(k)] = v
	}
	if req.ContentType != "" {
		if _, overridden := lookupFold(req.Headers, "content-type"); !overridden {
			h["content-type"] = req.ContentType
		}
	}
	return h
}

func lookupFold(m map[string]string, target string) (string, bool) {
	for k, v := range m {
		if strings.EqualFold(k, target) {
			return v, true
		}
	}
	return "", false
}

func originParts(rawURL string) (scheme, host, effectivePort, origin string, ok bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", "", "", "", false
	}
	scheme = strings.ToLower(u.Scheme)
	host = strings.ToLower(u.Hostname())
	port := u.Port()
	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	effectivePort = port
	if effectivePort == "" {
		switch scheme {
		case "https":
			effectivePort = "443"
		case "http":
			effectivePort = "80"
		}
	}

	formattedHost := host
	if strings.Contains(formattedHost, ":") {
		formattedHost = "[" + formattedHost + "]"
	}
	if port == "" || defaultPort {
		origin = scheme + "://" + formattedHost
	} else {
		origin = scheme + "://" + net.JoinHostPort(host, port)
	}
	return scheme, host, effectivePort, origin, true
}
