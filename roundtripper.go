package unblock

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
)

var (
	_ http.RoundTripper = (*Client)(nil)
	_ http.RoundTripper = (*Ladder)(nil)
)

// RoundTrip implements net/http.RoundTripper so *Client can plug directly into
// &http.Client{Transport: c} or any RoundTripper middleware chain. Callers that
// want http.Client to manage redirects and cookies itself should configure
// Options.DisableRedirects: true and Options.DisableCookies: true.
func (c *Client) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(req, c.DoRequest)
}

// RoundTrip implements net/http.RoundTripper so *Ladder can plug directly into
// &http.Client{Transport: l} or any RoundTripper middleware chain. Callers that
// want http.Client to manage redirects and cookies itself should configure
// Options.DisableRedirects: true and Options.DisableCookies: true.
func (l *Ladder) RoundTrip(req *http.Request) (*http.Response, error) {
	return roundTrip(req, l.DoRequest)
}

func roundTrip(req *http.Request, do func(context.Context, Request) (*Response, error)) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("unblock: nil request")
	}
	if req.Body != nil {
		defer req.Body.Close()
	}
	if req.URL == nil {
		return nil, errors.New("unblock: nil request URL")
	}

	uReq := Request{
		Method: req.Method,
		URL:    req.URL.String(),
	}
	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if len(body) > 0 {
			uReq.Body = body
		}
	}

	if len(req.Header) > 0 {
		hdrs := make(map[string]string, len(req.Header))
		for k, vals := range req.Header {
			if len(vals) == 0 {
				continue
			}
			sep := ", "
			if strings.EqualFold(k, "cookie") {
				sep = "; "
			}
			joined := strings.Join(vals, sep)
			switch {
			case strings.EqualFold(k, "referer"):
				uReq.Referer = joined
			case strings.EqualFold(k, "content-type"):
				uReq.ContentType = joined
			default:
				hdrs[k] = joined
			}
		}
		if len(hdrs) > 0 {
			uReq.Headers = hdrs
		}
	}

	resp, err := do(req.Context(), uReq)
	if err != nil {
		return nil, err
	}
	return toHTTPResponse(req, resp), nil
}

func toHTTPResponse(req *http.Request, resp *Response) *http.Response {
	proto := resp.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	major, minor, ok := http.ParseHTTPVersion(proto)
	if !ok {
		major, minor = 1, 1
	}

	status := strconv.Itoa(resp.StatusCode)
	if text := http.StatusText(resp.StatusCode); text != "" {
		status += " " + text
	}

	hdr := http.Header{}
	if resp.Header != nil {
		hdr = resp.Header.Clone()
	}

	outReq := req
	if resp.FinalURL != "" && resp.FinalURL != req.URL.String() {
		if finalU, err := neturl.Parse(resp.FinalURL); err == nil {
			cloned := req.Clone(req.Context())
			cloned.URL = finalU
			outReq = cloned
		}
	}

	contentLength := int64(len(resp.Body))
	if resp.Truncated {
		contentLength = -1
	}

	return &http.Response{
		Status:        status,
		StatusCode:    resp.StatusCode,
		Proto:         proto,
		ProtoMajor:    major,
		ProtoMinor:    minor,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(resp.Body)),
		ContentLength: contentLength,
		Request:       outReq,
	}
}
