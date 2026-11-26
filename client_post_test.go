package unblock

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Some JSON endpoints behind a WAF (YouTube continuation, GraphQL) need a POST
// body with the same fingerprint as the page fetch.
func TestPostSendsBodyAndType(t *testing.T) {
	type echo struct {
		Method      string `json:"method"`
		ContentType string `json:"content_type"`
		Body        string `json:"body"`
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(echo{
			Method:      r.Method,
			ContentType: r.Header.Get("Content-Type"),
			Body:        string(b),
		})
	}))
	defer srv.Close()

	c := New(Options{Profile: "chrome_133", Timeout: 10 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	resp, err := c.Post(ctx, srv.URL, "application/json", []byte(`{"x":1}`))
	if err != nil {
		t.Fatalf("Post: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	var got echo
	if err := json.Unmarshal(resp.Body, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.Method != http.MethodPost {
		t.Errorf("method = %q", got.Method)
	}
	if got.ContentType != "application/json" {
		t.Errorf("content-type = %q", got.ContentType)
	}
	if got.Body != `{"x":1}` {
		t.Errorf("body = %q", got.Body)
	}
}

// A GET must still send no body; the refactor must not turn every request into
// a POST with an empty payload.
func TestGetStillHasNoBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodGet {
			t.Errorf("method = %s", r.Method)
		}
		if len(b) != 0 {
			t.Errorf("GET carried %d bytes", len(b))
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	c := New(Options{Profile: "chrome_133", Timeout: 5 * time.Second})
	if _, err := c.Get(context.Background(), srv.URL); err != nil {
		t.Fatalf("Get: %v", err)
	}
}

func TestPostCORSWireHeadersAndDoRequestIsolation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"dest":    r.Header.Get("Sec-Fetch-Dest"),
			"mode":    r.Header.Get("Sec-Fetch-Mode"),
			"site":    r.Header.Get("Sec-Fetch-Site"),
			"user":    r.Header.Get("Sec-Fetch-User"),
			"upgrade": r.Header.Get("Upgrade-Insecure-Requests"),
			"origin":  r.Header.Get("Origin"),
			"referer": r.Header.Get("Referer"),
			"token":   r.Header.Get("Authorization"),
		})
	}))
	defer srv.Close()

	c := New(Options{Profile: "chrome_133", Timeout: 5 * time.Second})
	ctx := context.Background()

	postResp, err := c.DoRequest(ctx, Request{
		Method:      http.MethodPost,
		URL:         srv.URL + "/api",
		Referer:     srv.URL + "/page",
		Headers:     map[string]string{"Authorization": "Bearer secret"},
		ContentType: "application/json",
		Body:        []byte(`{"k":1}`),
	})
	if err != nil {
		t.Fatalf("DoRequest(POST): %v", err)
	}
	var gotPost map[string]string
	if err := json.Unmarshal(postResp.Body, &gotPost); err != nil {
		t.Fatalf("decode post: %v", err)
	}
	if gotPost["dest"] != "empty" || gotPost["mode"] != "cors" || gotPost["site"] != "same-origin" {
		t.Errorf("POST sec-fetch = %v", gotPost)
	}
	if gotPost["user"] != "" || gotPost["upgrade"] != "" {
		t.Errorf("POST leaked navigation headers: %v", gotPost)
	}
	if gotPost["origin"] != srv.URL || gotPost["referer"] != srv.URL+"/page" || gotPost["token"] != "Bearer secret" {
		t.Errorf("POST origin/referer/auth = %v", gotPost)
	}

	getResp, err := c.Get(ctx, srv.URL+"/page")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	var gotGet map[string]string
	if err := json.Unmarshal(getResp.Body, &gotGet); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if gotGet["dest"] != "document" || gotGet["mode"] != "navigate" || gotGet["token"] != "" {
		t.Errorf("subsequent GET should stay isolated in navigate mode, got %v", gotGet)
	}
}
