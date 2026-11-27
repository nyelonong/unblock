package cdp

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func findChromeBinary() string {
	if env := os.Getenv("UNBLOCK_CHROME_BIN"); env != "" {
		return env
	}
	candidates := []string{
		"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
		"google-chrome",
		"chromium",
		"chromium-browser",
	}
	for _, c := range candidates {
		if strings.Contains(c, "/") {
			if _, err := os.Stat(c); err == nil {
				return c
			}
			continue
		}
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestLiveChrome(t *testing.T) {
	if os.Getenv("UNBLOCK_CDP_LIVE") != "1" {
		t.Skip("set UNBLOCK_CDP_LIVE=1 to run against local Chrome")
	}
	bin := findChromeBinary()
	if bin == "" {
		t.Skip("no local Chrome/Chromium binary found")
	}

	port := freeTCPPort(t)
	userData := t.TempDir()
	cmd := exec.Command(bin,
		"--headless=new",
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--user-data-dir="+userData,
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-gpu",
		"about:blank",
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start chrome (%s): %v", bin, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})

	debugURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	deadline := time.Now().Add(10 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := Discover(ctx, debugURL)
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("chrome CDP did not become ready at %s: %v", debugURL, err)
		}
		time.Sleep(100 * time.Millisecond)
	}

	var imgHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/page":
			http.SetCookie(w, &http.Cookie{
				Name:     "live_clearance",
				Value:    "ok-42",
				Path:     "/",
				HttpOnly: true,
			})
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><body>
<div id="root">initial</div>
<img src="/asset.png">
<script>
document.getElementById("root").innerHTML = '<div id="hydrated">from-js</div>';
fetch('/api/items').then(r => r.text());
</script>
</body></html>`))
		case "/api/items":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[{"name":"Keyboard"}]}`))
		case "/asset.png":
			imgHits.Add(1)
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write([]byte("png"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tr := New(Options{
		DebugURL:       debugURL,
		Timeout:        15 * time.Second,
		BlockResources: DefaultBlockedResources(),
		WaitAfterLoad:  300 * time.Millisecond,
		IsolateContext: true,
	})
	defer tr.Close()

	hc := &http.Client{Transport: tr}

	// 1) DOM render mode + asset blocking.
	domResp, err := hc.Get(srv.URL + "/page")
	if err != nil {
		t.Fatalf("DOM Get: %v", err)
	}
	domBody, _ := io.ReadAll(domResp.Body)
	domResp.Body.Close()
	if !strings.Contains(string(domBody), "from-js") {
		t.Fatalf("rendered DOM missing JS output: %s", domBody)
	}
	if hits := imgHits.Load(); hits != 0 {
		t.Fatalf("blocked asset /asset.png was requested %d time(s), want 0", hits)
	}

	// 2) XHR intercept mode.
	xhrCtx := WithConfig(context.Background(), RequestConfig{
		InterceptURLContains: "/api/items",
	})
	xhrReq, _ := http.NewRequestWithContext(xhrCtx, http.MethodGet, srv.URL+"/page", nil)
	xhrResp, err := hc.Do(xhrReq)
	if err != nil {
		t.Fatalf("XHR intercept Do: %v", err)
	}
	xhrBody, _ := io.ReadAll(xhrResp.Body)
	xhrResp.Body.Close()
	if string(xhrBody) != `{"items":[{"name":"Keyboard"}]}` {
		t.Fatalf("XHR body = %q", xhrBody)
	}
	if !strings.Contains(xhrResp.Header.Get("Content-Type"), "application/json") {
		t.Errorf("XHR Content-Type = %q", xhrResp.Header.Get("Content-Type"))
	}

	// 3) Harvest HttpOnly cookie + real Chrome UserAgent.
	hr, err := tr.Harvest(context.Background(), srv.URL+"/page")
	if err != nil {
		t.Fatalf("Harvest: %v", err)
	}
	if !strings.Contains(hr.UserAgent, "Chrome/") {
		t.Errorf("Harvest UserAgent = %q, want Chrome UA", hr.UserAgent)
	}
	var foundCookie bool
	for _, ck := range hr.Cookies {
		if ck.Name == "live_clearance" && ck.Value == "ok-42" && ck.HttpOnly {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("Harvest cookies = %+v, want HttpOnly live_clearance=ok-42", hr.Cookies)
	}
}
