package unblock

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

// optionsRole classifies every Options field. "transport" fields are read only
// by resolvePolicy. A field missing here fails TestEveryOptionsFieldIsClassified,
// so whoever adds an option must decide where it is honored.
var optionsRole = map[string]string{
	"Profile":             "request",
	"Platform":            "request",
	"Headers":             "request",
	"MaxBody":             "response",
	"AllowedContentTypes": "response",
	"DisableCookies":      "client",

	"ProxyURL":           "transport",
	"Timeout":            "transport",
	"ForceHTTP1":         "transport",
	"ProtocolRacing":     "transport",
	"InsecureSkipVerify": "transport",
	"DisableRedirects":   "transport",
	"MaxRedirects":       "transport",
	"Dialer":             "transport",
}

func TestEveryOptionsFieldIsClassified(t *testing.T) {
	typ := reflect.TypeOf(Options{})
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if _, ok := optionsRole[name]; !ok {
			t.Errorf("Options.%s has no role in optionsRole (policy_test.go). "+
				"If it changes how connections are made, read it in resolvePolicy "+
				"(policy.go) and mark it \"transport\"; build and stdTransport then "+
				"honor it on every path.", name)
		}
	}
	for name := range optionsRole {
		if _, ok := typ.FieldByName(name); !ok {
			t.Errorf("optionsRole lists %q, which is not an Options field", name)
		}
	}
}

// TestTransportOptionsChangeThePolicy proves resolvePolicy reads every
// transport field: setting it alone must change the policy. This is the check
// that fails when a connection option is wired into one transport only.
func TestTransportOptionsChangeThePolicy(t *testing.T) {
	base, err := resolvePolicy(Options{}, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, role := range optionsRole {
		if role != "transport" {
			continue
		}
		var opts Options
		setNonZero(t, reflect.ValueOf(&opts).Elem().FieldByName(name), name)
		got, err := resolvePolicy(opts, false)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if reflect.DeepEqual(got, base) {
			t.Errorf("setting Options.%s does not change resolvePolicy; "+
				"the transports would ignore it", name)
		}
	}
}

func setNonZero(t *testing.T, v reflect.Value, name string) {
	t.Helper()
	switch v.Interface().(type) {
	case bool:
		v.SetBool(true)
	case string:
		v.SetString("http://127.0.0.1:8080")
	case int:
		v.SetInt(3)
	case time.Duration:
		v.SetInt(int64(5 * time.Second))
	case *net.Dialer:
		v.Set(reflect.ValueOf(&net.Dialer{}))
	default:
		t.Fatalf("Options.%s: setNonZero does not know type %s; add a case", name, v.Type())
	}
}

// TestHTTP3NeverWithProxyOrDialer pins the rule behind 2886910 and the Dialer
// work: QUIC must never run when a proxy (real IP would leak) or a Dialer
// (its Control hook would be bypassed) is set, on any path.
func TestHTTP3NeverWithProxyOrDialer(t *testing.T) {
	for _, racing := range []bool{false, true} {
		for _, proxy := range []bool{false, true} {
			for _, dialer := range []bool{false, true} {
				for _, forceH1 := range []bool{false, true} {
					opts := Options{ProtocolRacing: racing, ForceHTTP1: forceH1}
					if proxy {
						opts.ProxyURL = "http://127.0.0.1:8080"
					}
					if dialer {
						opts.Dialer = PublicDialer()
					}
					p, err := resolvePolicy(opts, false)
					if err != nil {
						t.Fatal(err)
					}
					want := racing && !proxy && !dialer && !forceH1
					if p.http3 != want {
						t.Errorf("racing=%t proxy=%t dialer=%t forceH1=%t: http3=%t, want %t",
							racing, proxy, dialer, forceH1, p.http3, want)
					}
					if (proxy || dialer || forceH1) && !p.disableH3 {
						t.Errorf("racing=%t proxy=%t dialer=%t forceH1=%t: HTTP/3 not disabled",
							racing, proxy, dialer, forceH1)
					}
					if (http3Blocked(opts) != "") != (proxy || dialer) {
						t.Errorf("proxy=%t dialer=%t: http3Blocked=%q", proxy, dialer, http3Blocked(opts))
					}
				}
			}
		}
	}
}

// TestStdTransportHonorsPolicy checks the net/http fallback applies the same
// connection settings as the tls-client path.
func TestStdTransportHonorsPolicy(t *testing.T) {
	d := PublicDialer()
	p, err := resolvePolicy(Options{ProxyURL: "http://127.0.0.1:8080", Dialer: d, InsecureSkipVerify: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	tr := stdTransport(p)
	if tr == nil {
		t.Fatal("expected a custom transport")
	}
	u, err := tr.Proxy(nil)
	if err != nil || u == nil || u.Host != "127.0.0.1:8080" {
		t.Errorf("proxy = %v, %v; want 127.0.0.1:8080", u, err)
	}
	if tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("InsecureSkipVerify not applied")
	}
}

func TestStdTransportUsesDialer(t *testing.T) {
	srv, hits := countingServer(t, func(http.ResponseWriter, *http.Request) {})
	d, seen := refusingDialer(portOf(t, srv))
	p, err := resolvePolicy(Options{Dialer: d}, false)
	if err != nil {
		t.Fatal(err)
	}
	tr := stdTransport(p)
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
		t.Error("want an error when the dialer refuses the address")
	}
	if len(seen()) == 0 || atomic.LoadInt32(hits) != 0 {
		t.Errorf("dialer saw %v, server saw %d request(s); want the dialer to stop the request", seen(), atomic.LoadInt32(hits))
	}
}

func TestStdTransportHonorsForceHTTP1(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	for _, insecure := range []bool{false, true} {
		for _, forceH1 := range []bool{false, true} {
			p, err := resolvePolicy(Options{ForceHTTP1: forceH1, InsecureSkipVerify: insecure}, false)
			if err != nil {
				t.Fatal(err)
			}
			tr := stdTransport(p)
			if !insecure {
				if tr.TLSClientConfig == nil {
					tr.TLSClientConfig = &tls.Config{}
				}
				tr.TLSClientConfig.RootCAs = roots
			}
			resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
			if err != nil {
				t.Fatalf("insecure=%t forceH1=%t: %v", insecure, forceH1, err)
			}
			_ = resp.Body.Close()
			tr.CloseIdleConnections()
			want := 2
			if forceH1 {
				want = 1
			}
			if resp.ProtoMajor != want {
				t.Errorf("insecure=%t forceH1=%t: negotiated %s, want HTTP/%d", insecure, forceH1, resp.Proto, want)
			}
		}
	}
}

type wrappedTransport struct{ http.RoundTripper }

func TestStdTransportWithWrappedDefaultTransport(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = wrappedTransport{old}
	defer func() { http.DefaultTransport = old }()

	srv, hits := countingServer(t, func(http.ResponseWriter, *http.Request) {})
	c := &Client{opts: Options{Timeout: 5 * time.Second, MaxBody: DefaultMaxBody}}
	if _, err := c.stdAttempt(t.Context(), http.MethodGet, srv.URL, nil, nil, 1); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt32(hits) != 1 {
		t.Errorf("server saw %d request(s), want 1", atomic.LoadInt32(hits))
	}
}

func TestStdTransportIgnoresDefaultTransportTLSHooks(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	old := http.DefaultTransport
	defer func() { http.DefaultTransport = old }()
	errHook := errors.New("DefaultTransport TLS hook used")

	for name, def := range map[string]*http.Transport{
		"DialTLSContext": {DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return nil, errHook }},
		"DialTLS":        {DialTLS: func(string, string) (net.Conn, error) { return nil, errHook }},
	} {
		http.DefaultTransport = def
		p, err := resolvePolicy(Options{InsecureSkipVerify: true}, false)
		if err != nil {
			t.Fatal(err)
		}
		tr := stdTransport(p)
		resp, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		_ = resp.Body.Close()
		tr.CloseIdleConnections()
	}
}

// TestStdTransportIgnoresEnvironmentProxy pins the egress rule: the proxy
// comes only from Options.ProxyURL, never from HTTPS_PROXY, whatever other
// options are set. tls-client never reads the environment either.
func TestStdTransportIgnoresEnvironmentProxy(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:9")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	for name, opts := range map[string]Options{
		"no options":    {},
		"dialer":        {Dialer: PublicDialer()},
		"insecure":      {InsecureSkipVerify: true},
		"max redirects": {MaxRedirects: 2},
	} {
		p, err := resolvePolicy(opts, false)
		if err != nil {
			t.Fatal(err)
		}
		if tr := stdTransport(p); tr.Proxy != nil {
			t.Errorf("%s: transport has a proxy func; HTTPS_PROXY must be ignored", name)
		}
	}
}

func TestCheckRedirect(t *testing.T) {
	p, _ := resolvePolicy(Options{MaxRedirects: 2}, false)
	if p.checkRedirect(2) != nil || p.checkRedirect(3) != ErrTooManyRedirects {
		t.Error("MaxRedirects=2 must allow 2 hops and stop the 3rd")
	}
	p, _ = resolvePolicy(Options{DisableRedirects: true, MaxRedirects: 2}, false)
	if p.redirects != redirectNone {
		t.Error("DisableRedirects must win over MaxRedirects")
	}
}
