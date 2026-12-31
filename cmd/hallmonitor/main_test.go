package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor"
	"github.com/cabmorris/hallmonitor/internal/bridge"
	"github.com/cabmorris/hallmonitor/internal/jwk"
)

// TestMain empties the registry, because New fetches the keys of its agents.
func TestMain(m *testing.M) {
	bridge.Registry = []byte(`{"version":1,"agents":[]}`)
	bridge.RegistryURL = ""
	os.Exit(m.Run())
}

const testAgent = "https://agent.example/keys"

var discard = slog.New(slog.DiscardHandler)

type signer struct {
	private ed25519.PrivateKey
	jwks    []byte
	keyID   string
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwks := fmt.Appendf(nil, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"%s"}]}`, base64.RawURLEncoding.EncodeToString(pub))
	keys, err := jwk.ParseSet(jwks)
	if err != nil {
		t.Fatal(err)
	}
	return signer{private, jwks, keys[0].Thumbprint}
}

// sign covers components, given as identifier and value pairs, and the agent.
func (s signer) sign(h http.Header, components ...string) {
	var ids, base strings.Builder
	for i := 0; i < len(components); i += 2 {
		fmt.Fprintf(&ids, "%q ", components[i])
		fmt.Fprintf(&base, "%q: %s\n", components[i], components[i+1])
	}
	now := time.Now().Unix()
	params := fmt.Sprintf(`(%s"signature-agent";key="s");created=%d;expires=%d;keyid="%s";tag="web-bot-auth"`, ids.String(), now, now+300, s.keyID)
	fmt.Fprintf(&base, "\"signature-agent\";key=\"s\": %q\n\"@signature-params\": %s", testAgent, params)
	h.Set("Signature-Agent", `s="`+testAgent+`"`)
	h.Set("Signature-Input", "s="+params)
	h.Set("Signature", "s=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(s.private, []byte(base.String())))+":")
}

func newMonitor(t *testing.T, s signer) *hallmonitor.Monitor {
	t.Helper()
	monitor, err := hallmonitor.New(hallmonitor.WithAnyHostname(), hallmonitor.WithStaticKeys(testAgent, s.jwks))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { monitor.Close() })
	return monitor
}

// upstream records the last request it received.
type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	last *http.Request
	body string
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.last, u.body = r, string(body)
		u.mu.Unlock()
		w.Header().Set("X-Upstream", "yes")
		w.WriteHeader(http.StatusTeapot)
		io.WriteString(w, "from upstream")
	}))
	t.Cleanup(u.Close)
	return u
}

func proxyTo(t *testing.T, target string, s signer) *httptest.Server {
	t.Helper()
	u, err := url.Parse(target)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newProxy(newMonitor(t, s), u, newMetrics(), discard))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, r *http.Request) *http.Response {
	t.Helper()
	resp, err := http.DefaultTransport.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func newRequest(t *testing.T, method, target string, body io.Reader) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// want checks the eight result headers. An empty value must still be present.
// agent is the proven agent if status is verified, and otherwise the claimed one.
func want(t *testing.T, h http.Header, status, method, reason, agent, listed string) {
	t.Helper()
	claimed := ""
	if status != "verified" {
		agent, claimed = "", agent
	}
	for name, value := range map[string]string{
		"Hallmonitor-Status": status, "Hallmonitor-Method": method, "Hallmonitor-Reason": reason,
		"Hallmonitor-Agent-Id": agent, "Hallmonitor-Agent-Listed": listed,
		"Hallmonitor-Agent-Name": "", "Hallmonitor-Agent-Operator": "", "Hallmonitor-Claimed-Agent-Id": claimed,
	} {
		if got := h.Values(name); len(got) != 1 || got[0] != value {
			t.Errorf("%s: got %q, want %q", name, got, value)
		}
	}
}

// TestInboundHeadersAreStripped must never be removed. Without the stripping, a
// client could send its own Hallmonitor-Status and pass as a verified agent.
func TestInboundHeadersAreStripped(t *testing.T) {
	up, s := newUpstream(t), newSigner(t)
	srv := proxyTo(t, up.URL, s)
	forge := func(names ...string) *http.Request {
		r := newRequest(t, "GET", srv.URL, nil)
		for _, n := range names {
			r.Header[n] = []string{"forged"}
		}
		return r
	}
	for name, r := range map[string]*http.Request{
		"canonical": forge("Hallmonitor-Status", "Hallmonitor-Method", "Hallmonitor-Reason", "Hallmonitor-Agent-Id",
			"Hallmonitor-Agent-Name", "Hallmonitor-Agent-Operator", "Hallmonitor-Agent-Listed", "Hallmonitor-Claimed-Agent-Id"),
		"other case":        forge("hallmonitor-status", "HALLMONITOR-AGENT-ID"),
		"underscores":       forge("Hallmonitor_Status", "hallmonitor_agent_id", "Hallmonitor-Agent_Name"),
		"undefined name":    forge("Hallmonitor-Future"),
		"nothing after it":  forge("Hallmonitor-"),
		"named hop-by-hop":  func() *http.Request { r := forge(); r.Header.Set("Connection", "Hallmonitor-Status"); return r }(),
		"repeated per name": func() *http.Request { r := forge(); r.Header["Hallmonitor-Status"] = []string{"a", "b"}; return r }(),
	} {
		do(t, r)
		t.Run(name, func(t *testing.T) {
			want(t, up.last.Header, "unknown", "", "", "", "")
			for n, v := range up.last.Header {
				if strings.Contains(strings.ToLower(n), "hallmonitor") && !strings.HasPrefix(n, "Hallmonitor-") || strings.Contains(strings.Join(v, ""), "forged") {
					t.Errorf("a forged header got through: %s: %q", n, v)
				}
			}
			if _, ok := up.last.Header["Hallmonitor-Future"]; ok {
				t.Error("an undefined Hallmonitor header got through")
			}
		})
	}
	// Headers that only look similar are the client's business.
	do(t, forge("X-Hallmonitor-Status", "Hallmonitors"))
	if up.last.Header.Get("X-Hallmonitor-Status") != "forged" || up.last.Header.Get("Hallmonitors") != "forged" {
		t.Error("an unrelated header was removed")
	}
}

func TestProxyAnnotatesAndPassesThrough(t *testing.T) {
	up, s := newUpstream(t), newSigner(t)
	srv := proxyTo(t, up.URL, s)
	send := func(change func(*http.Request)) {
		t.Helper()
		r := newRequest(t, "POST", srv.URL+"/a%2Fb/c?x=1;y=%zz&z", strings.NewReader("body"))
		r.Host = "site.example"
		r.Header.Set("Content-Type", "text/plain")
		change(r)
		resp := do(t, r)
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusTeapot || string(body) != "from upstream" || resp.Header.Get("X-Upstream") != "yes" {
			t.Errorf("response changed: %d %q", resp.StatusCode, body)
		}
		if resp.Header.Get("Hallmonitor-Status") != "" {
			t.Error("the result was sent to the client")
		}
		if up.last.RequestURI != "/a%2Fb/c?x=1;y=%zz&z" || up.last.Host != "site.example" || up.last.Method != "POST" || up.body != "body" {
			t.Errorf("request changed: %s %s %s %q", up.last.Method, up.last.Host, up.last.RequestURI, up.body)
		}
	}
	covered := []string{"@authority", "site.example", "@path", "/a%2Fb/c", "@query", "?x=1;y=%zz&z", "content-length", "4"}

	send(func(*http.Request) {})
	want(t, up.last.Header, "unknown", "", "", "", "")

	send(func(r *http.Request) { s.sign(r.Header, covered...) })
	want(t, up.last.Header, "verified", "web-bot-auth", "", testAgent, "false")
	if up.last.Header.Get("Signature") == "" {
		t.Error("the signature was removed")
	}

	send(func(r *http.Request) { s.sign(r.Header, "@authority", "other.example") })
	want(t, up.last.Header, "unverified", "web-bot-auth", "bad_signature", testAgent, "")

	send(func(r *http.Request) { s.sign(r.Header, covered...); r.Header.Set("Signature", "junk(") })
	want(t, up.last.Header, "unverified", "web-bot-auth", "malformed", "", "")
}

func TestForwardedHeaders(t *testing.T) {
	up := newUpstream(t)
	srv := proxyTo(t, up.URL, newSigner(t))
	r := newRequest(t, "GET", srv.URL, nil)
	r.Host = "site.example"
	do(t, r)
	if h := up.last.Header; h.Get("X-Forwarded-For") != "127.0.0.1" || h.Get("X-Forwarded-Host") != "site.example" || h.Get("X-Forwarded-Proto") != "http" {
		t.Errorf("got %v", h)
	}
	for k, v := range map[string]string{"X-Forwarded-For": "1.1.1.1", "X-Forwarded-Host": "public.example", "X-Forwarded-Proto": "https", "Forwarded": "for=1.1.1.1"} {
		r.Header.Set(k, v)
	}
	do(t, r)
	if h := up.last.Header; h.Get("X-Forwarded-For") != "1.1.1.1, 127.0.0.1" || h.Get("X-Forwarded-Host") != "public.example" ||
		h.Get("X-Forwarded-Proto") != "https" || h.Get("Forwarded") != "for=1.1.1.1" {
		t.Errorf("behind a proxy: got %v", h)
	}
}

func TestUpstreamPathAndFailure(t *testing.T) {
	up, s := newUpstream(t), newSigner(t)
	do(t, newRequest(t, "GET", proxyTo(t, up.URL+"/base", s).URL+"/x", nil))
	if up.last.RequestURI != "/base/x" {
		t.Errorf("got %s", up.last.RequestURI)
	}
	down := httptest.NewServer(nil)
	down.Close()
	if resp := do(t, newRequest(t, "GET", proxyTo(t, down.URL, s).URL, nil)); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("upstream down: got %d", resp.StatusCode)
	}
}

func TestStreamingIsNotDelayed(t *testing.T) {
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		<-release
	}))
	defer up.Close()
	defer close(release)
	resp := do(t, newRequest(t, "GET", proxyTo(t, up.URL, newSigner(t)).URL, nil))
	line := make(chan string, 1)
	go func() { s, _ := bufio.NewReader(resp.Body).ReadString('\n'); line <- s }()
	select {
	case got := <-line:
		if got != "first\n" {
			t.Errorf("got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Error("the first chunk was held back")
	}
}

func check(t *testing.T, s signer, original func(*http.Request) (*http.Request, bool), log *slog.Logger, r *http.Request) http.Header {
	t.Helper()
	c := &checker{monitor: newMonitor(t, s), metrics: newMetrics(), log: log, original: original}
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Errorf("got status %d; a check must always be 200", w.Code)
	}
	return w.Header()
}

func TestNginxMode(t *testing.T) {
	s := newSigner(t)
	sub := func() *http.Request {
		r := httptest.NewRequest("GET", "/check", nil)
		r.Host = "hallmonitor:8080"
		s.sign(r.Header, "@method", "POST", "@target-uri", "https://site.example/a%2Fb?q=1", "content-length", "4")
		for k, v := range map[string]string{
			"X-Original-Method": "POST", "X-Original-Host": "site.example", "X-Original-URI": "/a%2Fb?q=1",
			"X-Original-Proto": "https", "X-Original-Content-Length": "4",
			"Hallmonitor-Status": "forged",
		} {
			r.Header.Set(k, v)
		}
		return r
	}
	want(t, check(t, s, fromNginx, discard, sub()), "verified", "web-bot-auth", "", testAgent, "false")

	r := sub()
	r.Header.Set("X-Original-URI", "/other")
	want(t, check(t, s, fromNginx, discard, r), "unverified", "web-bot-auth", "bad_signature", testAgent, "")

	r = sub()
	r.Header.Del("X-Original-Host")
	var buf bytes.Buffer
	want(t, check(t, s, fromNginx, slog.New(slog.NewTextHandler(&buf, nil)), r), "unverified", "web-bot-auth", "bad_signature", testAgent, "")
	if !strings.Contains(buf.String(), "check its configuration") {
		t.Errorf("a bad configuration was not logged: %q", buf.String())
	}
	want(t, check(t, s, fromNginx, discard, httptest.NewRequest("GET", "/check", nil)), "unknown", "", "", "", "")
}

func TestEnvoyMode(t *testing.T) {
	s := newSigner(t)
	r := httptest.NewRequest("POST", "/a%2Fb?q=1", nil)
	r.Host = "site.example"
	s.sign(r.Header, "@method", "POST", "@target-uri", "https://site.example/a%2Fb?q=1", "content-length", "4")
	r.Header.Set("Content-Length", "0")
	r.Header.Set("X-Original-Content-Length", "4")
	r.Header.Set("X-Forwarded-Proto", "https")
	want(t, check(t, s, fromEnvoy, discard, r), "verified", "web-bot-auth", "", testAgent, "false")
	r.Host = "other.example"
	want(t, check(t, s, fromEnvoy, discard, r), "unverified", "web-bot-auth", "bad_signature", testAgent, "")
}

// In proxy mode a client can send the X-Original-* headers, so they must have
// no effect.
func TestProxyIgnoresOriginalHeaders(t *testing.T) {
	up, s := newUpstream(t), newSigner(t)
	r := newRequest(t, "GET", proxyTo(t, up.URL, s).URL, nil)
	r.Host = "attacker.example"
	s.sign(r.Header, "@authority", "site.example")
	r.Header.Set("X-Original-Host", "site.example")
	do(t, r)
	want(t, up.last.Header, "unverified", "web-bot-auth", "bad_signature", testAgent, "")
}

const addressList = "https://127.0.0.1/list" // cannot be fetched

// newNamedMonitor knows NamedBot, whose operator publishes 8.8.8.0/24. The proxy
// that tests connect from is trusted.
func newNamedMonitor(t *testing.T) *hallmonitor.Monitor {
	t.Helper()
	old := bridge.Registry
	defer func() { bridge.Registry = old }()
	bridge.Registry = []byte(`{"version":1,"agents":[],"named_agents":[{"id":"127.0.0.1/NamedBot","name":"Named Bot","operator":"Example","user_agent":"NamedBot","addresses":"` + addressList + `"}]}`)
	s, err := parse([]string{"-mode", "envoy", "-hostnames", "*", "-registry-updates=false", "-published-addresses", "-trusted-proxies", "10.0.0.0/8, 127.0.0.1"}, env(nil), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	m, err := hallmonitor.New(s.options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if err := bridge.SetAddresses(m, addressList, []byte(`{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`)); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestPublishedAddresses(t *testing.T) {
	m := newNamedMonitor(t)
	up := newUpstream(t)
	target, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httptest.NewServer(newProxy(m, target, newMetrics(), discard))
	defer proxy.Close()

	// send passes a request through each mode. client is the address that the
	// proxy in front reports, and forged is what the client put there itself.
	send := map[string]func(client, forged string) http.Header{
		"proxy": func(client, forged string) http.Header {
			r := newRequest(t, "GET", proxy.URL, nil)
			r.Header.Set("User-Agent", "NamedBot/1.0")
			r.Header.Set("X-Original-Addr", forged)
			r.Header.Set("X-Forwarded-For", forged+", "+client)
			do(t, r)
			return up.last.Header
		},
		"nginx": func(client, forged string) http.Header {
			r := httptest.NewRequest("GET", "/check", nil)
			r.RemoteAddr = "10.0.0.1:1"
			for k, v := range map[string]string{"User-Agent": "NamedBot/1.0", "X-Forwarded-For": forged, "X-Original-Addr": client,
				"X-Original-Method": "GET", "X-Original-Host": "site.example", "X-Original-Uri": "/"} {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			(&checker{monitor: m, metrics: newMetrics(), log: discard, original: fromNginx}).ServeHTTP(w, r)
			return w.Header()
		},
		"envoy": func(client, forged string) http.Header {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = "10.0.0.1:1"
			r.Header.Set("User-Agent", "NamedBot/1.0")
			r.Header.Set("X-Original-Addr", forged)
			r.Header.Set("X-Forwarded-For", forged+", "+client)
			w := httptest.NewRecorder()
			(&checker{monitor: m, metrics: newMetrics(), log: discard, original: fromEnvoy}).ServeHTTP(w, r)
			return w.Header()
		},
	}
	for mode, f := range send {
		t.Run(mode, func(t *testing.T) {
			h := f("8.8.8.8", "1.1.1.1").Clone()
			if h.Get("Hallmonitor-Agent-Name") != "Named Bot" || h.Get("Hallmonitor-Agent-Operator") != "Example" {
				t.Errorf("got %v", h)
			}
			h.Set("Hallmonitor-Agent-Name", "")
			h.Set("Hallmonitor-Agent-Operator", "")
			want(t, h, "verified", "published-ip", "", "127.0.0.1/NamedBot", "true")
			want(t, f("1.1.1.1", "8.8.8.8"), "unverified", "user-agent", "address_not_listed", "127.0.0.1/NamedBot", "")
			want(t, f("", "8.8.8.8"), "unverified", "user-agent", "address_unknown", "127.0.0.1/NamedBot", "")
		})
	}
}

func env(vars map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := vars[k]; return v, ok }
}

func TestParse(t *testing.T) {
	keys := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(keys, newSigner(t).jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := parse([]string{"-listen", ":1", "-hostnames", "a.example, b.example"}, env(map[string]string{
		"HALLMONITOR_UPSTREAM": "http://up.example", "HALLMONITOR_LISTEN": ":2", "HALLMONITOR_LOG_LEVEL": "debug",
		"HALLMONITOR_ADMIN_LISTEN": "", "HALLMONITOR_STATIC_KEYS": testAgent + "?v=1=" + keys,
	}), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if s.listen != ":1" || s.adminListen != ":9090" || s.upstream.Host != "up.example" || s.logLevel != slog.LevelDebug {
		t.Errorf("got %+v", s)
	}
	monitor, err := hallmonitor.New(s.options...)
	if err != nil {
		t.Fatal(err)
	}
	monitor.Close()
	if _, err := parse([]string{"-mode", "nginx"}, env(nil), io.Discard); err == nil || !strings.Contains(err.Error(), "-hostnames is required") {
		t.Errorf("no hostnames: got %v", err)
	}
	if s, err = parse([]string{"-mode", "nginx", "-hostnames", "*"}, env(nil), io.Discard); err != nil {
		t.Fatal(err)
	}
	if monitor, err = hallmonitor.New(s.options...); err != nil {
		t.Fatal(err)
	}
	monitor.Close()

	for name, tt := range map[string]struct {
		args []string
		env  map[string]string
	}{
		"no upstream":            {},
		"bad upstream":           {args: []string{"-upstream", "up.example"}},
		"unknown mode":           {args: []string{"-mode", "apache"}},
		"upstream in nginx mode": {args: []string{"-mode", "nginx", "-upstream", "http://a"}},
		"trust in envoy mode":    {args: []string{"-mode", "envoy", "-trust-forwarded-host"}},
		"proxy without a list":   {args: []string{"-mode", "nginx", "-published-addresses", "maybe"}},
		"argument":               {args: []string{"-mode", "nginx", "extra"}},
		"unknown flag":           {args: []string{"-nope"}},
		"bad variable":           {args: []string{"-mode", "nginx"}, env: map[string]string{"HALLMONITOR_MAX_VALIDITY": "soon"}},
		"static keys":            {args: []string{"-mode", "nginx", "-static-keys", "https://a.example"}},
		"missing key file":       {args: []string{"-mode", "nginx", "-static-keys", "https://a.example=/no/such/file"}},
	} {
		// Hostnames are set, so that each case fails for its own reason.
		args := append([]string{"-hostnames", "*"}, tt.args...)
		if _, err := parse(args, env(tt.env), io.Discard); err == nil || strings.Contains(err.Error(), "hostnames") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestRun(t *testing.T) {
	up := newUpstream(t)
	listen, admin := freeAddress(t), freeAddress(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, []string{"-hostnames", "*", "-upstream", up.URL, "-listen", listen, "-admin-listen", admin}, env(nil), io.Discard)
	}()
	get := func(url string) (int, string) {
		resp, err := http.Get(url)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if code, _ := get("http://" + admin + "/readyz"); code == 200 {
			break
		}
	}
	for path, status := range map[string]int{"/healthz": 200, "/readyz": 200, "/other": 404} {
		if code, _ := get("http://" + admin + path); code != status {
			t.Errorf("%s: got %d, want %d", path, code, status)
		}
	}
	// The upstream keeps its own /healthz.
	if code, _ := get("http://" + listen + "/healthz"); code != http.StatusTeapot {
		t.Errorf("proxied /healthz: got %d", code)
	}
	_, body := get("http://" + admin + "/metrics")
	for _, line := range []string{
		`hallmonitor_requests_total{status="unknown",reason=""} 1`,
		`hallmonitor_identify_duration_seconds_bucket{le="+Inf"} 1`,
		`hallmonitor_identify_duration_seconds_count 1`,
		`hallmonitor_upstream_errors_total 0`,
	} {
		if !strings.Contains(body, line+"\n") {
			t.Errorf("metrics lack %s:\n%s", line, body)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("run did not stop")
	}
	if err := run(context.Background(), []string{"-hostnames", "*", "-mode", "nginx", "-listen", "bad address"}, env(nil), io.Discard); err == nil {
		t.Error("no error for a bad address")
	}
}

func TestNotReady(t *testing.T) {
	w := httptest.NewRecorder()
	adminHandler(make(chan struct{}), newMetrics()).ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("got %d", w.Code)
	}
}
