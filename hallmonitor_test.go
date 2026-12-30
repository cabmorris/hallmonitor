package hallmonitor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/bridge"
	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/verify"
	"github.com/cabmorris/hallmonitor/internal/yearbook"
)

// TestMain empties the registry, because New fetches the keys of its agents.
func TestMain(m *testing.M) {
	bridge.Registry = []byte(`{"version":1,"agents":[]}`)
	bridge.RegistryURL = ""
	os.Exit(m.Run())
}

// setRegistry lists one agent at a private address, which cannot be fetched.
func setRegistry(t *testing.T) (id string) {
	id = "https://127.0.0.1" + canon.WellKnownPath
	old := bridge.Registry
	bridge.Registry = fmt.Appendf(nil, `{"version":1,"agents":[{"url":%q,"name":"Bot","operator":"Example","source":"probe",
		"evidence":%q,"first_seen":"2026-12-01","last_fetch":"2026-12-01","keys":[],"history":[]}]}`, id, id)
	t.Cleanup(func() { bridge.Registry = old })
	return id
}

func TestRegistry(t *testing.T) {
	id := setRegistry(t)
	want := Agent{ID: id, Name: "Bot", Operator: "Example", Listed: true}
	s := newSigner(t)
	r := request("site.example")
	s.sign(r, "https://127.0.0.1", "site.example") // means the well-known directory

	i := newMonitor(t, WithRegistryOnly(), WithStaticKeys("https://127.0.0.1", s.jwks))
	if got := i.Identify(r); got.Status != Verified || *got.Agent != want {
		t.Errorf("verified: got %+v, %+v", got, got.Agent)
	}
	// A claim names a listed agent too.
	i = newMonitor(t)
	got := i.Identify(r)
	if got.Status != Unverified || got.Reason != "key_unavailable" || got.Agent != nil || *got.Claimed != want {
		t.Errorf("unverified: got %+v, %+v", got, got.Claimed)
	}
	got.Claimed.Name = "changed"
	if again := i.Identify(r); again.Claimed.Name != "Bot" {
		t.Error("a caller changed the registry")
	}
	select {
	case <-bridge.Ready(i):
	case <-time.After(5 * time.Second):
		t.Error("never ready")
	}

	bridge.Registry = []byte("junk")
	if _, err := New(WithAnyHostname()); err == nil || !strings.Contains(err.Error(), "yearbook") {
		t.Errorf("a bad registry: got %v", err)
	}
}

func TestRegistryUpdates(t *testing.T) {
	id := setRegistry(t)
	s := newSigner(t)
	i := newMonitor(t, WithStaticKeys(testAgent, s.jwks))
	r := request("site.example")
	s.sign(r, testAgent, "site.example")
	if got := i.Identify(r); got.Status != Verified || got.Agent.Listed {
		t.Fatalf("before: got %+v", got.Agent)
	}

	// Only the new agent is listed, and an agent with static keys is not fetched.
	pinned, err := i.acceptRegistry([]byte(`{"version":1,"agents":[{"url":"` + testAgent + `","name":"New","operator":"Example"}]}`))
	if err != nil || len(pinned) != 0 {
		t.Fatalf("got %v, %v", pinned, err)
	}
	if got := i.Identify(r); got.Status != Verified || *got.Agent != (Agent{testAgent, "New", "Example", true}) {
		t.Errorf("after: got %+v", got.Agent)
	}
	if a := i.agent(id); a.Listed {
		t.Error("a removed agent is still listed")
	}

	// A list cannot make a forged request verify, whatever it says.
	forged := request("site.example")
	newSigner(t).sign(forged, testAgent, "site.example")
	if got := i.Identify(forged); got.Status != Unverified || got.Agent != nil {
		t.Errorf("forged: got %+v", got)
	}

	for name, data := range map[string]string{
		"junk": "<html>", "empty": `{"version":1,"agents":[]}`, "none usable": `{"version":1,"agents":[{"url":"http://a"}]}`,
	} {
		if _, err := i.acceptRegistry([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if got := i.Identify(r); got.Agent.Name != "New" {
		t.Errorf("a bad list replaced a good one: %+v", got.Agent)
	}
}

// Requests are identified while the registry is replaced.
func TestRegistryUpdateIsConcurrent(t *testing.T) {
	s := newSigner(t)
	i := newMonitor(t, WithStaticKeys(testAgent, s.jwks))
	r := request("site.example")
	s.sign(r, testAgent, "site.example")
	done := make(chan struct{})
	go func() {
		defer close(done)
		for n := range 200 {
			i.acceptRegistry(fmt.Appendf(nil, `{"version":1,"agents":[{"url":%q,"name":"N%d","operator":"O"}]}`, testAgent, n))
		}
	}()
	for {
		if got := i.Identify(r); got.Status != Verified {
			t.Fatalf("got %+v", got)
		}
		select {
		case <-done:
			return
		default:
		}
	}
}

// An unreachable address is enough to see whether New tries to download.
func TestWithoutRegistryUpdates(t *testing.T) {
	old := bridge.RegistryURL
	bridge.RegistryURL = "https://127.0.0.1/agents.json"
	defer func() { bridge.RegistryURL = old }()
	for name, tt := range map[string]struct {
		opts []Option
		want bool
	}{"default": {nil, true}, "off": {[]Option{WithoutRegistryUpdates()}, false}} {
		log := &lockedBuffer{}
		i := newMonitor(t, append(tt.opts, WithLogger(slog.New(slog.NewTextHandler(log, nil))))...)
		tried := func() bool { return strings.Contains(log.String(), "registry not updated") }
		for deadline := time.Now().Add(5 * time.Second); tt.want && !tried() && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		if !tt.want {
			time.Sleep(50 * time.Millisecond)
		}
		i.Close()
		if tried() != tt.want {
			t.Errorf("%s: download tried: %v", name, !tt.want)
		}
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestShippedRegistryLoads(t *testing.T) {
	old := bridge.Registry
	defer func() { bridge.Registry = old }()
	bridge.Registry = registryFile
	i, err := New(WithRegistryOnly(), WithAnyHostname())
	if err != nil {
		t.Fatal(err)
	}
	i.Close() // at once, which stops the fetches
	// The docs say that a listed agent's url is its ID.
	known, err := yearbook.Parse(registryFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range known.Agents {
		if (*i.registry.Load())[a.URL].ID != a.URL {
			t.Errorf("%s: the ID is not the url in agents.json", a.URL)
		}
	}
	if a := (*i.registry.Load())["https://chatgpt.com"+canon.WellKnownPath]; !a.Listed || a.Operator != "OpenAI" {
		t.Errorf("got %+v", a)
	}
}

const testAgent = "https://agent.example/keys"

type signer struct {
	private ed25519.PrivateKey
	jwks    []byte
	keyID   string
}

func newSigner(t testing.TB) signer {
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

// sign writes the signature base by hand, so these tests do not rely on the
// library's own.
func (s signer) sign(r *http.Request, agent, authority string) {
	now := time.Now().Unix()
	params := fmt.Sprintf(`("@authority" "signature-agent";key="sig1");created=%d;expires=%d;keyid="%s";tag="web-bot-auth"`, now, now+300, s.keyID)
	base := fmt.Sprintf("\"@authority\": %s\n\"signature-agent\";key=\"sig1\": \"%s\"\n\"@signature-params\": %s", authority, agent, params)
	r.Header.Set("Signature-Agent", `sig1="`+agent+`"`)
	r.Header.Set("Signature-Input", "sig1="+params)
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(s.private, []byte(base)))+":")
}

// newMonitor accepts any hostname unless opts say otherwise.
func newMonitor(t testing.TB, opts ...Option) *Monitor {
	t.Helper()
	c := config{static: verify.StaticKeys{}}
	for _, o := range opts {
		o(&c)
	}
	if !c.hostnamesGiven {
		opts = append(opts, WithAnyHostname())
	}
	i, err := New(opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { i.Close() })
	return i
}

func request(host string) *http.Request {
	r := httptest.NewRequest("GET", "/page", nil)
	r.Host = host
	return r
}

func TestIdentify(t *testing.T) {
	s := newSigner(t)
	i := newMonitor(t, WithStaticKeys(testAgent, s.jwks))

	if r := i.Identify(request("site.example")); r != (Result{}) || r.Status != Unsigned {
		t.Errorf("unsigned: got %+v", r)
	}

	r := request("Site.example")
	s.sign(r, testAgent, "site.example")
	got := i.Identify(r)
	if got.Status != Verified || got.Method != "web-bot-auth" || got.Reason != "" || got.Claimed != nil || got.Agent == nil || *got.Agent != (Agent{ID: testAgent}) {
		t.Errorf("verified: got %+v, %+v", got, got.Agent)
	}

	r.Host = "other.example"
	got = i.Identify(r)
	if got.Status != Unverified || got.Method != "web-bot-auth" || got.Reason != "bad_signature" || got.Agent != nil || got.Claimed == nil || got.Claimed.ID != testAgent {
		t.Errorf("unverified: got %+v, %+v", got, got.Claimed)
	}

	r.Header.Del("Signature-Agent")
	if got = i.Identify(r); got.Status != Unverified || got.Reason != "malformed" || got.Agent != nil || got.Claimed != nil {
		t.Errorf("no agent: got %+v", got)
	}

	r = request("site.example:443")
	r.TLS = &tls.ConnectionState{}
	s.sign(r, testAgent, "site.example")
	if got = i.Identify(r); got.Status != Verified {
		t.Errorf("over TLS: got %+v", got)
	}

	r = request("site.example")
	r.Header.Set("Signature-Input", `x=();tag="other"`)
	r.Header.Set("Signature", "x=:aGk=:")
	if got = i.Identify(r); got != (Result{}) {
		t.Errorf("another protocol's signature: got %+v", got)
	}
}

func TestHostOptions(t *testing.T) {
	s := newSigner(t)
	static := WithStaticKeys(testAgent, s.jwks)
	for _, tt := range []struct {
		name      string
		opts      []Option
		forwarded []string
		reason    string // "" means verified
	}{
		{"listed", []Option{WithHostnames("other.example", "Inner.example")}, nil, ""},
		{"not listed", []Option{WithHostnames("other.example")}, nil, "authority_mismatch"},
		{"forwarded host is ignored", nil, []string{"public.example"}, ""},
		{"forwarded host", []Option{WithTrustForwardedHost()}, []string{"public.example"}, "bad_signature"},
		{"last forwarded host", []Option{WithTrustForwardedHost()}, []string{"public.example", "a.example, inner.example"}, ""},
		{"empty forwarded host", []Option{WithTrustForwardedHost()}, []string{""}, ""},
		{"no forwarded host", []Option{WithTrustForwardedHost()}, nil, ""},
	} {
		r := request("inner.example")
		s.sign(r, testAgent, "inner.example")
		if tt.forwarded != nil {
			r.Header["X-Forwarded-Host"] = tt.forwarded
		}
		if got := newMonitor(t, append(tt.opts, static)...).Identify(r); got.Reason != tt.reason || (got.Status == Verified) != (tt.reason == "") {
			t.Errorf("%s: got %+v", tt.name, got)
		}
	}
}

func TestKeysThatCannotBeFetched(t *testing.T) {
	s := newSigner(t)
	for name, i := range map[string]*Monitor{
		"private address": newMonitor(t),
		"registry only":   newMonitor(t, WithRegistryOnly()),
	} {
		r := request("site.example")
		s.sign(r, "https://127.0.0.1/keys", "site.example")
		if got := i.Identify(r); got.Status != Unverified || got.Reason != "key_unavailable" || got.Claimed.ID != "https://127.0.0.1/keys" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	// Static keys work in registry-only mode.
	r := request("site.example")
	s.sign(r, testAgent, "site.example")
	if got := newMonitor(t, WithRegistryOnly(), WithStaticKeys(testAgent, s.jwks)).Identify(r); got.Status != Verified {
		t.Errorf("static keys: got %+v", got)
	}
}

func TestMaxValidity(t *testing.T) {
	s := newSigner(t)
	r := request("site.example")
	s.sign(r, testAgent, "site.example") // valid for 5 minutes
	i := newMonitor(t, WithStaticKeys(testAgent, s.jwks), WithMaxValidity(time.Minute))
	if got := i.Identify(r); got.Reason != "window_too_long" {
		t.Errorf("got %+v", got)
	}
}

func TestInvalidOptions(t *testing.T) {
	s := newSigner(t)
	for name, o := range map[string]Option{
		"URL as hostname":  WithHostnames("https://a.example"),
		"wildcard":         WithHostnames("*.a.example"),
		"empty hostname":   WithHostnames(""),
		"no hostname":      WithHostnames(),
		"both hostnames":   WithHostnames("a.example"),
		"http agent":       WithStaticKeys("http://a.example", s.jwks),
		"bad key set":      WithStaticKeys(testAgent, []byte("junk")),
		"empty key set":    WithStaticKeys(testAgent, []byte(`{"keys":[]}`)),
		"zero validity":    WithMaxValidity(0),
		"negative timeout": WithFetchTimeout(-1),
	} {
		if i, err := New(WithAnyHostname(), o); err == nil || i != nil || !strings.HasPrefix(err.Error(), "hallmonitor: ") {
			t.Errorf("%s: got %v, %v", name, i, err)
		}
	}
	// Every bad option is reported, not only the first.
	if _, err := New(WithHostnames("a/b"), WithMaxValidity(0)); err == nil || strings.Count(err.Error(), "hallmonitor: ") != 2 {
		t.Errorf("got %v", err)
	}
}

// Without a list of hosts, any site that an agent visits could replay the
// agent's request here, so New makes the caller choose.
func TestHostnamesAreRequired(t *testing.T) {
	if i, err := New(); err == nil || i != nil || !strings.Contains(err.Error(), "WithAnyHostname") {
		t.Errorf("got %v, %v", i, err)
	}
	s := newSigner(t)
	replayed := request("visited.example")
	s.sign(replayed, testAgent, "visited.example")
	i := newMonitor(t, WithHostnames("site.example"), WithStaticKeys(testAgent, s.jwks))
	if got := i.Identify(replayed); got.Agent != nil || got.Reason != "authority_mismatch" {
		t.Errorf("replayed: got %+v", got)
	}
}

func TestLoggerAndCacheFile(t *testing.T) {
	s := newSigner(t)
	// A saved cache verifies requests without a fetch.
	now := time.Now().Unix()
	file := filepath.Join(t.TempDir(), "cache.json")
	var set struct{ Keys json.RawMessage }
	if err := json.Unmarshal(s.jwks, &set); err != nil {
		t.Fatal(err)
	}
	data := fmt.Sprintf(`{"version":1,"agents":[{"url":%q,"fetched":%d,"expires":%d,"keys":%s}]}`, testAgent, now-10, now+3600, set.Keys)
	if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	i := newMonitor(t, WithCacheFile(file), WithFetchTimeout(time.Second),
		WithLogger(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	r := request("site.example")
	s.sign(r, testAgent, "site.example")
	if got := i.Identify(r); got.Status != Verified {
		t.Errorf("got %+v", got)
	}
	if err := i.Close(); err != nil {
		t.Error(err)
	}
	if got := i.Identify(r); got.Status != Verified {
		t.Errorf("after Close: got %+v", got)
	}
	if !strings.Contains(log.String(), s.keyID) {
		t.Errorf("the signature was not logged: %s", log.String())
	}
}

func TestMiddleware(t *testing.T) {
	s := newSigner(t)
	i := newMonitor(t, WithStaticKeys(testAgent, s.jwks))
	var got Result
	var ok bool
	h := Middleware(i)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok = FromContext(r.Context())
		w.WriteHeader(http.StatusTeapot)
	}))
	signed, tampered := request("site.example"), request("other.example")
	s.sign(signed, testAgent, "site.example")
	s.sign(tampered, testAgent, "site.example")
	for want, r := range map[Status]*http.Request{Unsigned: request("site.example"), Verified: signed, Unverified: tampered} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if !ok || got.Status != want {
			t.Errorf("%v: got %+v, %v", want, got, ok)
		}
		if w.Code != http.StatusTeapot {
			t.Errorf("%v: got status %d; the middleware must pass every request through", want, w.Code)
		}
	}
	set := Result{Status: Verified, Agent: &Agent{ID: "a"}}
	if r, ok := FromContext(NewContext(context.Background(), set)); !ok || r != set {
		t.Errorf("NewContext: got %+v, %v", r, ok)
	}
	if r, ok := FromContext(context.Background()); ok || r != (Result{}) {
		t.Errorf("empty context: got %+v, %v", r, ok)
	}
}

func TestStatusString(t *testing.T) {
	for s, want := range map[Status]string{Unsigned: "unsigned", Unverified: "unverified", Verified: "verified"} {
		if s.String() != want {
			t.Errorf("got %s, want %s", s, want)
		}
		var back Status = -1
		if text, err := s.MarshalText(); err != nil || string(text) != want || back.UnmarshalText(text) != nil || back != s {
			t.Errorf("%s: got %s, %v, and back %v", want, text, err, back)
		}
	}
	var s Status
	if err := s.UnmarshalText([]byte("human")); err == nil {
		t.Error("an unknown status was accepted")
	}
}

func TestResultJSON(t *testing.T) {
	for want, r := range map[string]Result{
		`{"status":"unsigned"}`: {},
		`{"status":"verified","agent":{"id":"a","name":"n","operator":"o","listed":true},"method":"web-bot-auth"}`: {
			Status: Verified, Agent: &Agent{"a", "n", "o", true}, Method: "web-bot-auth"},
		`{"status":"unverified","claimed":{"id":"a","listed":false},"method":"web-bot-auth","reason":"expired"}`: {
			Status: Unverified, Claimed: &Agent{ID: "a"}, Method: "web-bot-auth", Reason: "expired"},
	} {
		got, err := json.Marshal(r)
		if err != nil || string(got) != want {
			t.Errorf("got %s, %v, want %s", got, err, want)
		}
		var back Result
		if err := json.Unmarshal(got, &back); err != nil || !reflect.DeepEqual(back, r) {
			t.Errorf("%s: read back as %+v, %v", want, back, err)
		}
	}
	var log bytes.Buffer
	slog.New(slog.NewJSONHandler(&log, nil)).Info("", "status", Unverified)
	if !strings.Contains(log.String(), `"status":"unverified"`) {
		t.Errorf("got log %s", log.String())
	}
}

// BenchmarkIdentify reports the 99th percentile as p99-ns/op. The target is
// under 100,000 for an Ed25519 key and a warm cache.
func BenchmarkIdentify(b *testing.B) {
	s := newSigner(b)
	i := newMonitor(b, WithStaticKeys(testAgent, s.jwks))
	signed := request("site.example")
	s.sign(signed, testAgent, "site.example")
	for name, r := range map[string]*http.Request{"Unsigned": request("site.example"), "Ed25519": signed} {
		b.Run(name, func(b *testing.B) {
			took := make([]time.Duration, 0, 1<<16)
			b.ReportAllocs()
			for b.Loop() {
				start := time.Now()
				i.Identify(r)
				if d := time.Since(start); len(took) < cap(took) {
					took = append(took, d)
				}
			}
			slices.Sort(took)
			b.ReportMetric(float64(took[len(took)*99/100].Nanoseconds()), "p99-ns/op")
		})
	}
}
