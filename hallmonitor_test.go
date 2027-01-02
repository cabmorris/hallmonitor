package hallmonitor

import (
	"bytes"
	"cmp"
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
	if err != nil || len(pinned.Agents) != 0 {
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
		if want := cmp.Or(a.ID, a.URL); i.registry.Load().byURL[a.URL].ID != want {
			t.Errorf("%s: the ID is not the one in agents.json", a.URL)
		}
	}
	for _, a := range known.NamedAgents {
		if got := i.registry.Load().byUserAgent[a.UserAgent]; got.ID != a.ID || got.list != a.List() {
			t.Errorf("%s: got %+v", a.ID, got)
		}
	}
	if a := i.registry.Load().byURL["https://chatgpt.com"+canon.WellKnownPath]; !a.Listed || a.Operator != "OpenAI" {
		t.Errorf("got %+v", a)
	}
}

const (
	namedList  = "https://127.0.0.1/list" // cannot be fetched
	signedList = "https://127.0.0.1/signed"
)

// setNamedRegistry lists NamedBot, which publishes only its addresses, and
// SignedBot, which also signs.
func setNamedRegistry(t testing.TB) {
	old := bridge.Registry
	bridge.Registry = fmt.Appendf(nil, `{"version":1,
		"agents":[{"url":%q,"name":"Signed Bot","operator":"Example","user_agent":"SignedBot","addresses":%q}],
		"named_agents":[{"id":"127.0.0.1/NamedBot","name":"Named Bot","operator":"Example","user_agent":"NamedBot","addresses":%q},
			{"id":"a.example/ClaimBot","name":"Claim Bot","operator":"Example","user_agent":"ClaimBot"}]}`,
		testAgent, signedList, namedList)
	t.Cleanup(func() { bridge.Registry = old })
}

func setAddresses(t testing.TB, m *Monitor, url string, prefix string) {
	t.Helper()
	if err := bridge.SetAddresses(m, url, fmt.Appendf(nil, `{"prefixes":[{"ipv4Prefix":%q}]}`, prefix)); err != nil {
		t.Fatal(err)
	}
}

func TestNamedAgents(t *testing.T) {
	setNamedRegistry(t)
	s := newSigner(t)
	keys := WithStaticKeys(testAgent, s.jwks)
	off := newMonitor(t, keys)
	unloaded := newMonitor(t, keys, WithPublishedAddresses())
	on := newMonitor(t, keys, WithPublishedAddresses())
	proxied := newMonitor(t, keys, WithPublishedAddresses(), WithTrustedProxies("10.0.0.0/8"))
	for _, m := range []*Monitor{on, proxied} {
		setAddresses(t, m, namedList, "8.8.8.0/24")
		setAddresses(t, m, signedList, "9.9.9.0/24")
	}
	namedBot := &Agent{"127.0.0.1/NamedBot", "Named Bot", "Example", true}
	signedBot := &Agent{testAgent, "Signed Bot", "Example", true}
	claimBot := &Agent{"a.example/ClaimBot", "Claim Bot", "Example", true}
	claim := func(a *Agent, reason string) Result {
		return Result{Status: Unverified, Claimed: a, Method: "user-agent", Reason: reason}
	}
	proof := func(a *Agent) Result { return Result{Status: Verified, Agent: a, Method: "published-ip"} }

	const bot = "Mozilla/5.0 (compatible; NamedBot/1.0; +https://a.example/bot)"
	for name, tt := range map[string]struct {
		m               *Monitor
		ua, remote, xff string
		sign            string // the host to sign for, if any
		want            Result
	}{
		"browser":                      {on, "Mozilla/5.0 (X11; Linux x86_64) Chrome/156.0 Safari/537.36", "8.8.8.8:1", "", "", Result{}},
		"no User-Agent":                {on, "", "8.8.8.8:1", "", "", Result{}},
		"part of a word":               {on, "NotNamedBot/1.0", "8.8.8.8:1", "", "", Result{}},
		"unknown agent":                {on, "OtherBot/1.0", "8.8.8.8:1", "", "", Result{}},
		"checks off":                   {off, bot, "8.8.8.8:1", "", "", claim(namedBot, "address_not_checked")},
		"list not loaded":              {unloaded, bot, "8.8.8.8:1", "", "", claim(namedBot, "list_unavailable")},
		"listed":                       {on, bot, "8.8.8.8:1", "", "", proof(namedBot)},
		"not listed":                   {on, bot, "1.1.1.1:1", "", "", claim(namedBot, "address_not_listed")},
		"another agent's address":      {on, bot, "9.9.9.9:1", "", "", claim(namedBot, "address_not_listed")},
		"private address":              {on, bot, "10.0.0.1:1", "8.8.8.8", "", claim(namedBot, "address_unknown")},
		"forged header":                {on, bot, "1.1.1.1:1", "8.8.8.8", "", claim(namedBot, "address_not_listed")},
		"behind a proxy":               {proxied, bot, "10.0.0.1:1", "8.8.8.8", "", proof(namedBot)},
		"forged entry behind a proxy":  {proxied, bot, "10.0.0.1:1", "8.8.8.8, 1.1.1.1", "", claim(namedBot, "address_not_listed")},
		"no header behind a proxy":     {proxied, bot, "10.0.0.1:1", "", "", claim(namedBot, "address_unknown")},
		"two names, neither proven":    {on, "SignedBot NamedBot", "1.1.1.1:1", "", "", claim(signedBot, "address_not_listed")},
		"two names, the second proven": {on, "SignedBot NamedBot", "8.8.8.8:1", "", "", proof(namedBot)},
		"no list":                      {on, "ClaimBot/1.0", "8.8.8.8:1", "", "", claim(claimBot, "no_address_list")},
		"no list, checks off":          {off, "ClaimBot/1.0", "8.8.8.8:1", "", "", claim(claimBot, "no_address_list")},
		"no list, then proven":         {on, "ClaimBot NamedBot", "8.8.8.8:1", "", "", proof(namedBot)},
		"signs, but did not":           {on, "SignedBot/1.0", "9.9.9.9:1", "", "", proof(signedBot)},
		"signature wins":               {on, bot, "8.8.8.8:1", "", "site.example", Result{Status: Verified, Agent: signedBot, Method: "web-bot-auth"}},
		"a failed signature wins too":  {on, "SignedBot/1.0", "9.9.9.9:1", "", "other.example", Result{Status: Unverified, Claimed: signedBot, Method: "web-bot-auth", Reason: "bad_signature"}},
	} {
		r := request("site.example")
		r.Header.Set("User-Agent", tt.ua)
		r.RemoteAddr = tt.remote
		if tt.xff != "" {
			r.Header.Set("X-Forwarded-For", tt.xff)
		}
		if tt.sign != "" {
			s.sign(r, testAgent, tt.sign)
		}
		if got := tt.m.Identify(r); !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: got %+v", name, got)
		}
	}

	// Other signatures say nothing about the sender, so the name still counts.
	r := request("site.example")
	r.Header.Set("User-Agent", bot)
	r.RemoteAddr = "8.8.8.8:1"
	r.Header.Set("Signature-Input", `sig1=("@method");tag="other"`)
	r.Header.Set("Signature", "sig1=:AAAA:")
	got := on.Identify(r)
	if !reflect.DeepEqual(got, proof(namedBot)) {
		t.Errorf("another protocol's signature: got %+v", got)
	}
	got.Agent.Name = "changed"
	if again := on.Identify(r); again.Agent.Name != "Named Bot" {
		t.Error("a caller changed the registry")
	}
}

// A SAIL file can also say that a claim is false.
func TestSAIL(t *testing.T) {
	const sail = "https://127.0.0.1/.well-known/sail" // cannot be fetched
	old := bridge.Registry
	t.Cleanup(func() { bridge.Registry = old })
	bridge.Registry = fmt.Appendf(nil, `{"version":1,"agents":[],"named_agents":[
		{"id":"127.0.0.1/OnlyBot","name":"N","operator":"O","user_agent":"OnlyBot","sail":%[1]q},
		{"id":"127.0.0.1/OpenBot","name":"N","operator":"O","user_agent":"OpenBot","sail":%[1]q,"addresses":"https://127.0.0.1/list"}]}`, sail)
	m := newMonitor(t, WithPublishedAddresses())
	ask := func(m *Monitor, ua, addr string) Result {
		r := request("site.example")
		r.Header.Set("User-Agent", ua)
		r.RemoteAddr = addr + ":1"
		return m.Identify(r)
	}
	if got := ask(m, "OnlyBot/1.0", "8.8.8.8"); got.Reason != "list_unavailable" {
		t.Errorf("before: got %+v", got)
	}
	if err := bridge.SetAddresses(m, sail, []byte(`schema = "draft-kelley-webbotauth-sail-00"
		modified = 2026-12-01T00:00:00Z
		expires_after = 3600
		[[prefix_sets]]
		name = "browsers"
		exclusive = true
		ipv4_prefixes = ["8.8.8.0/24"]
		[[services]]
		name = "OnlyBot"
		exhaustive = true
		prefix_sets = ["browsers"]
		[[services]]
		name = "OpenBot"
		ipv4_prefixes = ["9.9.9.9"]`)); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ ua, addr, id, reason string }{
		{"OnlyBot/1.0", "8.8.8.8", "OnlyBot", ""},
		{"OnlyBot/1.0", "1.1.1.1", "OnlyBot", "address_refuted"},
		{"OnlyBot/1.0", "10.0.0.1", "OnlyBot", "address_unknown"}, // the server's setup is wrong, not the claim
		{"OpenBot/1.0", "9.9.9.9", "OpenBot", ""},
		{"OpenBot/1.0", "1.1.1.1", "OpenBot", "address_not_listed"},
		{"OpenBot/1.0", "8.8.8.8", "OpenBot", "address_refuted"},
		{"OnlyBot OpenBot", "9.9.9.9", "OpenBot", ""},
		{"Mozilla/5.0", "8.8.8.8", "", ""}, // an address without a name says nothing
	} {
		want := Result{}
		if tt.id != "" {
			a := &Agent{"127.0.0.1/" + tt.id, "N", "O", true}
			want = Result{Status: Verified, Agent: a, Method: "published-ip"}
			if tt.reason != "" {
				want = Result{Status: Unverified, Claimed: a, Method: "user-agent", Reason: tt.reason}
			}
		}
		if got := ask(m, tt.ua, tt.addr); !reflect.DeepEqual(got, want) {
			t.Errorf("%s from %s: got %+v", tt.ua, tt.addr, got)
		}
	}
	if got := ask(newMonitor(t), "OnlyBot/1.0", "8.8.8.8"); got.Reason != "address_not_checked" {
		t.Errorf("checks off: got %+v", got)
	}
}

// An update can add and remove named agents and their lists.
func TestRegistryUpdatesNamedAgents(t *testing.T) {
	m := newMonitor(t, WithPublishedAddresses())
	r := request("site.example")
	r.Header.Set("User-Agent", "NamedBot/1.0")
	r.RemoteAddr = "8.8.8.8:1"
	if got := m.Identify(r); got != (Result{}) {
		t.Errorf("before: got %+v", got)
	}
	pins, err := m.acceptRegistry([]byte(`{"version":1,"agents":[],"named_agents":[{"id":"a.example/NamedBot","name":"N","operator":"O","user_agent":"NamedBot","addresses":"https://a.example/list"}]}`))
	if err != nil || !slices.Equal(pins.AddressLists, []string{"https://a.example/list"}) || len(pins.Agents) != 0 {
		t.Fatalf("got %+v, %v", pins, err)
	}
	if got := m.Identify(r); got.Reason != "list_unavailable" || got.Claimed.ID != "a.example/NamedBot" {
		t.Errorf("after: got %+v", got)
	}
	// Lists are downloaded only for WithPublishedAddresses.
	if pins, _ := newMonitor(t).acceptRegistry([]byte(`{"version":1,"named_agents":[{"id":"a.example/NamedBot","name":"N","operator":"O","user_agent":"NamedBot","addresses":"https://a.example/list"}]}`)); len(pins.AddressLists) != 0 {
		t.Errorf("got %+v", pins)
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

	if r := i.Identify(request("site.example")); r != (Result{}) || r.Status != Unknown {
		t.Errorf("unknown: got %+v", r)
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
		"no proxies":       WithTrustedProxies(),
		"proxy name":       WithTrustedProxies("10.0.0.0/8", "proxy.internal"),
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
	for want, r := range map[Status]*http.Request{Unknown: request("site.example"), Verified: signed, Unverified: tampered} {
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
	for s, want := range map[Status]string{Unknown: "unknown", Unverified: "unverified", Verified: "verified"} {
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
		`{"status":"unknown"}`: {},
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
	setNamedRegistry(b)
	s := newSigner(b)
	i := newMonitor(b, WithStaticKeys(testAgent, s.jwks), WithPublishedAddresses())
	setAddresses(b, i, namedList, "8.8.8.0/24")
	signed := request("site.example")
	s.sign(signed, testAgent, "site.example")
	browser := request("site.example")
	browser.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")
	bot := request("site.example")
	bot.Header.Set("User-Agent", "Mozilla/5.0 (compatible; NamedBot/1.0; +https://a.example/bot)")
	bot.RemoteAddr = "8.8.8.8:1"
	for name, r := range map[string]*http.Request{"Unknown": browser, "PublishedAddress": bot, "Ed25519": signed} {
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
