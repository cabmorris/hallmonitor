package directory

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
)

type testKey struct{ jwk, id string }

func newJWK(t testing.TB) testKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := `{"kty":"OKP","crv":"Ed25519","x":"` + base64.RawURLEncoding.EncodeToString(pub) + `"}`
	ks, err := jwk.ParseSet([]byte(`{"keys":[` + k + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return testKey{k, ks[0].Thumbprint}
}

func agentURL(t testing.TB, raw string) canon.URL {
	t.Helper()
	u, err := canon.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// env is a Directory with a fake clock and a local server. The guard still runs
// and sees a public address; only the final dial goes to the server.
type env struct {
	d     *Directory
	mux   *http.ServeMux
	clock atomic.Int64
	guard *guard
}

func (e *env) now() time.Time          { return time.Unix(0, e.clock.Load()) }
func (e *env) advance(d time.Duration) { e.clock.Add(int64(d)) }
func (e *env) close()                  { e.d.cancel() }

// restart replaces the Directory, as a new process would.
func (e *env) restart(c Config) {
	e.d = newDirectory(c, e.guard, e.now)
	e.trust()
}

var testCAs = sync.OnceValue(func() *tls.Config {
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	return srv.Client().Transport.(*http.Transport).TLSClientConfig
})

func (e *env) trust() {
	e.d.fetcher.client.Transport.(*http.Transport).TLSClientConfig = testCAs().Clone()
}

func newEnv(t testing.TB, c Config) *env {
	t.Helper()
	e := &env{mux: http.NewServeMux()}
	e.clock.Store(1_800_000_000 * int64(time.Second))
	srv := httptest.NewTLSServer(e.mux)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	e.guard = newGuard()
	e.guard.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	e.guard.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, network, addr)
	}
	if c.InlineTimeout == 0 {
		c.InlineTimeout = 5 * time.Second // the server is local; do not race it
	}
	e.restart(c)
	t.Cleanup(func() { e.close() })
	return e
}

// site is a directory whose response a test can change.
type site struct {
	mu     sync.Mutex
	keys   []testKey
	status int
	header http.Header
	block  chan struct{} // when set, requests wait for it to close
	hits   atomic.Int32
}

func (e *env) site(path string, keys ...testKey) *site {
	s := &site{keys: keys, status: 200, header: http.Header{"Cache-Control": {"max-age=3600"}}}
	e.mux.Handle(path, s)
	return s
}

func (s *site) set(f func(*site)) { s.mu.Lock(); defer s.mu.Unlock(); f(s) }

func (s *site) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.hits.Add(1)
	s.mu.Lock()
	block := s.block
	s.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-r.Context().Done():
			return
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.header {
		w.Header()[k] = v
	}
	w.WriteHeader(s.status)
	var list []string
	for _, k := range s.keys {
		list = append(list, k.jwk)
	}
	fmt.Fprintf(w, `{"keys":[%s]}`, strings.Join(list, ","))
}

func (e *env) has(u canon.URL, id string) bool { return e.d.Lookup(context.Background(), u, id) != nil }

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func (s *site) wantHits(t *testing.T, want int32) {
	t.Helper()
	if got := s.hits.Load(); got != want {
		t.Fatalf("got %d fetches, want %d", got, want)
	}
}

func TestCachedKeyNeedsNoFetch(t *testing.T) {
	e, k := newEnv(t, Config{}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	for range 10 {
		if !e.has(u, k.id) {
			t.Fatal("key not found")
		}
	}
	s.wantHits(t, 1)
}

func TestConcurrentMissesShareAFetch(t *testing.T) {
	e, k := newEnv(t, Config{}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	block := make(chan struct{})
	s.set(func(s *site) { s.block = block })
	var wg sync.WaitGroup
	var found atomic.Int32
	for range 50 {
		wg.Go(func() {
			if e.has(u, k.id) {
				found.Add(1)
			}
		})
	}
	eventually(t, "the fetch to start", func() bool { return s.hits.Load() == 1 })
	time.Sleep(20 * time.Millisecond) // let the other lookups join
	close(block)
	wg.Wait()
	if found.Load() != 50 {
		t.Errorf("%d of 50 lookups found the key", found.Load())
	}
	s.wantHits(t, 1)
}

func TestCallerCanLeaveASharedFetch(t *testing.T) {
	e, k := newEnv(t, Config{}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	block := make(chan struct{})
	s.set(func(s *site) { s.block = block })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan *jwk.Key)
	go func() { done <- e.d.Lookup(ctx, u, k.id) }()
	eventually(t, "the fetch to start", func() bool { return s.hits.Load() == 1 })
	cancel()
	if <-done != nil {
		t.Error("a canceled lookup returned a key")
	}
	close(block)
	eventually(t, "the fetch to finish anyway", func() bool { return e.d.entry(u.Key) != nil })
	if !e.has(u, k.id) {
		t.Error("the fetch result was lost")
	}
	s.wantHits(t, 1)
}

func TestInlineTimeout(t *testing.T) {
	e, k := newEnv(t, Config{InlineTimeout: 50 * time.Millisecond}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	block := make(chan struct{})
	defer close(block)
	s.set(func(s *site) { s.block = block })
	start := time.Now()
	if e.has(u, k.id) {
		t.Error("found a key that was never served")
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("lookup took %v", took)
	}
}

func TestUnknownKeyID(t *testing.T) {
	e, k, k2 := newEnv(t, Config{}), newJWK(t), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	e.has(u, k.id)
	for range 5 {
		if e.has(u, k2.id) {
			t.Fatal("found an unpublished key")
		}
	}
	s.wantHits(t, 1) // fetched less than a minute ago
	s.set(func(s *site) { s.keys = []testKey{k, k2} })
	e.advance(missInterval)
	if !e.has(u, k2.id) {
		t.Error("a new key was not picked up after a minute")
	}
	for range 5 {
		e.has(u, "junk")
	}
	s.wantHits(t, 2)
}

// A key belongs to the agent URL it was fetched from and to no other.
func TestKeyIsBoundToAgent(t *testing.T) {
	e, a, b := newEnv(t, Config{}), newJWK(t), newJWK(t)
	e.site("/a", a)
	e.site("/b", b)
	ua, ub := agentURL(t, "https://a.example.com/a"), agentURL(t, "https://a.example.com/b")
	if !e.has(ua, a.id) || !e.has(ub, b.id) {
		t.Fatal("keys not found")
	}
	if e.has(ua, b.id) || e.has(ub, a.id) {
		t.Error("one agent's key was returned for another")
	}
}

func TestRefreshBeforeExpiry(t *testing.T) {
	e, k, k2 := newEnv(t, Config{}), newJWK(t), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	e.has(u, k.id)
	e.advance(47 * time.Minute) // before 80% of an hour
	e.has(u, k.id)
	time.Sleep(20 * time.Millisecond)
	s.wantHits(t, 1)

	block := make(chan struct{})
	s.set(func(s *site) { s.keys, s.block = []testKey{k2}, block })
	e.advance(8 * time.Minute) // past 90%
	for range 5 {
		if !e.has(u, k.id) {
			t.Fatal("the cached key was not served during a refresh")
		}
	}
	close(block)
	// The new directory omits k, so k stops working.
	eventually(t, "the refresh to remove the old key", func() bool {
		return e.d.entry(u.Key).keys.Load().byID[k.id] == nil
	})
	if e.has(u, k.id) || !e.has(u, k2.id) {
		t.Error("the refreshed keys are wrong")
	}
	s.wantHits(t, 2)
}

func TestServeStaleThenMiss(t *testing.T) {
	e, k := newEnv(t, Config{}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	e.has(u, k.id)
	s.set(func(s *site) { s.status = 503 })
	e.advance(time.Hour + 59*time.Minute)
	if !e.has(u, k.id) {
		t.Error("an entry 59 minutes past expiry must be served")
	}
	eventually(t, "a refresh attempt", func() bool { return s.hits.Load() == 2 })
	eventually(t, "the failure to be recorded", func() bool { return !e.d.entry(u.Key).due(e.now()) })
	if !e.has(u, k.id) {
		t.Error("a failed refresh must keep the cached keys")
	}
	e.advance(2 * time.Minute)
	if e.has(u, k.id) {
		t.Error("an entry more than an hour past expiry must be a miss")
	}
	s.set(func(s *site) { s.status = 200 })
	e.advance(maxNegative)
	if !e.has(u, k.id) {
		t.Error("the agent did not recover")
	}
}

func TestNegativeCache(t *testing.T) {
	e, k := newEnv(t, Config{}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	s.set(func(s *site) { s.status = 500; s.header.Set("Retry-After", "86400") })
	for range 5 {
		if e.has(u, k.id) {
			t.Fatal("found a key")
		}
	}
	s.wantHits(t, 1)
	e.advance(maxNegative - time.Second) // Retry-After is honored up to the limit
	e.has(u, k.id)
	s.wantHits(t, 1)
	s.set(func(s *site) { s.status = 200 })
	e.advance(time.Second)
	if !e.has(u, k.id) {
		t.Error("a negative entry outlived five minutes")
	}
}

func TestRetryDelay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	fail := &fetchError{err: io.EOF}
	for n, want := range map[int]time.Duration{1: 5 * time.Second, 2: 10 * time.Second, 4: 40 * time.Second, 100: maxNegative} {
		e := &entry{failures: n}
		for range 100 {
			if got := e.retryDelay(fail, now); got < want/2 || got > want {
				t.Fatalf("after %d failures: got %v, want %v to %v", n, got, want/2, want)
			}
		}
	}
	e := &entry{failures: 1}
	e.keys.Store(newKeySet(nil, now, now.Add(time.Hour), false))
	for after, want := range map[time.Duration]time.Duration{10 * time.Minute: 10 * time.Minute, 48 * time.Hour: maxRetryAfter} {
		if got := e.retryDelay(&fetchError{err: io.EOF, retryAfter: after}, now); got != want {
			t.Errorf("Retry-After %v with usable keys: got %v, want %v", after, got, want)
		}
	}
}

func TestFetchLimits(t *testing.T) {
	e := newEnv(t, Config{})
	block := make(chan struct{})
	var started atomic.Int32
	e.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		started.Add(1)
		<-block
		io.WriteString(w, `{"keys":[]}`)
	})
	var wg sync.WaitGroup
	lookup := func(raw string) {
		u := agentURL(t, raw)
		wg.Go(func() { e.has(u, "x") })
	}
	lookup("https://a.example.com/1")
	lookup("https://a.example.com:8443/2") // the port does not make another host
	eventually(t, "two fetches", func() bool { return started.Load() == hostLimit })
	refused := func(raw string) {
		t.Helper()
		start := time.Now()
		u := agentURL(t, raw)
		if e.has(u, "x") || time.Since(start) > time.Second {
			t.Errorf("%s: the limit must fail at once", raw)
		}
		if e.d.entry(u.Key) != nil {
			t.Errorf("%s: a refused fetch must leave no entry", raw)
		}
	}
	refused("https://a.example.com/3")
	for i := range totalLimit - hostLimit {
		lookup(fmt.Sprintf("https://h%d.example.com/", i))
	}
	eventually(t, "all fetches", func() bool { return started.Load() == totalLimit })
	refused("https://other.example.com/")
	close(block)
	wg.Wait()
	if e.d.limits.total != 0 || len(e.d.limits.hosts) != 0 {
		t.Errorf("limits not released: %d, %v", e.d.limits.total, e.d.limits.hosts)
	}
}

func TestEviction(t *testing.T) {
	k := newJWK(t)
	pin := agentURL(t, "https://pin.example.com/k")
	e := newEnv(t, Config{Pinned: Pins{Agents: []canon.URL{pin}}})
	e.site("/k", k)
	e.d.maxAgents = 2
	at := func(host string) canon.URL { return agentURL(t, "https://"+host+".example.com/k") }
	e.has(pin, k.id)
	for _, h := range []string{"a", "b", "a", "c"} { // b is now least recently used
		e.advance(time.Second)
		if !e.has(at(h), k.id) {
			t.Fatalf("%s: key not found", h)
		}
	}
	for h, want := range map[string]bool{"pin": true, "a": true, "b": false, "c": true} {
		if got := e.d.entry(at(h).Key) != nil; got != want {
			t.Errorf("%s cached: got %v, want %v", h, got, want)
		}
	}
	if e.d.unpinned != 2 {
		t.Errorf("counted %d entries, want 2", e.d.unpinned)
	}
}

func TestPinned(t *testing.T) {
	k := newJWK(t)
	pins := []canon.URL{agentURL(t, "https://a.example.com/k"), agentURL(t, "https://a.example.com/k"), agentURL(t, "https://b.example.com/k")}
	for i := range 6 { // more than the limit for one host
		pins = append(pins, agentURL(t, fmt.Sprintf("https://a.example.com/k?%d", i)))
	}
	e := newEnv(t, Config{Pinned: Pins{Agents: pins}, PinnedOnly: true})
	s := e.site("/k", k)
	e.d.start()
	select {
	case <-e.d.Ready():
	case <-time.After(10 * time.Second):
		t.Fatal("not ready")
	}
	s.wantHits(t, 8) // one per distinct URL
	if !e.has(pins[0], k.id) || !e.has(pins[len(pins)-1], k.id) {
		t.Error("a pinned key is not available")
	}
	if e.has(agentURL(t, "https://c.example.com/k"), k.id) {
		t.Error("PinnedOnly fetched another agent")
	}
	s.wantHits(t, 8)

	e.advance(55 * time.Minute)
	e.d.refreshPinned() // what the maintenance loop does without traffic
	s.wantHits(t, 16)
	e.d.refreshPinned()
	s.wantHits(t, 16)
	if err := e.d.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshot(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cache.json")
	k := newJWK(t)
	e := newEnv(t, Config{CacheFile: file})
	s := e.site("/k", k)
	private := e.site("/private", k)
	private.set(func(s *site) { s.header.Set("Cache-Control", "no-store") })
	u, up := agentURL(t, "https://a.example.com/k?v=1"), agentURL(t, "https://a.example.com/private")
	if !e.has(u, k.id) || !e.has(up, k.id) {
		t.Fatal("keys not found")
	}
	if err := e.d.Close(); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("got %v, %v, want mode 0600", info, err)
	}
	if left, _ := filepath.Glob(file + ".tmp*"); len(left) > 0 {
		t.Errorf("temporary files left: %v", left)
	}
	if e.has(agentURL(t, "https://z.example.com/k"), k.id) {
		t.Error("fetched after Close")
	}

	e.restart(Config{CacheFile: file, InlineTimeout: 5 * time.Second})
	if !e.has(u, k.id) {
		t.Error("the restored key is missing")
	}
	s.wantHits(t, 1)
	if e.d.entry(up.Key) != nil {
		t.Error("a no-store directory was saved")
	}

	e.advance(3 * time.Hour)
	e.restart(Config{CacheFile: file})
	if e.d.entry(u.Key) != nil {
		t.Error("an entry past its stale period was restored")
	}
	e.restart(Config{CacheFile: file, PinnedOnly: true})
	if e.d.entry(u.Key) != nil {
		t.Error("PinnedOnly restored an unpinned agent")
	}

	for _, junk := range []string{"", "junk", `{"version":2}`, `{"version":1,"agents":[{"url":"http://x"},{}]}`} {
		if err := os.WriteFile(file, []byte(junk), 0o600); err != nil {
			t.Fatal(err)
		}
		e.restart(Config{CacheFile: file, InlineTimeout: 5 * time.Second})
		if !e.has(u, k.id) {
			t.Errorf("%q: a damaged file stopped the cache from working", junk)
		}
	}
}

func TestNoStoreIsCachedForTheFloor(t *testing.T) {
	e, k := newEnv(t, Config{}), newJWK(t)
	s, u := e.site("/k", k), agentURL(t, "https://a.example.com/k")
	s.set(func(s *site) { s.header.Set("Cache-Control", "no-store") })
	for range 5 {
		e.has(u, k.id)
		e.advance(45 * time.Second)
	}
	s.wantHits(t, 1)
}

func TestCloseIsRepeatable(t *testing.T) {
	d := New(Config{})
	for i := range 2 {
		if err := d.Close(); err != nil {
			t.Errorf("Close %d: %v", i+1, err)
		}
	}
}

func FuzzRestore(f *testing.F) {
	k := newJWK(f)
	f.Add([]byte(`{"version":1,"agents":[{"url":"https://a.test/k","fetched":1800000000,"expires":1800003600,"keys":[` + k.jwk + `]}]}`))
	now := func() time.Time { return time.Unix(1_800_000_100, 0) }
	f.Fuzz(func(t *testing.T, data []byte) {
		d := newDirectory(Config{}, newGuard(), now)
		defer d.cancel()
		if err := d.restore(data); err != nil {
			return
		}
		d.entries.Range(func(_, v any) bool {
			set := v.(*entry).keys.Load()
			if set.expires.Sub(set.fetched) > maxTTL || set.fetched.After(now()) {
				t.Fatalf("restored a bad lifetime: %+v", set)
			}
			return true
		})
	})
}

func BenchmarkLookup(b *testing.B) {
	e, k := newEnv(b, Config{}), newJWK(b)
	e.site("/k", k)
	u := agentURL(b, "https://a.example.com/k")
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if e.d.Lookup(context.Background(), u, k.id) == nil {
				b.Fail()
			}
		}
	})
}

// labelled returns k with a kid.
func labelled(k testKey, kid string) testKey {
	return testKey{strings.TrimSuffix(k.jwk, "}") + `,"kid":"` + kid + `"}`, k.id}
}

func TestLabel(t *testing.T) {
	file := filepath.Join(t.TempDir(), "cache.json")
	e := newEnv(t, Config{CacheFile: file})
	k, shared, old := newJWK(t), newJWK(t), newJWK(t)
	// The snapshot leaves out a key that cannot be used. The label must stay shared.
	unusable := testKey{strings.Replace(labelled(old, "b").jwk, `"kid"`, `"use":"enc","kid"`, 1), old.id}
	s := e.site("/k", labelled(k, "DYiMjA"), labelled(shared, "b"), unusable)
	other := e.site("/other", newJWK(t))
	u := agentURL(t, "https://a.example.com/k")
	check := func(when string) {
		t.Helper()
		if got := e.d.Lookup(context.Background(), u, "DYiMjA"); got == nil || got.Thumbprint != k.id {
			t.Errorf("%s: got %+v", when, got)
		}
		if !e.has(u, k.id) || !e.has(u, shared.id) {
			t.Errorf("%s: a thumbprint is not found", when)
		}
		if e.has(u, "b") {
			t.Errorf("%s: a shared label found a key", when)
		}
	}
	check("fetched")
	if e.has(agentURL(t, "https://a.example.com/other"), "DYiMjA") {
		t.Error("a label found another agent's key")
	}
	other.wantHits(t, 1)
	if err := e.d.Close(); err != nil {
		t.Fatal(err)
	}
	e.restart(Config{CacheFile: file, InlineTimeout: 5 * time.Second})
	hits := s.hits.Load()
	check("restored")
	s.wantHits(t, hits) // a label from the file needs no fetch
}
