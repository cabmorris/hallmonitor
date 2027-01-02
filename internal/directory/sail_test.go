package directory

import (
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
)

const sailHead = `schema = "draft-kelley-webbotauth-sail-00"
modified = 2026-09-02T14:00:00Z
`

// sailExample is the example of section 4.5, with public addresses. Two entries
// are added, for the rules on nested prefixes and on services without a flag.
const sailExample = sailHead + `expires_after = 604800   # 7 days

[[prefix_sets]]
name          = "crawl"
exclusive     = true
ipv4_prefixes = ["8.8.8.0/24"]
ipv6_prefixes = ["2606:4700:4000::/40"]

[[prefix_sets]]
name          = "corp"
ipv4_prefixes = ["9.9.9.64/26"]

[[prefix_sets]]
name          = "parked"
exclusive     = true
ipv4_prefixes = ["9.9.9.0/26"]

[[prefix_sets]]
name          = "unused" # says nothing
ipv4_prefixes = ["8.8.8.16/28"]

[[services]]
name        = "ExampleBot"
exhaustive  = true
prefix_sets = ["CRAWL"]

[[services]]
name          = "ExampleBot-News"
exhaustive    = true
ipv4_prefixes = ["7.7.7.7", "7.7.7.8"]

[[services]]
name        = "Example-Fetcher"
exhaustive  = true
prefix_sets = ["crawl", "corp"]

[[services]]
name       = "OldExampleBot"
exhaustive = true

[[services]]
name          = "Example-Open" # the list can be incomplete
ipv4_prefixes = ["8.8.8.128/25"]
future_key    = ["ignored", 1]
`

func TestSAIL(t *testing.T) {
	s, err := ParseSAIL([]byte(sailExample))
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		agent, addr string
		want        Answer
	}{
		{"ExampleBot", "8.8.8.10", Listed},
		{"examplebot", "8.8.8.10", Listed},
		{"ExampleBot", "2606:4700:4000::1", Listed},
		{"ExampleBot", "9.9.9.70", Refuted}, // exhaustive
		{"Example-Fetcher", "9.9.9.70", Listed},
		{"ExampleBot-News", "7.7.7.8", Listed},
		{"ExampleBot-News", "7.7.7.9", Refuted},
		{"ExampleBot-News", "8.8.8.10", Refuted},
		{"OldExampleBot", "8.8.8.10", Refuted},
		{"OldExampleBot", "1.1.1.1", Refuted},
		{"Example-Fetcher", "9.9.9.10", Refuted}, // parked
		{"ExampleBot", "8.8.8.20", Listed},       // the unused set does not count
		{"Example-Open", "8.8.8.200", Listed},    // the longer prefix decides
		{"ExampleBot", "8.8.8.200", Refuted},
		{"Example-Open", "1.1.1.1", NotListed},
		{"Example-Open", "9.9.9.70", NotListed}, // not exclusive
		{"Example-Open", "8.8.8.10", Refuted},   // exclusive to others
		{"Example-Open", "2606:4700:4000::1", Refuted},
		{"Example-Open", "2606:4800::1", NotListed},
		{"OtherBot", "8.8.8.10", NotListed}, // the file says nothing about it
		{"", "8.8.8.10", NotListed},
	} {
		if got := s.Check(tt.agent, netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("%s from %s: got %d, want %d", tt.agent, tt.addr, got, tt.want)
		}
	}
	for agent, want := range map[string]int{"ExampleBot": 2, "Example-Fetcher": 3, "ExampleBot-News": 2, "OldExampleBot": 0, "OtherBot": 0} {
		if got := s.Ranges(agent); got != want {
			t.Errorf("%s: got %d ranges, want %d", agent, got, want)
		}
	}
}

// The same prefix in two sets has the services of both, and is exclusive if
// either set is.
func TestSAILMergesPrefixes(t *testing.T) {
	s, err := ParseSAIL([]byte(sailHead + `expires_after = 60
[[prefix_sets]]
name = "a"
exclusive = true
ipv4_prefixes = ["8.8.8.0/24", "8.8.8.0/24"]
[[services]]
name = "BotA"
prefix_sets = ["a"]
[[services]]
name = "BotB"
ipv4_prefixes = ["8.8.8.9/24"] # the last bits are cleared
[[services]]
name = "BotC"
`))
	if err != nil {
		t.Fatal(err)
	}
	for agent, want := range map[string]Answer{"BotA": Listed, "BotB": Listed, "BotC": Refuted} {
		if got := s.Check(agent, netip.MustParseAddr("8.8.8.1")); got != want {
			t.Errorf("%s: got %d, want %d", agent, got, want)
		}
	}
}

func TestParseSAILRejects(t *testing.T) {
	const ok = sailHead + "expires_after = 60\n"
	set := func(body string) string { return ok + "[[prefix_sets]]\nname = \"a\"\n" + body }
	service := func(body string) string { return ok + "[[services]]\nname = \"Bot\"\n" + body }
	for _, good := range []string{ok, set(""), service("")} {
		if _, err := ParseSAIL([]byte(good)); err != nil {
			t.Fatalf("%q: %v", good, err)
		}
	}
	many := strings.Repeat(`"8.8.8.8",`, maxPrefixes)
	for name, doc := range map[string]string{
		"junk":              "<html>",
		"empty":             "",
		"another schema":    strings.Replace(ok, "sail-00", "sail-01", 1),
		"no modified":       strings.Replace(ok, "modified", "changed", 1),
		"modified as text":  strings.Replace(ok, "2026-09-02T14:00:00Z", `"2026-09-02T14:00:00Z"`, 1),
		"no expiry":         sailHead,
		"expires too early": sailHead + "expires = 2026-09-02T14:00:00Z",
		"expires as number": sailHead + "expires = 60",
		"negative":          sailHead + "expires_after = -1",
		"truncated":         ok + "[[prefix_sets]]\nname = \"a\"\nipv4_prefixes = [\"8.8.8.8\",",
		"sets as a table":   ok + "[prefix_sets]\nname = \"a\"",
		"set without name":  ok + "[[prefix_sets]]",
		"set twice":         set("[[prefix_sets]]\nname = \"A\""),
		"service twice":     service("[[services]]\nname = \"BOT\""),
		"name with a space": ok + "[[services]]\nname = \"My Bot\"",
		"name too long":     ok + "[[services]]\nname = \"" + strings.Repeat("a", 129) + `"`,
		"unknown set":       service(`prefix_sets = ["b"]`),
		"set as number":     service(`prefix_sets = [1]`),
		"flag as text":      service(`exhaustive = "true"`),
		"exclusive as text": set(`exclusive = "true"`),
		"prefix as number":  set("ipv4_prefixes = [8]"),
		"prefixes as text":  set(`ipv4_prefixes = "8.8.8.8"`),
		"wrong family":      set(`ipv4_prefixes = ["2606:4700::/44"]`),
		"range":             set(`ipv4_prefixes = ["8.8.8.8-8.8.8.9"]`),
		"private":           set(`ipv4_prefixes = ["10.0.0.0/24"]`),
		"documentation":     set(`ipv4_prefixes = ["192.0.2.0/24"]`),
		"private inside":    set(`ipv4_prefixes = ["192.160.0.0/12"]`),
		"AS112":             set(`ipv6_prefixes = ["2620:4f:8000::/48"]`),
		"everything":        set(`ipv4_prefixes = ["0.0.0.0/0"]`),
		"one bad service":   service(`ipv4_prefixes = ["8.8.8.8", "8.8.8.x"]`),
		"too many":          set("ipv4_prefixes = [" + many + "]\n[[services]]\nname = \"Bot\"\nipv4_prefixes = [\"8.8.8.8\"]"),
	} {
		if _, err := ParseSAIL([]byte(doc)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestSAILExpiry(t *testing.T) {
	now := time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)
	for keys, want := range map[string]time.Duration{
		"expires_after = 3600":                                    time.Hour,
		"expires_after = 99999999999999":                          maxSAILAge,
		"expires = 2026-09-03T02:00:00Z":                          2 * time.Hour,
		"expires = 2099-01-01T00:00:00Z":                          maxSAILAge,
		"expires = 2026-09-03T02:00:00Z\nexpires_after = 3600":    time.Hour, // the earlier one counts
		"expires = 2026-09-03T02:00:00Z\nexpires_after = 1000000": 2 * time.Hour,
	} {
		s, err := ParseSAIL([]byte(sailHead + keys))
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Expires(now).Sub(now); got != want {
			t.Errorf("%s: got %v, want %v", keys, got, want)
		}
	}
	if _, err := parsePublished("https://a.example/.well-known/sail", []byte(sailHead+"expires = 2026-09-02T15:00:00Z"), now); err == nil {
		t.Error("an expired file was accepted")
	}
}

// A file is used until it expires, and not fetched twice in 30 minutes.
func TestSAILRefresh(t *testing.T) {
	const url = "https://lists.example.com/.well-known/sail"
	e := newEnv(t, Config{Pinned: Pins{AddressLists: []string{url}}})
	var hits atomic.Int32
	body := strings.Replace(sailExample, "604800", "3600", 1)
	e.mux.HandleFunc("/.well-known/sail", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		io.WriteString(w, body) // any content type is fine
	})
	step := func(d time.Duration, wantHits int32, loaded bool) {
		t.Helper()
		e.advance(d)
		e.d.refreshAll()
		if hits.Load() != wantHits {
			t.Errorf("got %d fetches, want %d", hits.Load(), wantHits)
		}
		l := e.d.Addresses(url)
		if (l != nil) != loaded || (loaded && l.Check("ExampleBot", netip.MustParseAddr("1.1.1.1")) != Refuted) {
			t.Errorf("after %d fetches: got %v", wantHits, l)
		}
	}
	step(0, 1, true)
	step(29*time.Minute, 1, true)
	step(4*time.Minute, 2, true) // 33 minutes: half of the hour, and a little more

	// A bad file keeps the earlier one until that expires.
	body = "<html>"
	step(34*time.Minute, 3, true)
	step(20*time.Minute, 3, true)
	step(7*time.Minute, 4, false)
	body = sailExample
	step(2*time.Minute, 5, true)
}

func TestIsSAIL(t *testing.T) {
	for url, want := range map[string]bool{
		"https://a.example/.well-known/sail": true, "https://a.example/.well-known/sail/": false,
		"https://a.example/x/.well-known/sail": false, "http://a.example/.well-known/sail": false,
		"https://a.example/list.json": false, "https:///.well-known/sail": false, "": false,
	} {
		if canon.IsSAIL(url) != want {
			t.Errorf("%q: got %v", url, !want)
		}
	}
}

func FuzzSAIL(f *testing.F) {
	f.Add([]byte(sailExample), "ExampleBot", "8.8.8.200")
	f.Add([]byte(sailExample), "Example-Open", "2606:4700:4000::1")
	f.Fuzz(func(t *testing.T, data []byte, agent, addr string) {
		s, err := ParseSAIL(data)
		if err != nil {
			return
		}
		for p, m := range s.prefixes {
			if !IsPublic(p.Addr()) || len(m.sets) == 0 {
				t.Fatalf("bad prefix %s: %+v", p, m)
			}
		}
		a, err := netip.ParseAddr(addr)
		if err != nil || a.Zone() != "" {
			return
		}
		// Find the longest prefix the slow way.
		best := -1
		var rule sailPrefix
		for p, m := range s.prefixes {
			if p.Contains(a) && p.Bits() > best {
				best, rule = p.Bits(), m
			}
		}
		service, known := s.services[strings.ToLower(agent)]
		want := NotListed
		if known && (rule.exclusive || service.exhaustive) {
			want = Refuted
		}
		for _, i := range rule.sets {
			if service.sets[i] {
				want = Listed
			}
		}
		if got := s.Check(agent, a); got != want {
			t.Fatalf("%q from %s: got %d, want %d", agent, a, got, want)
		}
	})
}
