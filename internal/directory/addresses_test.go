package directory

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func prefixes(list ...string) string {
	var b strings.Builder
	for i, p := range list {
		if i > 0 {
			b.WriteByte(',')
		}
		key := "ipv4Prefix"
		if strings.Contains(p, ":") {
			key = "ipv6Prefix"
		}
		fmt.Fprintf(&b, `{%q:%q}`, key, p)
	}
	return `{"creationTime":"2026-12-31T00:00:00.000000","prefixes":[` + b.String() + `]}`
}

func TestAddressList(t *testing.T) {
	l, err := ParseAddressList([]byte(prefixes("9.9.9.0/24", "8.8.8.8/32", "8.8.8.0/25", "8.8.8.200/29", "8.8.8.8/32", "7.7.7.7", "2606:4700::/44", "2a00::1")))
	if err != nil {
		t.Fatal(err)
	}
	if l.Ranges("") != 6 {
		t.Errorf("got %d ranges", l.Ranges(""))
	}
	for addr, want := range map[string]bool{
		"8.8.7.255": false, "8.8.8.0": true, "8.8.8.8": true, "8.8.8.127": true, "8.8.8.128": false,
		"8.8.8.199": false, "8.8.8.200": true, "8.8.8.207": true, "8.8.8.208": false,
		"7.7.7.6": false, "7.7.7.7": true, "7.7.7.8": false, "2a00::1": true, "2a00::2": false,
		"9.9.8.255": false, "9.9.9.255": true, "9.9.10.0": false, "1.1.1.1": false, "255.255.255.255": false,
		"2606:4700::": true, "2606:4700:f:ffff:ffff:ffff:ffff:ffff": true, "2606:4700:10::": false, "2606:46ff::1": false,
	} {
		if got := l.Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: got %v", addr, got)
		}
	}
}

func TestParseAddressListRejects(t *testing.T) {
	many := make([]string, maxPrefixes+1)
	for i := range many {
		many[i] = "8.8.8.8/32"
	}
	for name, data := range map[string]string{
		"junk":            "<html>",
		"no prefixes":     `{}`,
		"empty":           prefixes(),
		"not a prefix":    prefixes("example.com"),
		"zone":            prefixes("2a00::1%eth0"),
		"private address": prefixes("10.0.0.1"),
		"one bad entry":   prefixes("8.8.8.8/32", "8.8.8.x/32"),
		"unknown entry":   `{"prefixes":[{"ipv4Prefix":"8.8.8.8/32"},{"asn":15169}]}`,
		"two in one":      `{"prefixes":[{"ipv4Prefix":"8.8.8.8/32","ipv6Prefix":"2606:4700::/44"}]}`,
		"wrong family":    `{"prefixes":[{"ipv4Prefix":"2606:4700::/44"}]}`,
		"mapped":          prefixes("::ffff:8.8.8.8/128"),
		"everything":      prefixes("0.0.0.0/0"),
		"wide IPv4":       prefixes("8.0.0.0/11"),
		"wide IPv6":       prefixes("2600::/27"),
		"private":         prefixes("10.0.0.0/24"),
		"loopback":        prefixes("127.0.0.1/32"),
		"local IPv6":      prefixes("fd00::/64"),
		"private inside":  prefixes("192.160.0.0/12"),
		"NAT64":           prefixes("64:ff9b::808:808/128"),
		"too many":        prefixes(many...),
		"too large":       prefixes("8.8.8.8/32") + strings.Repeat(" ", maxAddressList),
	} {
		if _, err := ParseAddressList([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestAddresses(t *testing.T) {
	const url = "https://lists.example.com/list"
	e := newEnv(t, Config{Pinned: Pins{AddressLists: []string{url}}})
	var hits atomic.Int32
	body, status := prefixes("8.8.8.0/24"), 200
	e.mux.HandleFunc("/list", func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Cache-Control", "max-age=3600")
		w.WriteHeader(status)
		io.WriteString(w, body)
	})
	has := func(addr string) bool {
		l := e.d.Addresses(url)
		return l != nil && l.Check("", netip.MustParseAddr(addr)) == Listed
	}
	wantHits := func(n int32) {
		t.Helper()
		if hits.Load() != n {
			t.Errorf("got %d fetches, want %d", hits.Load(), n)
		}
	}

	if e.d.Addresses(url) != nil || e.d.Addresses("https://other.example.com/") != nil {
		t.Error("a list is there before any fetch")
	}
	wantHits(0) // a lookup never fetches
	e.d.refreshAll()
	e.d.refreshAll()
	wantHits(1)
	if !has("8.8.8.8") || has("9.9.9.9") {
		t.Error("wrong list")
	}

	e.advance(70 * time.Minute)
	body = prefixes("9.9.9.0/24")
	e.d.refreshAll()
	wantHits(2)
	if has("8.8.8.8") || !has("9.9.9.9") {
		t.Error("the list was not replaced")
	}

	// A bad or missing list keeps the earlier one, but not forever.
	for i, change := range []func(){func() { body = "<html>" }, func() { status = 500 }} {
		change()
		e.advance(70 * time.Minute)
		e.d.refreshAll()
		e.d.refreshAll()
		wantHits(int32(3 + i))
		if !has("9.9.9.9") {
			t.Error("a failed fetch lost the list")
		}
	}
	e.advance(maxListAge)
	if e.d.Addresses(url) != nil {
		t.Error("an old list is still used")
	}

	e.d.pinLists(nil)
	e.advance(time.Hour)
	e.d.refreshAll()
	wantHits(4)
}

// The guard covers these fetches too.
func TestAddressListsAreGuarded(t *testing.T) {
	e := newEnv(t, Config{})
	reached := false
	e.mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/list", http.StatusFound) })
	e.mux.HandleFunc("/list", func(w http.ResponseWriter, _ *http.Request) {
		reached = true
		io.WriteString(w, prefixes("8.8.8.0/24"))
	})
	urls := []string{"https://a.example.com/redirect", "http://a.example.com/list", "https://inside.example.com/list"}
	public := e.guard.lookup
	e.guard.lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
		if host == "inside.example.com" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return public(ctx, host)
	}
	e.d.pinLists(urls)
	e.d.refreshAll()
	for _, u := range urls {
		if e.d.Addresses(u) != nil {
			t.Errorf("%s was fetched", u)
		}
	}
	if reached {
		t.Error("the server was reached")
	}
}

func FuzzAddressList(f *testing.F) {
	f.Add([]byte(prefixes("8.8.8.0/24", "2606:4700::/44")), "8.8.8.8")
	f.Add([]byte(prefixes("8.8.8.0/24", "8.8.8.8/32", "8.8.9.0/24")), "8.8.8.255")
	f.Fuzz(func(t *testing.T, data []byte, addr string) {
		l, err := ParseAddressList(data)
		if err != nil {
			return
		}
		for i, r := range l.ranges {
			if r.last.Less(r.first) || !l.Contains(r.first) || !l.Contains(r.last) {
				t.Fatalf("bad range %v", r)
			}
			if i > 0 && !l.ranges[i-1].last.Less(r.first) {
				t.Fatalf("ranges overlap: %v", l.ranges)
			}
		}
		a, err := netip.ParseAddr(addr)
		if err != nil || a.Zone() != "" {
			return
		}
		want := false
		for _, r := range l.ranges {
			want = want || (a.Compare(r.first) >= 0 && a.Compare(r.last) <= 0)
		}
		if l.Contains(a) != want {
			t.Fatalf("%s: want %v in %v", a, want, l.ranges)
		}
	})
}
