package named

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestTokens(t *testing.T) {
	for ua, want := range map[string][]string{
		"":      nil,
		" ;/ ":  nil,
		"Bot-A": {"Bot-A"},
		"Mozilla/5.0 (compatible; ExampleBot/1.0; +https://a.example/bot)": {"Mozilla", "5", "0", "compatible", "ExampleBot", "1", "0", "https", "a", "example", "bot"},
		"NotExampleBot ExampleBot_2":                                       {"NotExampleBot", "ExampleBot_2"},
		"ExampleBot" + strings.Repeat(" ", maxUserAgent):                   nil,
	} {
		if got := slices.Collect(Tokens(ua)); !slices.Equal(got, want) {
			t.Errorf("%q: got %q", ua, got)
		}
	}
	for range Tokens("a b") {
		break // stopping early must not panic
	}
}

func prefixes(t testing.TB, list ...string) (out []netip.Prefix) {
	t.Helper()
	for _, s := range list {
		p, err := ParseProxy(s)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func TestClientAddr(t *testing.T) {
	proxies := []string{"10.0.0.0/8", "169.254.1.1", "fd00::/8"}
	for name, tt := range map[string]struct {
		remote  string
		trusted []string
		xff     []string
		want    string
	}{
		"direct":                    {"8.8.8.8:1234", nil, nil, "8.8.8.8"},
		"direct IPv6":               {"[2606:4700::1]:1234", nil, nil, "2606:4700::1"},
		"mapped":                    {"[::ffff:8.8.8.8]:1234", nil, nil, "8.8.8.8"},
		"zone":                      {"[fe80::1%en0]:1234", nil, nil, "fe80::1"},
		"header without the option": {"8.8.8.8:1", nil, []string{"9.9.9.9"}, "8.8.8.8"},
		"header from a stranger":    {"8.8.8.8:1", proxies, []string{"9.9.9.9"}, "8.8.8.8"},
		"one proxy":                 {"10.0.0.1:1", proxies, []string{"8.8.8.8"}, "8.8.8.8"},
		"mapped proxy":              {"[::ffff:10.0.0.1]:1", proxies, []string{"8.8.8.8"}, "8.8.8.8"},
		"forged entry":              {"10.0.0.1:1", proxies, []string{"9.9.9.9, 8.8.8.8"}, "8.8.8.8"},
		"forged line":               {"10.0.0.1:1", proxies, []string{"9.9.9.9", "8.8.8.8"}, "8.8.8.8"},
		"two proxies":               {"10.0.0.1:1", proxies, []string{"9.9.9.9, 8.8.8.8,169.254.1.1"}, "8.8.8.8"},
		"proxies on two lines":      {"[fd00::1]:1", proxies, []string{"9.9.9.9, 8.8.8.8", "10.1.1.1"}, "8.8.8.8"},
		"with a port":               {"10.0.0.1:1", proxies, []string{"8.8.8.8:99"}, "8.8.8.8"},
		"IPv6 with a port":          {"10.0.0.1:1", proxies, []string{"[2606:4700::1]:99"}, "2606:4700::1"},
		"no header":                 {"10.0.0.1:1", proxies, nil, ""},
		"only proxies":              {"10.0.0.1:1", proxies, []string{"10.0.0.2"}, ""},
		"unreadable entry":          {"10.0.0.1:1", proxies, []string{"8.8.8.8, unknown"}, ""},
		"empty entry":               {"10.0.0.1:1", proxies, []string{"8.8.8.8,"}, ""},
		"too many hops":             {"10.0.0.1:1", proxies, []string{"8.8.8.8" + strings.Repeat(",10.0.0.1", maxHops)}, ""},
		"everything trusted":        {"10.0.0.1:1", []string{"0.0.0.0/0"}, []string{"8.8.8.8"}, ""},
		"unix socket":               {"@", proxies, []string{"8.8.8.8"}, ""},
		"no address":                {"", proxies, []string{"8.8.8.8"}, ""},
	} {
		r := &http.Request{RemoteAddr: tt.remote, Header: http.Header{"X-Forwarded-For": tt.xff}}
		got := ClientAddr(r, prefixes(t, tt.trusted...))
		if want, _ := netip.ParseAddr(tt.want); got != want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestParseProxy(t *testing.T) {
	for s, want := range map[string]string{
		"10.1.2.3/8": "10.0.0.0/8", "10.1.2.3": "10.1.2.3/32", "::1": "::1/128", "::ffff:10.0.0.0/104": "10.0.0.0/8", "::ffff:10.0.0.1": "10.0.0.1/32",
	} {
		if p, err := ParseProxy(s); err != nil || p.String() != want {
			t.Errorf("%s: got %v, %v", s, p, err)
		}
	}
	for _, s := range []string{"", "proxy", "10.0.0.0/33", "10.0.0.1:80", "::ffff:0.0.0.0/90"} {
		if _, err := ParseProxy(s); err == nil {
			t.Errorf("%q: no error", s)
		}
	}
}

// Whatever a client sends, the address must be one that the trusted proxy
// appended, or unknown.
func FuzzClientAddr(f *testing.F) {
	f.Add("9.9.9.9", "ExampleBot/1.0")
	f.Add("9.9.9.9, 10.0.0.1,[::1]:4", "a b/c")
	trusted := prefixes(f, "10.0.0.0/8")
	f.Fuzz(func(t *testing.T, forged, ua string) {
		r := &http.Request{RemoteAddr: "10.0.0.1:1", Header: http.Header{"X-Forwarded-For": {forged + ", 8.8.8.8"}}}
		if got := ClientAddr(r, trusted); got != netip.MustParseAddr("8.8.8.8") {
			t.Fatalf("a client chose its address: %v", got)
		}
		r.Header["X-Forwarded-For"] = []string{forged}
		ClientAddr(r, trusted)
		r.RemoteAddr = forged
		ClientAddr(r, trusted)
		for tok := range Tokens(ua) {
			if tok == "" || !strings.Contains(ua, tok) {
				t.Fatalf("got token %q from %q", tok, ua)
			}
		}
	})
}
