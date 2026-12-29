package canon

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestDictionary(t *testing.T) {
	tests := []struct{ in, key, id string }{
		{"https://a.test", "https://a.test/", ""},
		{"https://a.test/", "https://a.test/", ""},
		{"HTTPS://A.Test/Keys", "https://a.test/Keys", ""},
		{"https://a.test:443/k", "https://a.test/k", ""},
		{"https://a.test:/k", "https://a.test/k", ""},
		{"https://a.test:08443/k", "https://a.test:8443/k", ""},
		{"https://a.test/%7eb%2fc%c3%a9", "https://a.test/~b%2Fc%C3%A9", ""},
		{"https://a.test/a/./b/../c", "https://a.test/a/c", ""},
		{"https://a.test/a/b/..", "https://a.test/a/", ""},
		{"https://a.test/a/.", "https://a.test/a/", ""},
		{"https://a.test/../../x", "https://a.test/x", ""},
		{"https://a.test/%2e%2E/x", "https://a.test/x", ""},
		{"https://a.test//x", "https://a.test//x", ""},
		{"https://a.test/k?v=%7e/../1", "https://a.test/k?v=~/../1", "https://a.test/k"},
		{"https://a.test?v=1", "https://a.test/?v=1", "https://a.test/"},
		{"https://a.test/k?", "https://a.test/k?", "https://a.test/k"},
		{"https://[2001:DB8:0::1]:8443/k", "https://[2001:db8::1]:8443/k", ""},
	}
	for _, tt := range tests {
		u, err := Dictionary(tt.in)
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if tt.id == "" {
			tt.id = tt.key
		}
		if u.Key != tt.key || u.ID != tt.id || u.Fetch != tt.in {
			t.Errorf("%s: got %+v, want key %s, id %s", tt.in, u, tt.key, tt.id)
		}
	}
}

func TestLegacy(t *testing.T) {
	tests := []struct{ in, fetch, id string }{
		{"https://a.test", "https://a.test" + WellKnownPath, "https://a.test" + WellKnownPath},
		{"https://A.test:443", "https://A.test:443" + WellKnownPath, "https://a.test" + WellKnownPath},
		{"https://a.test?v=1", "https://a.test" + WellKnownPath + "?v=1", "https://a.test" + WellKnownPath},
		{"https://a.test/", "https://a.test/", "https://a.test/"},
		{"https://a.test/k", "https://a.test/k", "https://a.test/k"},
	}
	for _, tt := range tests {
		u, err := Legacy(tt.in)
		if err != nil {
			t.Errorf("%s: %v", tt.in, err)
			continue
		}
		if u.Fetch != tt.fetch || u.ID != tt.id {
			t.Errorf("%s: got %+v, want fetch %s, id %s", tt.in, u, tt.fetch, tt.id)
		}
	}
}

func TestInvalid(t *testing.T) {
	for _, in := range []string{
		"", "https", "https:", "https://", "https:///k", "http://a.test", "//a.test", "a.test", "data:,x",
		"https://user@a.test/", "https://a.test@b.test/", "https://a.test/#f", "https://a.test#f",
		"https://a.test/a b", "https://a.test\\@b.test/", "https://a.test/\\", "https://a.test/%", "https://a.test/%4",
		"https://a.test/%zz", "https://a%2etest/", "https://a.test:0/", "https://a.test:65536/", "https://a.test:x/",
		"https://a.test:+1/", "https://a.test:1:2/", "https://[::1", "https://[::1]x/", "https://[1.2.3.4]/",
		"https://[fe80::1%25en0]/", "https://é.test/", "https://a.test/é", "https://a.test/\n", "https://a.test/?a[b]",
		"https://a.test/" + strings.Repeat("x", MaxLength),
		"https://" + strings.Repeat("x", 255) + "/",
	} {
		if u, err := Dictionary(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: got %+v, %v, want ErrInvalid", in, u, err)
		}
		if _, err := Legacy(in); !errors.Is(err, ErrInvalid) {
			t.Errorf("legacy %q: got %v, want ErrInvalid", in, err)
		}
	}
}

// FuzzCanon checks that canonicalization is idempotent and that it agrees with
// net/url on the host, because net/http connects to the host net/url reports.
func FuzzCanon(f *testing.F) {
	for _, s := range []string{
		"https://a.test", "HTTPS://A.test:443/%7e/../b?q=%41", "https://[::1]:8443/x", "https://a.test/a/b/../..//.",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		for _, parse := range []func(string) (URL, error){Dictionary, Legacy} {
			u, err := parse(raw)
			if err != nil {
				continue
			}
			again, err := Dictionary(u.Key)
			if err != nil && len(u.Key) > MaxLength {
				continue
			}
			if err != nil || again.Key != u.Key || again.ID != u.ID {
				t.Fatalf("%q: not idempotent: %+v then %+v, %v", raw, u, again, err)
			}
			fetch, err := url.Parse(u.Fetch)
			if err != nil {
				t.Fatalf("%q: net/url rejects the fetch URL: %v", raw, err)
			}
			key, err := url.Parse(u.Key)
			if err != nil {
				t.Fatalf("%q: net/url rejects the key: %v", raw, err)
			}
			if strings.Contains(raw, "[") {
				continue // net/url keeps the sender's IPv6 spelling
			}
			if !strings.EqualFold(fetch.Hostname(), key.Hostname()) || fetch.User != nil {
				t.Fatalf("%q: host %q does not match %q", raw, fetch.Host, key.Host)
			}
		}
	})
}

func BenchmarkDictionary(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Dictionary("https://signature-agent.test/jwks.json"); err != nil {
			b.Fatal(err)
		}
	}
}
