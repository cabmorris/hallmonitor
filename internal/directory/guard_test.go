package directory

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
)

func TestIsPublic(t *testing.T) {
	for class, addrs := range map[string][]string{
		"private":           {"10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "fc00::1", "fd12:3456::1"},
		"loopback":          {"127.0.0.1", "127.255.255.254", "::1"},
		"link-local":        {"169.254.169.254", "169.254.0.1", "fe80::1"},
		"multicast":         {"224.0.0.1", "239.255.255.250", "ff02::1", "ff0e::1"},
		"unspecified":       {"0.0.0.0", "0.1.2.3", "::"},
		"shared":            {"100.64.0.1", "100.127.255.255"},
		"broadcast":         {"255.255.255.255", "240.0.0.1"},
		"special":           {"192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "192.88.99.1"},
		"special v6":        {"2001::1", "2001:db8::1", "3fff::1", "100::1", "fec0::1", "5f00::1"},
		"v4 in v6":          {"::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1"},
		"6to4 and NAT64":    {"2002:7f00:1::", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe", "64:ff9b:1::7f00:1"},
		"zone":              {"fe80::1%en0", "2606:4700::1%en0"},
		"cloud metadata v6": {"fd00:ec2::254"},
	} {
		for _, a := range addrs {
			if isPublic(netip.MustParseAddr(a)) {
				t.Errorf("%s: %s must be blocked", class, a)
			}
		}
	}
	for _, a := range []string{"1.1.1.1", "172.32.0.1", "100.128.0.1", "93.184.215.14", "2606:4700:4700::1111", "::ffff:1.1.1.1", "64:ff9b::101:101"} {
		if !isPublic(netip.MustParseAddr(a)) {
			t.Errorf("%s must be allowed", a)
		}
	}
	if isPublic(netip.Addr{}) {
		t.Error("the zero address must be blocked")
	}
}

func fetchWith(t *testing.T, g *guard, raw string) error {
	t.Helper()
	u, err := canon.Dictionary(raw)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = newFetcher(g, time.Now).fetch(ctx, u)
	return err
}

// These use the real resolver and dialer against a listener that would answer.
func TestGuardBlocksLocalServer(t *testing.T) {
	hit := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	for _, host := range []string{"127.0.0.1", "localhost", "[::1]", "[::ffff:127.0.0.1]", "0.0.0.0"} {
		if err := fetchWith(t, newGuard(), "https://"+host+":"+port+"/k"); !errors.Is(err, errBlocked) {
			t.Errorf("%s: got %v, want errBlocked", host, err)
		}
	}

	// DNS rebinding: the name resolves to a public address when checked and to
	// a loopback address when dialed.
	g := newGuard()
	g.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1")}, nil
	}
	if err := fetchWith(t, g, "https://localhost:"+port+"/k"); !errors.Is(err, errBlocked) {
		t.Errorf("rebinding: got %v, want errBlocked", err)
	}
	if hit {
		t.Error("a request reached the local server")
	}
}

func TestGuardChecksEveryAddress(t *testing.T) {
	g := newGuard()
	g.lookup = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("10.0.0.1")}, nil
	}
	g.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("dialed a host with a private address")
		return nil, errors.New("no")
	}
	if err := fetchWith(t, g, "https://mixed.example/k"); !errors.Is(err, errBlocked) {
		t.Errorf("got %v, want errBlocked", err)
	}
	g.lookup = func(context.Context, string) ([]netip.Addr, error) { return nil, nil }
	if err := fetchWith(t, g, "https://none.example/k"); err == nil {
		t.Error("no error for a host without addresses")
	}
}

func TestCheckConnect(t *testing.T) {
	for _, tt := range []struct {
		network, address string
		ok               bool
	}{
		{"tcp4", "1.1.1.1:443", true},
		{"tcp6", "[2606:4700::1111]:443", true},
		{"tcp4", "127.0.0.1:443", false},
		{"tcp6", "[::1]:443", false},
		{"udp4", "1.1.1.1:443", false},
		{"unix", "/tmp/sock", false},
		{"tcp4", "name:443", false},
	} {
		if err := checkConnect(context.Background(), tt.network, tt.address, nil); (err == nil) != tt.ok {
			t.Errorf("%s %s: got %v", tt.network, tt.address, err)
		}
	}
}

func TestTransportIgnoresProxy(t *testing.T) {
	if newGuard().transport().Proxy != nil {
		t.Error("a proxy would bypass the address checks")
	}
}
