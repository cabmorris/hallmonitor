package directory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"syscall"
	"time"
)

// The SSRF guard. Agent URLs come from requests, so a fetch must never reach an
// internal service. Addresses are checked twice: after DNS resolution, and
// again when each socket connects. The second check covers a name that resolves
// differently the second time. There is no option to turn the guard off.

// errBlocked reports a host with an address that must not be contacted.
var errBlocked = errors.New("address is not public")

// blockedPrefixes lists the special-purpose ranges that netip's own predicates
// do not cover (IANA IPv4 and IPv6 special-purpose address registries).
var blockedPrefixes = parsePrefixes(
	"0.0.0.0/8",       // this network
	"100.64.0.0/10",   // carrier-grade NAT, used inside some clouds
	"192.0.0.0/24",    // IETF protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relay
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"240.0.0.0/4",     // reserved, and broadcast
	"2001::/23",       // IETF protocol assignments, including Teredo
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4, which embeds an IPv4 address
	"3fff::/20",       // documentation
)

var (
	globalUnicast6 = netip.MustParsePrefix("2000::/3")
	nat64          = netip.MustParsePrefix("64:ff9b::/96")
)

func parsePrefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// IsPublic reports whether addr is an ordinary address on the public internet.
func IsPublic(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Zone() != "" {
		return false
	}
	addr = addr.Unmap()
	if nat64.Contains(addr) {
		// On an IPv6-only network, DNS64 gives IPv4 hosts these addresses. The
		// IPv4 address that the packet will reach is in the last four bytes.
		b := addr.As16()
		return IsPublic(netip.AddrFrom4([4]byte(b[12:])))
	}
	if addr.Is6() && !globalUnicast6.Contains(addr) {
		return false // unique local, link-local, multicast, loopback and the rest
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// isPublicPrefix reports whether every address in p is public. IsPublic on both
// ends is not enough, because a special range can be between them.
func isPublicPrefix(p netip.Prefix) bool {
	if !IsPublic(p.Addr()) || !IsPublic(lastAddr(p)) {
		return false
	}
	return !slices.ContainsFunc(unlistable, p.Overlaps)
}

// unlistable holds blockedPrefixes, the ranges that netip's predicates cover and
// that are not at either end of an allowed prefix, and those from which no single
// operator sends (draft-kelley-webbotauth-sail-00 section 4.4.2).
var unlistable = append(parsePrefixes(
	"10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", // private and multicast
	"64:ff9b::/96",                                            // NAT64
	"192.31.196.0/24", "192.175.48.0/24", "2620:4f:8000::/48", // AS112
	"192.52.193.0/24", // AMT
), blockedPrefixes...)

// checkConnect runs before each socket connects, with the address in use.
func checkConnect(_ context.Context, network, address string, _ syscall.RawConn) error {
	if network != "tcp4" && network != "tcp6" {
		return fmt.Errorf("%w: network %s", errBlocked, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return err
	}
	if !IsPublic(ap.Addr()) {
		return fmt.Errorf("%w: %s", errBlocked, ap.Addr())
	}
	return nil
}

// guard makes guarded connections. Tests replace its fields to reach a local
// server through a public address.
type guard struct {
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
}

func newGuard() *guard {
	d := &net.Dialer{ControlContext: checkConnect, FallbackDelay: 100 * time.Millisecond}
	return &guard{
		lookup: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		},
		dial: d.DialContext,
	}
}

// dialContext refuses a host if any of its addresses is not public.
func (g *guard) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addrs, err := g.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%s has no addresses", host)
	}
	for _, a := range addrs {
		if !IsPublic(a) {
			return nil, fmt.Errorf("%w: %s is %s", errBlocked, host, a)
		}
	}
	return g.dial(ctx, network, address)
}

func (g *guard) transport() *http.Transport {
	return &http.Transport{
		Proxy:                  nil, // a proxy would resolve names out of the guard's sight
		DialContext:            g.dialContext,
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true, // each fetch gets its own checks
		DisableCompression:     true, // see fetcher.fetch
		MaxResponseHeaderBytes: 32 << 10,
	}
}
