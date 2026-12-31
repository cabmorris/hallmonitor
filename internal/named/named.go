// Package named reads what a request without a signature says about its sender: the
// products in its User-Agent, and the address it came from.
//
// The rules are in PLAN.md section 7. Both inputs are attacker-controlled.
package named

import (
	"errors"
	"iter"
	"net/http"
	"net/netip"
	"strings"

	"github.com/cabmorris/hallmonitor/internal/yearbook"
)

const (
	// maxUserAgent is the longest User-Agent that is read. A longer one names
	// nobody.
	maxUserAgent = 2048
	// maxHops is how many X-Forwarded-For entries are read, from the right.
	maxHops = 32
)

// Tokens returns the words of a User-Agent that could be product names, in
// order. It matches whole words, so NotExampleBot does not name ExampleBot.
func Tokens(userAgent string) iter.Seq[string] {
	return func(yield func(string) bool) {
		if len(userAgent) > maxUserAgent {
			return
		}
		start := 0
		for i := 0; i <= len(userAgent); i++ {
			if i < len(userAgent) && yearbook.IsTokenByte(userAgent[i]) {
				continue
			}
			if i > start && !yield(userAgent[start:i]) {
				return
			}
			start = i + 1
		}
	}
}

// ClientAddr returns the address of the client that sent r, or the zero Addr if
// it cannot be known.
//
// That is the address of the connection, unless it belongs to a trusted proxy.
// Each proxy appends the address it received the request from to
// X-Forwarded-For. So the client is the last entry that is not a trusted proxy
// itself, and a client can forge only the entries before it.
func ClientAddr(r *http.Request, trusted []netip.Prefix) netip.Addr {
	addr := parseAddr(r.RemoteAddr)
	if !addr.IsValid() || !contains(trusted, addr) {
		return addr
	}
	lines := r.Header["X-Forwarded-For"]
	hops := 0
	for i := len(lines) - 1; i >= 0; i-- {
		for rest, more := lines[i], true; more; {
			var entry string
			if j := strings.LastIndexByte(rest, ','); j >= 0 {
				rest, entry = rest[:j], rest[j+1:]
			} else {
				entry, more = rest, false
			}
			if hops++; hops > maxHops {
				return netip.Addr{}
			}
			addr := parseAddr(strings.TrimSpace(entry))
			if !addr.IsValid() || !contains(trusted, addr) {
				return addr // an entry that cannot be read hides the client
			}
		}
	}
	return netip.Addr{} // every hop is a proxy
}

// parseAddr reads an address with an optional port. Some proxies add one.
func parseAddr(s string) netip.Addr {
	addr, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}
		}
		addr = ap.Addr()
	}
	return addr.Unmap().WithZone("")
}

func contains(prefixes []netip.Prefix, a netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ParseProxy reads a trusted proxy: a prefix, or one address.
func ParseProxy(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return netip.Prefix{}, errors.New("the prefix mixes IPv4 and IPv6")
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}
