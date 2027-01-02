package directory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
)

// Operators publish the addresses that their agents use. There are two formats.
// SAIL files are in sail.go. The others are JSON:
//
//	{"creationTime": "...", "prefixes": [{"ipv4Prefix": "192.0.2.0/24"}, {"ipv6Prefix": "2001:db8::/32"}]}
//
// Amazon writes single addresses without a length.
//
// Lists are fetched only in the background. The URLs come from the registry, and
// never from a request.

const (
	maxAddressList = 1 << 20
	maxPrefixes    = 10_000
	minListTTL     = 30 * time.Minute
	maxListTTL     = 24 * time.Hour
	// maxListAge is how long a list is used when newer ones cannot be fetched.
	// Operators give up addresses, and someone else then gets them.
	maxListAge = 7 * 24 * time.Hour

	// A list with a wider prefix is refused. No operator needs one, and it would
	// prove the sender for a large part of the internet.
	minBits4 = 12
	minBits6 = 28
)

// Addresses is what an operator publishes at one URL. It is immutable.
type Addresses interface {
	// Check says whether the operator's agent with this name in User-Agent sends
	// from a. A mapped IPv4 address must be unmapped first.
	Check(agent string, a netip.Addr) Answer
	// Ranges returns how many ranges the agent sends from.
	Ranges(agent string) int
}

// Answer is the result of a check.
type Answer int

const (
	NotListed Answer = iota // says nothing: the list can be incomplete
	Listed
	Refuted // the operator says that its agent does not send from there
)

// AddressList is a set of public addresses, for every agent that uses it.
type AddressList struct {
	ranges []addrRange // sorted, without overlaps
}

type addrRange struct{ first, last netip.Addr }

// ParseAddressList reads a list. It refuses the whole list if any prefix is
// invalid, too wide or not public.
func ParseAddressList(data []byte) (*AddressList, error) {
	if len(data) > maxAddressList {
		return nil, errors.New("the address list is too large")
	}
	var f struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("address list: %w", err)
	}
	if len(f.Prefixes) == 0 || len(f.Prefixes) > maxPrefixes {
		return nil, fmt.Errorf("the address list has %d prefixes", len(f.Prefixes))
	}
	l := &AddressList{ranges: make([]addrRange, 0, len(f.Prefixes))}
	for _, e := range f.Prefixes {
		text, want4 := e.IPv4, true
		if text == "" {
			text, want4 = e.IPv6, false
		} else if e.IPv6 != "" {
			return nil, errors.New("an entry in the address list has two prefixes")
		}
		p, err := parsePrefix(text, want4)
		if err != nil {
			return nil, fmt.Errorf("address list: %w", err)
		}
		l.ranges = append(l.ranges, addrRange{p.Addr(), lastAddr(p)})
	}
	slices.SortFunc(l.ranges, func(a, b addrRange) int { return a.first.Compare(b.first) })
	merged := l.ranges[:1]
	for _, r := range l.ranges[1:] {
		// Prefixes are disjoint or nested, so an overlapping one is inside.
		if top := merged[len(merged)-1]; r.first.Compare(top.last) > 0 {
			merged = append(merged, r)
		}
	}
	l.ranges = merged
	return l, nil
}

// parsePrefix reads a prefix or one address, and clears the bits after the prefix.
// It refuses one that is too wide or not wholly public.
func parsePrefix(text string, want4 bool) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(text)
	if err != nil {
		if a, aerr := netip.ParseAddr(text); aerr == nil && a.Zone() == "" {
			p, err = netip.PrefixFrom(a, a.BitLen()), nil
		}
	}
	if err != nil {
		return p, err
	}
	if p.Addr().Is4() != want4 || p.Addr().Is4In6() {
		return p, fmt.Errorf("the prefix %s has the wrong address family", p)
	}
	if (want4 && p.Bits() < minBits4) || (!want4 && p.Bits() < minBits6) {
		return p, fmt.Errorf("the prefix %s is too wide", p)
	}
	p = p.Masked()
	if !isPublicPrefix(p) {
		return p, fmt.Errorf("the prefix %s is not public", p)
	}
	return p, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Contains reports whether a is in the list. A mapped IPv4 address must be
// unmapped first.
func (l *AddressList) Contains(a netip.Addr) bool {
	i, found := slices.BinarySearchFunc(l.ranges, a, func(r addrRange, a netip.Addr) int { return r.first.Compare(a) })
	return found || (i > 0 && a.Compare(l.ranges[i-1].last) <= 0)
}

// Check implements Addresses. A list of this kind never refutes a claim.
func (l *AddressList) Check(_ string, a netip.Addr) Answer {
	if l.Contains(a) {
		return Listed
	}
	return NotListed
}

// Ranges implements Addresses.
func (l *AddressList) Ranges(string) int { return len(l.ranges) }

// FetchAddresses requests one list through the SSRF guard, without a cache. The
// registry tool uses it.
func FetchAddresses(ctx context.Context, url string) (Addresses, error) {
	f := newFetcher(newGuard(), time.Now)
	defer f.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, backgroundTimeout)
	defer cancel()
	got, err := f.fetchAddresses(ctx, url)
	return got.Addresses, err
}

// maxPage is enough for the documentation pages that operators serve.
const maxPage = 4 << 20

// FetchPage requests a web page through the SSRF guard. The registry tool uses it
// to read the evidence for an entry.
func FetchPage(ctx context.Context, url string) ([]byte, error) {
	f := newFetcher(newGuard(), time.Now)
	defer f.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, backgroundTimeout)
	defer cancel()
	_, body, err := f.get(ctx, url, "text/html", maxPage)
	return body, err
}

// published is what was read from one URL.
type published struct {
	Addresses
	refresh, expires time.Time
}

func (f *fetcher) fetchAddresses(ctx context.Context, url string) (published, error) {
	accept, size := "application/json", int64(maxAddressList)
	if canon.IsSAIL(url) {
		accept, size = "application/sail+toml", maxSAIL
	}
	header, body, err := f.get(ctx, url, accept, size)
	if err != nil {
		return published{}, err
	}
	now := f.now()
	got, err := parsePublished(url, body, now)
	if err != nil {
		return published{}, &fetchError{err: err}
	}
	// Half of the time left gives one more try before the end.
	ttl, _ := lifetime(header, now)
	got.refresh = now.Add(min(max(min(ttl, got.expires.Sub(now)/2), minListTTL), maxListTTL))
	return got, nil
}

// parsePublished reads the format that belongs to url.
func parsePublished(url string, body []byte, now time.Time) (published, error) {
	if canon.IsSAIL(url) {
		s, err := ParseSAIL(body)
		if err != nil {
			return published{}, err
		}
		expires := s.Expires(now)
		if !now.Before(expires) {
			return published{}, errors.New("the SAIL file has expired")
		}
		return published{Addresses: s, expires: expires}, nil
	}
	l, err := ParseAddressList(body)
	if err != nil {
		return published{}, err
	}
	return published{Addresses: l, expires: now.Add(maxListAge)}, nil
}

// listEntry is one address list. The maintenance loop owns the fields other than
// list.
type listEntry struct {
	url      string
	list     atomic.Pointer[published]
	next     time.Time
	failures int
}

// Addresses returns the current list for a URL from the registry, or nil if it
// is not loaded. It never waits.
func (d *Directory) Addresses(url string) Addresses {
	e := (*d.lists.Load())[url]
	if e == nil {
		return nil
	}
	if l := e.list.Load(); l != nil && d.now().Before(l.expires) {
		return l.Addresses
	}
	return nil
}

// SetAddresses stores the content of a pinned list as if it had been fetched. Only
// tests use it.
func (d *Directory) SetAddresses(url string, data []byte) error {
	e := (*d.lists.Load())[url]
	if e == nil {
		return errors.New("the address list is not in the registry, or not in use")
	}
	l, err := parsePublished(url, data, d.now())
	if err != nil {
		return err
	}
	e.list.Store(&l)
	return nil
}

// pinLists makes urls the address lists to keep loaded.
func (d *Directory) pinLists(urls []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := make(map[string]*listEntry, len(urls))
	old := d.lists.Load()
	for _, u := range urls {
		if old != nil && (*old)[u] != nil {
			next[u] = (*old)[u]
		} else {
			next[u] = &listEntry{url: u}
		}
	}
	d.lists.Store(&next)
}

// refreshLists fetches every list that is due and waits for the fetches to end.
// Only the maintenance loop calls it. The registry limits the number of lists,
// so they do not count toward the limits on fetches that requests cause.
func (d *Directory) refreshLists() {
	now := d.now()
	slots := make(chan struct{}, preloadWorkers)
	var wg sync.WaitGroup
	for _, e := range *d.lists.Load() {
		if now.Before(e.next) {
			continue
		}
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			d.refreshList(e)
		})
	}
	wg.Wait()
}

func (d *Directory) refreshList(e *listEntry) {
	ctx, cancel := context.WithTimeout(d.ctx, backgroundTimeout)
	defer cancel()
	l, err := d.fetcher.fetchAddresses(ctx, e.url)
	if d.ctx.Err() != nil {
		return
	}
	now := d.now()
	if err != nil {
		delay := min(time.Minute<<min(e.failures, 5), minListTTL)
		e.failures++
		var fe *fetchError
		if errors.As(err, &fe) {
			delay = max(delay, min(fe.retryAfter, maxRetryAfter))
		}
		if old := e.list.Load(); canon.IsSAIL(e.url) && old != nil && now.Before(old.expires) {
			// Draft-kelley-webbotauth-sail-00 section 5: a file that has not expired
			// is not fetched again within 30 minutes.
			delay = max(delay, min(minListTTL, old.expires.Sub(now)))
		}
		e.next = now.Add(delay)
		d.log.LogAttrs(d.ctx, slog.LevelWarn, "address list fetch failed",
			slog.String("url", e.url), slog.String("error", err.Error()), slog.Time("next_try", e.next))
		return
	}
	e.failures = 0
	e.next = l.refresh.Add(rand.N(l.refresh.Sub(now) / 10))
	e.list.Store(&l)
	d.log.LogAttrs(d.ctx, slog.LevelDebug, "address list fetched", slog.String("url", e.url), slog.Time("expires", l.expires))
}
