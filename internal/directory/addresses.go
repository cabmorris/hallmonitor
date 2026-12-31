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
)

// Operators publish the addresses that their agents use. The format is JSON:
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

// AddressList is a set of public addresses. It is immutable.
type AddressList struct {
	ranges  []addrRange // sorted, without overlaps
	fetched time.Time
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
		p, err := netip.ParsePrefix(text)
		if err != nil {
			if a, aerr := netip.ParseAddr(text); aerr == nil && a.Zone() == "" {
				p, err = netip.PrefixFrom(a, a.BitLen()), nil
			}
		}
		if err != nil {
			return nil, fmt.Errorf("address list: %w", err)
		}
		if p.Addr().Is4() != want4 || p.Addr().Is4In6() {
			return nil, fmt.Errorf("the prefix %s has the wrong address family", p)
		}
		if (want4 && p.Bits() < minBits4) || (!want4 && p.Bits() < minBits6) {
			return nil, fmt.Errorf("the prefix %s is too wide", p)
		}
		r := addrRange{p.Masked().Addr(), lastAddr(p)}
		if !IsPublic(r.first) || !IsPublic(r.last) {
			return nil, fmt.Errorf("the prefix %s is not public", p)
		}
		l.ranges = append(l.ranges, r)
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

// Len returns the number of separate ranges.
func (l *AddressList) Len() int { return len(l.ranges) }

// FetchAddresses requests one list through the SSRF guard, without a cache. The
// registry tool uses it.
func FetchAddresses(ctx context.Context, url string) (*AddressList, error) {
	f := newFetcher(newGuard(), time.Now)
	defer f.client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(ctx, backgroundTimeout)
	defer cancel()
	l, _, err := f.fetchAddresses(ctx, url)
	return l, err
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

func (f *fetcher) fetchAddresses(ctx context.Context, url string) (*AddressList, time.Duration, error) {
	header, body, err := f.get(ctx, url, "application/json", maxAddressList)
	if err != nil {
		return nil, 0, err
	}
	l, err := ParseAddressList(body)
	if err != nil {
		return nil, 0, &fetchError{err: err}
	}
	l.fetched = f.now()
	ttl, _ := lifetime(header, l.fetched)
	return l, min(max(ttl, minListTTL), maxListTTL), nil
}

// listEntry is one address list. The maintenance loop owns the fields other than
// list.
type listEntry struct {
	url      string
	list     atomic.Pointer[AddressList]
	next     time.Time
	failures int
}

// Addresses returns the current list for a URL from the registry, or nil if it
// is not loaded. It never waits.
func (d *Directory) Addresses(url string) *AddressList {
	e := (*d.lists.Load())[url]
	if e == nil {
		return nil
	}
	if l := e.list.Load(); l != nil && d.now().Before(l.fetched.Add(maxListAge)) {
		return l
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
	l, err := ParseAddressList(data)
	if err != nil {
		return err
	}
	l.fetched = d.now()
	e.list.Store(l)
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
	l, ttl, err := d.fetcher.fetchAddresses(ctx, e.url)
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
		e.next = now.Add(delay)
		d.log.LogAttrs(d.ctx, slog.LevelWarn, "address list fetch failed",
			slog.String("url", e.url), slog.String("error", err.Error()), slog.Time("next_try", e.next))
		return
	}
	e.failures = 0
	e.next = now.Add(ttl + rand.N(ttl/10))
	e.list.Store(l)
	d.log.LogAttrs(d.ctx, slog.LevelDebug, "address list fetched", slog.String("url", e.url), slog.Int("ranges", l.Len()))
}
