// Package directory fetches and caches agents' key directories.
//
// The behavior is specified in PLAN.md section 6. A lookup of a cached key
// makes no network call and takes no global lock.
package directory

import (
	"context"
	"errors"
	"log/slog"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
)

const (
	maxAgents         = 10_000 // cached agent URLs, not counting pinned ones
	staleFor          = time.Hour
	missInterval      = time.Minute // between refetches for an unknown key ID
	maxNegative       = 5 * time.Minute
	maxRetryAfter     = time.Hour // when cached keys are still usable
	firstBackoff      = 5 * time.Second
	backgroundTimeout = 5 * time.Second
	defaultInline     = time.Second
	hostLimit         = 2
	totalLimit        = 32
	preloadWorkers    = 8
	tickInterval      = 15 * time.Second
	saveInterval      = 5 * time.Minute
)

var (
	errBusy   = errors.New("fetch limit reached")
	errClosed = errors.New("directory is closed")
)

// Pins is what to keep loaded.
type Pins struct {
	Agents       []canon.URL
	AddressLists []string
}

// Config configures a Directory.
type Config struct {
	// Pinned is loaded at startup, refreshed without traffic and never evicted.
	Pinned Pins
	// Registry replaces Pinned when a newer list is downloaded.
	Registry Registry
	// PinnedOnly refuses to fetch any other agent's keys.
	PinnedOnly bool
	// InlineTimeout limits a fetch that a request waits for. The default is 1s.
	InlineTimeout time.Duration
	// CacheFile, if set, holds a snapshot of the cache between runs.
	CacheFile string
	Logger    *slog.Logger
}

// Directory is a cache of key directories. It implements verify.Keys and is
// safe for concurrent use.
type Directory struct {
	pinnedOnly bool
	inline     time.Duration
	cacheFile  string
	log        *slog.Logger
	fetcher    *fetcher
	now        func() time.Time
	maxAgents  int

	entries sync.Map                              // agent URL key to *entry
	lists   atomic.Pointer[map[string]*listEntry] // by URL; replaced, never changed
	flights singleflight.Group
	limits  limits
	ready   chan struct{}
	dirty   atomic.Bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu       sync.Mutex // guards the fields below and entry creation
	pinned   []*entry
	unpinned int
	closed   bool
}

// entry is one agent URL.
type entry struct {
	url    canon.URL
	pinned atomic.Bool
	keys   atomic.Pointer[keySet] // nil until a fetch succeeds
	used   atomic.Int64           // Unix seconds of the last lookup

	mu         sync.Mutex
	failures   int
	lastFetch  time.Time
	nextTry    time.Time // no fetch before this time, after a failure
	refreshing bool
}

// keySet is the result of one fetch. It is immutable.
type keySet struct {
	byID    map[string]*jwk.Key
	fetched time.Time
	refresh time.Time
	expires time.Time
	noStore bool
}

func (s *keySet) usable(now time.Time) bool {
	return s != nil && now.Before(s.expires.Add(staleFor))
}

// New returns a Directory and starts loading the pinned agents.
func New(c Config) *Directory {
	d := newDirectory(c, newGuard(), time.Now)
	d.start()
	if c.Registry.URL != "" && d.begin() {
		go d.followRegistry(c.Registry)
	}
	return d
}

func newDirectory(c Config, g *guard, now func() time.Time) *Directory {
	d := &Directory{
		pinnedOnly: c.PinnedOnly,
		inline:     c.InlineTimeout,
		cacheFile:  c.CacheFile,
		log:        c.Logger,
		fetcher:    newFetcher(g, now),
		now:        now,
		maxAgents:  maxAgents,
		limits:     limits{hosts: map[string]int{}},
		ready:      make(chan struct{}),
	}
	if d.inline <= 0 {
		d.inline = defaultInline
	}
	if d.log == nil {
		d.log = slog.New(slog.DiscardHandler)
	}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.pin(c.Pinned.Agents)
	d.pinLists(c.Pinned.AddressLists)
	d.loadSnapshot()
	return d
}

// start runs the maintenance loop.
func (d *Directory) start() {
	if !d.begin() {
		return
	}
	go func() {
		defer d.wg.Done()
		d.refreshAll()
		close(d.ready)
		tick := time.NewTicker(tickInterval)
		defer tick.Stop()
		lastSave := d.now()
		for {
			select {
			case <-d.ctx.Done():
				return
			case <-tick.C:
			}
			d.refreshAll()
			if now := d.now(); now.Sub(lastSave) >= saveInterval {
				lastSave = now
				d.saveSnapshot()
			}
		}
	}()
}

// refreshAll fetches the pinned agents' keys and the address lists that are due.
func (d *Directory) refreshAll() {
	var wg sync.WaitGroup
	wg.Go(d.refreshLists)
	d.refreshPinned()
	wg.Wait()
}

// Ready is closed once a fetch of every pinned agent and address list has been
// attempted.
func (d *Directory) Ready() <-chan struct{} { return d.ready }

// Close stops background work and writes the snapshot. Later lookups see only
// what is cached.
func (d *Directory) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.mu.Unlock()
	d.cancel()
	d.wg.Wait()
	return d.saveSnapshot()
}

// begin registers work that Close must wait for. It fails after Close.
func (d *Directory) begin() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.wg.Add(1)
	return true
}

func (d *Directory) entry(key string) *entry {
	if v, ok := d.entries.Load(key); ok {
		return v.(*entry)
	}
	return nil
}

// Lookup implements verify.Keys. It waits for a fetch only when the key is not
// cached.
func (d *Directory) Lookup(ctx context.Context, agent canon.URL, keyID string) *jwk.Key {
	now := d.now()
	e := d.entry(agent.Key)
	if d.pinnedOnly && (e == nil || !e.pinned.Load()) {
		return nil
	}
	if e != nil {
		if s := now.Unix(); e.used.Load() != s {
			e.used.Store(s)
		}
		if set := e.keys.Load(); set.usable(now) {
			if k := set.byID[keyID]; k != nil {
				if !now.Before(set.refresh) {
					d.refreshInBackground(e, now)
				}
				return k
			}
		}
		if !e.mayFetch(now) {
			return nil
		}
	}

	// The fetch does not use ctx, because other requests may share it.
	flight := d.flights.DoChan(agent.Key, func() (any, error) {
		// An earlier flight may have ended after the check above.
		if e := d.entry(agent.Key); e != nil && !e.mayFetch(d.now()) {
			return e.keys.Load(), nil
		}
		return d.fetch(agent, d.inline)
	})
	timer := time.NewTimer(d.inline)
	defer timer.Stop()
	select {
	case r := <-flight:
		if set, _ := r.Val.(*keySet); set.usable(d.now()) {
			return set.byID[keyID]
		}
	case <-timer.C:
	case <-ctx.Done():
	}
	return nil
}

// mayFetch reports whether a lookup that found no key may fetch.
func (e *entry) mayFetch(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if now.Before(e.nextTry) {
		return false
	}
	// The agent is known and the key ID is not: it may be a new key, or junk.
	return !e.keys.Load().usable(now) || !now.Before(e.lastFetch.Add(missInterval))
}

func (d *Directory) refreshInBackground(e *entry, now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.refreshing || now.Before(e.nextTry) || !d.begin() {
		return
	}
	e.refreshing = true
	go func() {
		defer d.wg.Done()
		d.refresh(e)
		e.mu.Lock()
		e.refreshing = false
		e.mu.Unlock()
	}()
}

// refresh fetches e's directory, sharing any fetch already in progress.
func (d *Directory) refresh(e *entry) error {
	_, err, _ := d.flights.Do(e.url.Key, func() (any, error) {
		return d.fetch(e.url, backgroundTimeout)
	})
	return err
}

// refreshPinned refreshes every pinned entry that is due and waits for the
// fetches to end.
func (d *Directory) refreshPinned() {
	pinned := d.pinnedEntries()
	work := make(chan *entry)
	var wg sync.WaitGroup
	for range min(preloadWorkers, len(pinned)) {
		wg.Go(func() {
			for e := range work {
				// Another fetch may hold the limit for this host.
				for try := 0; errors.Is(d.refresh(e), errBusy) && try < 50; try++ {
					select {
					case <-d.ctx.Done():
						return
					case <-time.After(100 * time.Millisecond):
					}
				}
			}
		})
	}
	now := d.now()
send:
	for _, e := range pinned {
		if !e.due(now) {
			continue
		}
		select {
		case work <- e:
		case <-d.ctx.Done():
			break send
		}
	}
	close(work)
	wg.Wait()
}

func (e *entry) due(now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	set := e.keys.Load()
	return (set == nil || !now.Before(set.refresh)) && !now.Before(e.nextTry)
}

// fetch requests u's directory and stores the outcome. It returns the keys now
// cached for u, which after a failure are the earlier ones.
func (d *Directory) fetch(u canon.URL, timeout time.Duration) (*keySet, error) {
	if !d.begin() {
		return nil, errClosed
	}
	defer d.wg.Done()
	host := hostname(u)
	if !d.limits.acquire(host) {
		d.log.LogAttrs(d.ctx, slog.LevelDebug, "directory fetch refused", slog.String("agent", u.ID), slog.String("error", errBusy.Error()))
		return nil, errBusy
	}
	defer d.limits.release(host)

	ctx, cancel := context.WithTimeout(d.ctx, timeout)
	defer cancel()
	start := d.now()
	got, err := d.fetcher.fetch(ctx, u)
	if d.ctx.Err() != nil {
		return nil, errClosed // Close interrupted it, so it says nothing about the agent
	}
	now := d.now()
	e := d.ensure(u, now)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lastFetch = now
	if err != nil {
		e.failures++
		e.nextTry = now.Add(e.retryDelay(err, now))
		level := slog.LevelDebug // anyone can name an agent URL that fails
		if e.pinned.Load() {
			level = slog.LevelWarn
		}
		d.log.LogAttrs(d.ctx, level, "directory fetch failed",
			slog.String("agent", u.ID), slog.String("error", err.Error()), slog.Time("next_try", e.nextTry))
		return e.keys.Load(), err
	}
	set := newKeySet(got.keys, now, now.Add(got.ttl), got.noStore)
	e.failures, e.nextTry = 0, time.Time{}
	e.keys.Store(set)
	d.dirty.Store(true)
	d.log.LogAttrs(d.ctx, slog.LevelDebug, "directory fetched",
		slog.String("agent", u.ID), slog.Int("keys", len(got.keys)), slog.Duration("ttl", got.ttl),
		slog.Duration("took", now.Sub(start)), slog.Bool("signed", got.signed), slog.Int("proven_keys", len(got.proven)))
	return set, nil
}

// newKeySet schedules the refresh at a random point between 80% and 90% of the
// lifetime, so that directories fetched together are not refreshed together.
func newKeySet(keys []jwk.Key, from, expires time.Time, noStore bool) *keySet {
	s := &keySet{
		byID:    make(map[string]*jwk.Key, len(keys)),
		fetched: from,
		expires: expires,
		refresh: from.Add(time.Duration(float64(expires.Sub(from)) * (0.8 + 0.1*rand.Float64()))),
		noStore: noStore,
	}
	for i := range keys {
		s.byID[keys[i].Thumbprint] = &keys[i]
	}
	return s
}

// retryDelay returns the wait after a failure: exponential backoff with jitter,
// or Retry-After if that is longer. While e has no usable keys it is a negative
// cache entry, which lasts at most maxNegative. The caller holds e.mu.
func (e *entry) retryDelay(err error, now time.Time) time.Duration {
	delay := maxNegative
	if shift := e.failures - 1; shift < 6 {
		delay = firstBackoff << shift
	}
	delay = delay/2 + rand.N(delay/2+1)
	var fe *fetchError
	if errors.As(err, &fe) {
		delay = max(delay, fe.retryAfter)
	}
	if e.keys.Load().usable(now) {
		return min(delay, maxRetryAfter)
	}
	return min(delay, maxNegative)
}

// ensure returns the entry for u. It creates one if needed, and evicts the
// least recently used entry that is not pinned if the cache is full. Creation
// always follows a fetch, so the scan for the oldest entry is not on the hot
// path.
func (d *Directory) ensure(u canon.URL, now time.Time) *entry {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.entry(u.Key); e != nil {
		return e
	}
	if d.unpinned >= d.maxAgents {
		var oldest *entry
		d.entries.Range(func(_, v any) bool {
			if e := v.(*entry); !e.pinned.Load() && (oldest == nil || e.used.Load() < oldest.used.Load()) {
				oldest = e
			}
			return true
		})
		if oldest != nil {
			d.entries.Delete(oldest.url.Key)
			d.unpinned--
		}
	}
	e := &entry{url: u}
	e.used.Store(now.Unix())
	d.entries.Store(u.Key, e)
	d.unpinned++
	return e
}

func hostname(u canon.URL) string {
	a := authority(u)
	if i := strings.LastIndexByte(a, ':'); i > strings.LastIndexByte(a, ']') {
		return a[:i]
	}
	return a
}

// limits bounds concurrent fetches. It never waits.
type limits struct {
	mu    sync.Mutex
	total int
	hosts map[string]int
}

func (l *limits) acquire(host string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= totalLimit || l.hosts[host] >= hostLimit {
		return false
	}
	l.total++
	l.hosts[host]++
	return true
}

func (l *limits) release(host string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.hosts[host]--; l.hosts[host] == 0 {
		delete(l.hosts, host)
	}
}
