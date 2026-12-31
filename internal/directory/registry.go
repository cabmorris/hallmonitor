package directory

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
)

const (
	registryInterval = 24 * time.Hour
	registryRetry    = time.Hour
	registryTimeout  = 30 * time.Second
	maxRegistry      = 4 << 20
)

// Registry says where to download the list of what to keep loaded.
type Registry struct {
	URL string // https; no downloads if empty
	// Accept reads a download and returns what to pin. If it returns an error,
	// the earlier list stays in use.
	Accept func(data []byte) (Pins, error)
}

// followRegistry downloads the list now and then about once a day, until Close.
func (d *Directory) followRegistry(r Registry) {
	defer d.wg.Done()
	for {
		wait := registryInterval
		if err := d.updateRegistry(r); err != nil {
			if d.ctx.Err() != nil {
				return
			}
			wait = registryRetry
			d.log.LogAttrs(d.ctx, slog.LevelWarn, "registry not updated", slog.String("error", err.Error()))
		}
		// Jitter keeps processes that started together from asking together.
		timer := time.NewTimer(wait - rand.N(wait/5))
		select {
		case <-timer.C:
		case <-d.ctx.Done():
			timer.Stop()
			return
		}
	}
}

// updateRegistry downloads the list once. The maintenance loop fetches the keys
// of new agents on its next tick.
func (d *Directory) updateRegistry(r Registry) error {
	ctx, cancel := context.WithTimeout(d.ctx, registryTimeout)
	defer cancel()
	_, body, err := d.fetcher.get(ctx, r.URL, "application/json, text/plain;q=0.9", maxRegistry)
	if err != nil {
		return err
	}
	pins, err := r.Accept(body)
	if err != nil {
		return err
	}
	d.pin(pins.Agents)
	d.pinLists(pins.AddressLists)
	d.log.LogAttrs(d.ctx, slog.LevelDebug, "registry updated", slog.Int("pinned", len(pins.Agents)), slog.Int("address_lists", len(pins.AddressLists)))
	return nil
}

// pin makes urls the pinned agents. An agent that is no longer pinned becomes
// an ordinary cache entry.
func (d *Directory) pin(urls []canon.URL) {
	d.mu.Lock()
	defer d.mu.Unlock()
	next := make([]*entry, 0, len(urls))
	keep := make(map[*entry]bool, len(urls))
	for _, u := range urls {
		e := d.entry(u.Key)
		switch {
		case e == nil:
			e = &entry{url: u}
			e.pinned.Store(true)
			d.entries.Store(u.Key, e)
		case keep[e]:
			continue
		case !e.pinned.Load():
			e.pinned.Store(true)
			d.unpinned--
		}
		keep[e] = true
		next = append(next, e)
	}
	for _, e := range d.pinned {
		if !keep[e] {
			e.used.Store(d.now().Unix())
			e.pinned.Store(false)
			d.unpinned++
		}
	}
	d.pinned = next
}

func (d *Directory) pinnedEntries() []*entry {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pinned // pin replaces the slice and never changes it
}
