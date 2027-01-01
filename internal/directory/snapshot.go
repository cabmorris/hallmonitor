package directory

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/jwk"
)

// The snapshot lets a restarted process verify requests before it fetches
// anything. Whoever can write the file can choose the keys, so it is created
// with mode 0600.

const (
	snapshotVersion = 1
	maxSnapshot     = 64 << 20
)

type snapshot struct {
	Version int             `json:"version"`
	Agents  []snapshotAgent `json:"agents"`
}

type snapshotAgent struct {
	URL     string          `json:"url"`
	Fetched int64           `json:"fetched"`
	Expires int64           `json:"expires"`
	Keys    json.RawMessage `json:"keys"`
}

// saveSnapshot writes the cache if it changed. It leaves out directories served
// with no-store.
func (d *Directory) saveSnapshot() error {
	if d.cacheFile == "" || !d.dirty.Swap(false) {
		return nil
	}
	err := d.writeSnapshot()
	if err != nil {
		d.dirty.Store(true)
		d.log.Warn("cache file not written", slog.String("error", err.Error()))
	}
	return err
}

func (d *Directory) writeSnapshot() error {
	snap := snapshot{Version: snapshotVersion, Agents: []snapshotAgent{}}
	size := 0
	now := d.now()
	d.entries.Range(func(_, v any) bool {
		e := v.(*entry)
		set := e.keys.Load()
		if !set.usable(now) || set.noStore {
			return true
		}
		keys := make([]*jwk.Key, 0, len(set.byID))
		for id, k := range set.byID {
			if k.Type == jwk.Unsupported || id != k.Thumbprint {
				continue // a label leads to a key that is listed by its thumbprint too
			}
			c := *k
			if set.byID[c.Label] != k {
				c.Label = "" // it finds no key now, and must not after a restart
			}
			keys = append(keys, &c)
		}
		raw, err := json.Marshal(keys)
		if err != nil {
			return true
		}
		if size += len(raw) + len(e.url.Fetch) + 100; size > maxSnapshot/2 {
			return false // a partial snapshot is still useful
		}
		snap.Agents = append(snap.Agents, snapshotAgent{e.url.Fetch, set.fetched.Unix(), set.expires.Unix(), raw})
		return true
	})
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	// Rename replaces the file in one step, so a crash cannot truncate it.
	// CreateTemp makes the file with mode 0600.
	f, err := os.CreateTemp(filepath.Dir(d.cacheFile), filepath.Base(d.cacheFile)+".tmp*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), d.cacheFile)
	}
	if err != nil {
		os.Remove(f.Name())
	}
	return err
}

// loadSnapshot fills the cache from the file. A missing or damaged file is not
// an error, because everything in it can be fetched again.
func (d *Directory) loadSnapshot() {
	if d.cacheFile == "" {
		return
	}
	f, err := os.Open(d.cacheFile)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			d.log.Warn("cache file not read", slog.String("error", err.Error()))
		}
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxSnapshot))
	if err == nil {
		err = d.restore(data)
	}
	if err != nil {
		d.log.Warn("cache file ignored", slog.String("error", err.Error()))
	}
}

func (d *Directory) restore(data []byte) error {
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	if snap.Version != snapshotVersion {
		return errors.New("unknown version")
	}
	now := d.now()
	for _, a := range snap.Agents {
		u, err := canon.Parse(a.URL)
		if err != nil {
			continue
		}
		from, expires := time.Unix(a.Fetched, 0), time.Unix(a.Expires, 0)
		if from.After(now) || expires.Before(from) || expires.Sub(from) > maxTTL || !now.Before(expires.Add(staleFor)) {
			continue
		}
		e := d.entry(u.Key)
		if e == nil && (d.pinnedOnly || d.unpinned >= d.maxAgents) {
			continue
		}
		keys, err := jwk.ParseSet(append(append([]byte(`{"keys":`), a.Keys...), '}'))
		if err != nil {
			continue
		}
		if e == nil {
			e = d.ensure(u, now)
		}
		e.lastFetch = from
		e.keys.Store(newKeySet(keys, from, expires, false))
	}
	return nil
}
