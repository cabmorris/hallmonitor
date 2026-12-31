package directory

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
)

func TestRegistryUpdate(t *testing.T) {
	k := newJWK(t)
	old, kept, added := agentURL(t, "https://old.example.com/k"), agentURL(t, "https://kept.example.com/k"), agentURL(t, "https://new.example.com/k")
	e := newEnv(t, Config{Pinned: Pins{Agents: []canon.URL{old, kept}}, PinnedOnly: true})
	s := e.site("/k", k)
	e.mux.HandleFunc("/registry", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "list") })
	if !e.has(old, k.id) || !e.has(kept, k.id) || e.has(added, k.id) {
		t.Fatal("wrong agents before the update")
	}
	s.wantHits(t, 2)

	r := Registry{URL: "https://registry.example.com/registry", Accept: func(data []byte) (Pins, error) {
		if string(data) != "list" {
			t.Errorf("got %q", data)
		}
		return Pins{Agents: []canon.URL{kept, added, added}}, nil
	}}
	if err := e.d.updateRegistry(r); err != nil {
		t.Fatal(err)
	}
	e.d.refreshPinned() // the next tick loads the new agent, and only that one
	s.wantHits(t, 3)
	if e.has(old, k.id) || !e.has(kept, k.id) || !e.has(added, k.id) {
		t.Error("wrong agents after the update")
	}
	s.wantHits(t, 3)
	if len(e.d.pinnedEntries()) != 2 || e.d.unpinned != 1 {
		t.Errorf("got %d pinned and %d unpinned", len(e.d.pinnedEntries()), e.d.unpinned)
	}

	// An agent can come back, and unpinned entries become pinned.
	r.Accept = func([]byte) (Pins, error) { return Pins{Agents: []canon.URL{old}}, nil }
	if err := e.d.updateRegistry(r); err != nil || !e.has(old, k.id) || e.has(kept, k.id) || e.d.unpinned != 2 {
		t.Errorf("got %v, %d unpinned", err, e.d.unpinned)
	}
}

func TestRegistryFailureKeepsTheList(t *testing.T) {
	k := newJWK(t)
	pin := agentURL(t, "https://a.example.com/k")
	e := newEnv(t, Config{Pinned: Pins{Agents: []canon.URL{pin}}, PinnedOnly: true})
	e.site("/k", k)
	reached := false
	for path, h := range map[string]http.HandlerFunc{
		"/error":    func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"/redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/list", http.StatusFound) },
		"/large":    func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, strings.Repeat(" ", maxRegistry+1)) },
		"/list":     func(w http.ResponseWriter, _ *http.Request) { reached = true },
	} {
		e.mux.HandleFunc(path, h)
	}
	accept := func([]byte) (Pins, error) { t.Error("a failed download was used"); return Pins{}, nil }
	for _, u := range []string{"https://r.example.com/error", "https://r.example.com/redirect", "https://r.example.com/large", "http://r.example.com/list"} {
		if err := e.d.updateRegistry(Registry{u, accept}); err == nil {
			t.Errorf("%s: no error", u)
		}
	}
	if reached {
		t.Error("a redirect or plain http was followed")
	}
	bad := errors.New("bad list")
	if err := e.d.updateRegistry(Registry{"https://r.example.com/list", func([]byte) (Pins, error) { return Pins{}, bad }}); !errors.Is(err, bad) {
		t.Errorf("got %v", err)
	}
	if !e.has(pin, k.id) {
		t.Error("the earlier list was lost")
	}
}

func TestFollowRegistry(t *testing.T) {
	e := newEnv(t, Config{})
	e.mux.HandleFunc("/registry", func(http.ResponseWriter, *http.Request) {})
	got := make(chan bool, 1)
	if !e.d.begin() {
		t.Fatal("closed")
	}
	go e.d.followRegistry(Registry{"https://r.example.com/registry", func([]byte) (Pins, error) { got <- true; return Pins{}, nil }})
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("no download at startup")
	}
	done := make(chan error, 1)
	go func() { done <- e.d.Close() }()
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close did not stop the downloads")
	}
}
