package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/directory"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/yearbook"
)

var (
	keyA = strings.Repeat("a", 43)
	keyB = strings.Repeat("b", 43)
)

// web is a set of directories: agent URL to thumbprints. A thumbprint with a
// "!" suffix did not sign the response.
type web map[string][]string

func (w web) fetch(_ context.Context, u canon.URL) (*directory.Response, error) {
	keys, ok := w[u.ID]
	if !ok {
		return nil, errors.New("status 404")
	}
	r := &directory.Response{Proven: map[string]bool{}}
	for _, k := range keys {
		k, unproven := strings.CutSuffix(k, "!")
		r.Keys = append(r.Keys, jwk.Key{Type: jwk.Ed25519, Thumbprint: k})
		r.Proven[k] = !unproven
	}
	r.Keys = append(r.Keys, jwk.Key{Thumbprint: "unsupported"})
	return r, nil
}

type fixture struct {
	t   *testing.T
	dir string
	web web
	day int
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t, t.TempDir(), web{}, 1}
	if err := save(f.dir, &yearbook.File{Version: 1, Agents: []yearbook.Agent{}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) run(args ...string) (string, error) {
	var out bytes.Buffer
	a := &app{f.web.fetch, func() time.Time { return time.Date(2026, 12, f.day, 0, 0, 0, 0, time.UTC) },
		strings.NewReader("# candidates\na.example\nA.example # twice\nmissing.example\n"), &out, &out}
	err := a.run(context.Background(), append([]string{args[0], "-dir", f.dir}, args[1:]...))
	return out.String(), err
}

func (f *fixture) must(args ...string) string {
	f.t.Helper()
	out, err := f.run(args...)
	if err != nil {
		f.t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

func (f *fixture) registry() *yearbook.File {
	f.t.Helper()
	r, err := load(filepath.Join(f.dir, "agents.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) snapshot() string {
	f.t.Helper()
	data, err := os.ReadFile(filepath.Join(f.dir, "agents.json"))
	if err != nil {
		f.t.Fatal(err)
	}
	path := filepath.Join(f.t.TempDir(), "base.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return path
}

func add(source, url string) []string {
	return []string{"add", "-name", "Bot", "-operator", "Example", "-source", source, "-evidence", "https://a.example/bot", url}
}

func TestProbe(t *testing.T) {
	f := newFixture(t)
	f.web["https://a.example"+canon.WellKnownPath] = []string{keyA, keyB + "!"}
	f.web["https://empty.example"+canon.WellKnownPath] = nil
	out := f.must("probe", "-in", "-", "empty.example")
	if want := "https://a.example" + canon.WellKnownPath + " keys=2 signed=false\n1 of 3 domains have a key directory\n"; out != want {
		t.Errorf("got %q, want %q", out, want)
	}
	for _, args := range [][]string{{"probe"}, {"probe", "a.example/x"}, {"probe", "user@a.example"}, {"probe", "-in", "/no/such/file"}} {
		if _, err := f.run(args...); err == nil {
			t.Errorf("%v: no error", args)
		}
	}
}

func TestAddAndRefresh(t *testing.T) {
	f := newFixture(t)
	url := "https://a.example" + canon.WellKnownPath
	f.web[url] = []string{keyA + "!"}
	f.must(add("operator-doc", "https://A.example")...)
	f.must("check")
	for name, args := range map[string][]string{
		"twice": add("probe", url), "unreachable": add("probe", "https://b.example"), "bad source": add("radar", "https://a.example/other"),
		"query": add("probe", url+"?x=1"), "no URL": {"add"},
	} {
		f.web["https://a.example/other"] = []string{keyA}
		if _, err := f.run(args...); err == nil {
			t.Errorf("%s: no error", name)
		}
	}

	f.day, f.web[url] = 2, []string{keyB}
	if out := f.must("refresh"); !strings.Contains(out, "2 key changes") {
		t.Errorf("got %q", out)
	}
	f.day = 3
	delete(f.web, url)
	if out := f.must("refresh"); !strings.Contains(out, "status 404 (last fetch 2026-12-02)") || !strings.Contains(out, "fetched 0 of 1") {
		t.Errorf("got %q", out)
	}
	e := f.registry().Find(url)
	if e == nil || e.FirstSeen != "2026-12-01" || e.LastFetch != "2026-12-02" || len(e.Keys) != 1 || e.Keys[0] != keyB || len(e.History) != 3 {
		t.Errorf("got %+v", e)
	}
}

func TestCheckSubmission(t *testing.T) {
	f := newFixture(t)
	base := f.snapshot()
	url := "https://a.example" + canon.WellKnownPath
	f.web[url] = []string{keyA, keyB + "!"}
	if _, err := f.run(add("submission", url)...); !errors.Is(err, errUnproven) {
		t.Errorf("unsigned submission: got %v", err)
	}
	f.web[url] = []string{keyB, keyA}
	f.must(add("submission", url)...)
	if out := f.must("check", "-base", base); !strings.Contains(out, "proven "+url) {
		t.Errorf("got %q", out)
	}
	// The checks run again in CI, whatever the entry says.
	for name, keys := range map[string][]string{"unsigned": {keyA, keyB + "!"}, "other keys": {keyA}} {
		f.web[url] = keys
		if _, err := f.run("check", "-base", base); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	delete(f.web, url)
	if _, err := f.run("check", "-base", base); err == nil {
		t.Error("unreachable: no error")
	}
	// An agent that was already there is not fetched.
	f.must("check", "-base", f.snapshot())
}

func TestCheckHistoryAndList(t *testing.T) {
	f := newFixture(t)
	url := "https://a.example" + canon.WellKnownPath
	f.web[url] = []string{keyA}
	f.must(add("probe", url)...)
	base := f.snapshot()
	r := f.registry()
	r.Agents[0].FirstSeen, r.Agents[0].History[0].Date = "2026-11-01", "2026-11-01"
	if err := save(f.dir, r); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run("check", "-base", base); err == nil {
		t.Error("a rewritten history was accepted")
	}
	r.Agents = r.Agents[:0]
	if err := save(f.dir, r); err != nil {
		t.Fatal(err)
	}
	if out := f.must("check", "-base", base); !strings.Contains(out, "removed "+url) {
		t.Errorf("got %q", out)
	}
	if err := os.WriteFile(filepath.Join(f.dir, "agents.txt"), []byte(url+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run("check"); err == nil {
		t.Error("a list that does not match was accepted")
	}
	if _, err := f.run("attend"); err == nil {
		t.Error("an unknown command was accepted")
	}
}
