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
	t     *testing.T
	dir   string
	web   web
	day   int
	lists map[string]bool // address lists that can be fetched
	pages map[string]string
}

func (f *fixture) fetchPage(_ context.Context, url string) ([]byte, error) {
	if page, ok := f.pages[url]; ok {
		return []byte(page), nil
	}
	return nil, errors.New("status 404")
}

func (f *fixture) fetchList(_ context.Context, url string) (directory.Addresses, error) {
	if !f.lists[url] {
		return nil, errors.New("status 404")
	}
	if canon.IsSAIL(url) {
		return directory.ParseSAIL([]byte(`schema = "draft-kelley-webbotauth-sail-00"
			modified = 2026-12-01T00:00:00Z
			expires_after = 3600
			[[services]]
			name = "SailBot"
			ipv4_prefixes = ["8.8.8.0/24", "9.9.9.9"]`))
	}
	return directory.ParseAddressList([]byte(`{"prefixes":[{"ipv4Prefix":"8.8.8.0/24"}]}`))
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{t, t.TempDir(), web{}, 1, map[string]bool{}, map[string]string{}}
	if err := save(f.dir, &yearbook.File{Version: 1, Agents: []yearbook.Agent{}}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *fixture) run(args ...string) (string, error) {
	var out bytes.Buffer
	a := &app{f.web.fetch, f.fetchList, f.fetchPage, func() time.Time { return time.Date(2026, 12, f.day, 0, 0, 0, 0, time.UTC) },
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

func TestName(t *testing.T) {
	f := newFixture(t)
	url, list := "https://a.example"+canon.WellKnownPath, "https://lists.a.example/bot.json"
	f.web[url], f.lists[list] = []string{keyA}, true
	f.must(add("probe", url)...)
	base := f.snapshot()
	named := func(ua, list, target string) []string {
		return []string{"name", "-user-agent", ua, "-addresses", list, "-name", "Bot", "-operator", "Example",
			"-source", "operator-doc", "-evidence", "https://a.example/bot", target}
	}

	f.must("name", "-user-agent", "SignedBot", "-addresses", list, url)
	f.must(named("NamedBot", list, "a.example")...)
	r := f.registry()
	if e := r.Find(url); e.UserAgent != "SignedBot" || e.Addresses != list || e.ID != "" {
		t.Errorf("got %+v", e)
	}
	if e := r.FindNamed("a.example/NamedBot"); e == nil || e.FirstSeen != "2026-12-01" || e.Addresses != list {
		t.Errorf("got %+v", e)
	}
	before := f.snapshot()
	for name, args := range map[string][]string{
		"twice":                named("NamedBot", list, "a.example"),
		"User-Agent in use":    named("SignedBot", list, "a.example"),
		"a browser's token":    named("Chrome", list, "a.example"),
		"list elsewhere":       named("OtherBot", list, "b.example"),
		"lookalike domain":     named("OtherBot", list, "s.a.example"),
		"list not there":       named("OtherBot", "https://a.example/none", "a.example"),
		"http list":            named("OtherBot", "http://a.example/bot.json", "a.example"),
		"unknown agent URL":    {"name", "-user-agent", "OtherBot", "-addresses", list, "https://b.example/keys"},
		"new name for a known": named("OtherBot", list, url),
		"no target":            {"name", "-user-agent", "OtherBot", "-addresses", list},
	} {
		if _, err := f.run(args...); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	if out := f.must("check", "-base", before); strings.Contains(out, "REVIEW") {
		t.Errorf("a list that did not change needs review: %q", out)
	}

	// Each new list is fetched and shown to the reviewer.
	out := f.must("check", "-base", base)
	for _, ua := range []string{"SignedBot", "NamedBot"} {
		if !strings.Contains(out, "REVIEW "+ua+" is proven by 1 address ranges in "+list) {
			t.Errorf("no review line for %s: %q", ua, out)
		}
	}
	f.lists[list] = false
	if _, err := f.run("check", "-base", base); err == nil {
		t.Error("a new list that cannot be fetched was accepted")
	}
	if out := f.must("refresh"); !strings.Contains(out, "NamedBot: "+list+": status 404") {
		t.Errorf("got %q", out)
	}

	// An agent that starts to sign keeps its ID.
	r = f.registry()
	moved := r.Agents[0]
	moved.URL, moved.ID, moved.UserAgent = "https://a.example/keys", "a.example/NamedBot", "NamedBot"
	r.Agents, r.NamedAgents = append(r.Agents, moved), nil
	if err := save(f.dir, r); err != nil {
		t.Fatal(err)
	}
	if out := f.must("check", "-base", before); strings.Contains(out, "removed") {
		t.Errorf("got %q", out)
	}
	after := f.snapshot()
	r.Find(moved.URL).ID = ""
	if err := save(f.dir, r); err != nil {
		t.Fatal(err)
	}
	if _, err := f.run("check", "-base", after); err == nil {
		t.Error("a changed ID was accepted")
	}
}

func TestNameWithSAIL(t *testing.T) {
	f := newFixture(t)
	url, sail := "https://a.example"+canon.WellKnownPath, "https://a.example/.well-known/sail"
	f.web[url], f.lists[sail] = []string{keyA}, true
	f.must(add("probe", url)...)
	base := f.snapshot()
	if _, err := f.run("name", "-user-agent", "OtherBot", "-sail", sail, url); err == nil {
		t.Error("the SAIL file does not name the agent: no error")
	}
	f.must("name", "-user-agent", "SailBot", "-sail", sail, url)
	if e := f.registry().Find(url); e.SAIL != sail || e.Addresses != "" {
		t.Errorf("got %+v", e)
	}
	if out := f.must("check", "-base", base); !strings.Contains(out, "REVIEW SailBot is proven by 2 address ranges in "+sail) {
		t.Errorf("got %q", out)
	}
	f.lists[sail] = false
	if out := f.must("refresh"); !strings.Contains(out, "SailBot: "+sail+": status 404") {
		t.Errorf("got %q", out)
	}
}

func TestNameWithoutAList(t *testing.T) {
	f := newFixture(t)
	base := f.snapshot()
	if _, err := f.run("name", "-user-agent", "ClaimBot", "a.example"); err == nil {
		t.Error("no name or evidence: no error")
	}
	f.must("name", "-user-agent", "ClaimBot", "-name", "Bot", "-operator", "Example", "-source", "operator-doc",
		"-evidence", "https://b.example/bot", "a.example")
	if out := f.must("check", "-base", base); !strings.Contains(out, "REVIEW ClaimBot can only be a claim") {
		t.Errorf("got %q", out)
	}
	if out := f.must("refresh"); strings.Contains(out, "ClaimBot") {
		t.Errorf("got %q", out)
	}
	if out := f.must("check", "-base", f.snapshot()); strings.Contains(out, "REVIEW") {
		t.Errorf("got %q", out)
	}
}

// Only the operator's own page can tie a list on another domain to the operator.
func TestListOnAnotherDomain(t *testing.T) {
	f := newFixture(t)
	base := f.snapshot()
	list, page := "https://cdn.example/bot.json", "https://docs.a.example/bot"
	f.lists[list] = true
	args := []string{"name", "-user-agent", "CrawlBot", "-addresses", list, "-name", "Bot", "-operator", "Example",
		"-source", "operator-doc", "-evidence", page, "a.example"}
	if _, err := f.run(args...); err == nil {
		t.Error("no page: no error")
	}
	f.pages[page] = "<a href=https://cdn.example/other.json>"
	if _, err := f.run(args...); err == nil {
		t.Error("no link: no error")
	}
	f.pages[page] = `<a href="` + list + `">addresses</a>`
	f.must(args...)
	f.must("check", "-base", base)
	delete(f.pages, page)
	if _, err := f.run("check", "-base", base); err == nil {
		t.Error("the evidence was not checked again")
	}
	f.must("check", "-base", f.snapshot())
}
