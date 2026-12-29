package yearbook

import (
	"bytes"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

var (
	key1 = strings.Repeat("a", 43)
	key2 = strings.Repeat("b", 43)
	day  = time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC)
)

func agent() Agent {
	a := Agent{URL: "https://a.example/keys", Name: "Bot", Operator: "Example", Source: SourceProbe, Evidence: "https://a.example/keys"}
	a.Record(day, []string{key2, key1, key2})
	return a
}

func file(agents ...Agent) []byte {
	b, err := (&File{Version: version, Agents: agents}).Marshal()
	if err != nil {
		panic(err)
	}
	return b
}

// TestShippedFiles checks the registry in this repository.
func TestShippedFiles(t *testing.T) {
	data, err := os.ReadFile("../../yearbook/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Agents) == 0 {
		t.Error("the registry is empty")
	}
	if again, _ := f.Marshal(); !bytes.Equal(again, data) {
		t.Error("agents.json is not in the format that attendance writes")
	}
	list, err := os.ReadFile("../../yearbook/agents.txt")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(list, f.List()) {
		t.Error("agents.txt does not match agents.json")
	}
}

func TestRecord(t *testing.T) {
	a := agent()
	old := a
	if a.FirstSeen != "2026-12-01" || !slices.Equal(a.Keys, []string{key1, key2}) || len(a.History) != 2 {
		t.Fatalf("got %+v", a)
	}
	a.Record(day.Add(24*time.Hour), []string{key2})
	a.Record(day.Add(48*time.Hour), []string{key2, key1})
	want := []KeyChange{{"2026-12-01", KeyAdded, key1}, {"2026-12-01", KeyAdded, key2}, {"2026-12-02", KeyRemoved, key1}, {"2026-12-03", KeyAdded, key1}}
	if !reflect.DeepEqual(a.History, want) || a.FirstSeen != "2026-12-01" || a.LastFetch != "2026-12-03" {
		t.Errorf("got %+v", a)
	}
	f, err := Parse(file(a))
	if err != nil {
		t.Fatal(err)
	}
	if !a.Extends(&old) || old.Extends(&a) {
		t.Error("Extends is wrong")
	}
	if f.Find(a.URL) == nil || f.Find("https://b.example/") != nil {
		t.Error("Find is wrong")
	}
	changed := a
	changed.History = slices.Clone(a.History)
	changed.History[0].Date = "2026-11-01"
	if changed.Extends(&old) {
		t.Error("a rewritten history was accepted")
	}
}

func TestParseRejects(t *testing.T) {
	for name, change := range map[string]func(*Agent){
		"http":              func(a *Agent) { a.URL = "http://a.example/" },
		"not canonical":     func(a *Agent) { a.URL = "https://A.example/keys" },
		"no path":           func(a *Agent) { a.URL = "https://a.example" },
		"query":             func(a *Agent) { a.URL += "?x=1" },
		"no name":           func(a *Agent) { a.Name = "" },
		"header injection":  func(a *Agent) { a.Name = "a\r\nX: y" },
		"markup":            func(a *Agent) { a.Operator = "<script>" },
		"long name":         func(a *Agent) { a.Name = strings.Repeat("x", maxName+1) },
		"source":            func(a *Agent) { a.Source = "radar" },
		"evidence":          func(a *Agent) { a.Evidence = "a friend" },
		"date":              func(a *Agent) { a.LastFetch = "soon" },
		"dates reversed":    func(a *Agent) { a.LastFetch = "2026-11-01" },
		"key not in log":    func(a *Agent) { a.Keys = append(a.Keys, strings.Repeat("c", 43)) },
		"key repeated":      func(a *Agent) { a.Keys = []string{key1, key1} },
		"unsorted keys":     func(a *Agent) { a.Keys = []string{key2, key1} },
		"history order":     func(a *Agent) { a.History = append(a.History, KeyChange{"2026-01-01", KeyRemoved, key1}) },
		"added twice":       func(a *Agent) { a.History = append(a.History, a.History[0]) },
		"unknown change":    func(a *Agent) { a.History[0].Change = "lost" },
		"thumbprint":        func(a *Agent) { a.History[0].Thumbprint = "x" },
		"thumbprint letter": func(a *Agent) { a.History[0].Thumbprint = strings.Repeat("+", 43) },
	} {
		a := agent()
		change(&a)
		if _, err := Parse(file(a)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	for name, data := range map[string]string{
		"junk": "x", "version": `{"version":2,"agents":[]}`, "unknown field": `{"version":1,"agents":[],"x":1}`,
		"trailing": `{"version":1,"agents":[]} {}`, "twice": string(file(agent(), agent())), "size": strings.Repeat(" ", maxSize+1),
	} {
		if _, err := Parse([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestParseList(t *testing.T) {
	in := "# Bots\n\nhttps://a.example/k \t# comment\r\nhttps://b.example\rdata:application/json,%7B%7D\n"
	if got, err := ParseList([]byte(in)); err != nil || !slices.Equal(got, []string{"https://a.example/k", "https://b.example"}) {
		t.Errorf("got %v, %v", got, err)
	}
	for _, bad := range []string{"a.example", "http://a.example/", " https://a.example/", "https://a.example/ x", "\xff"} {
		if _, err := ParseList([]byte(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func FuzzYearbook(f *testing.F) {
	f.Add(file(agent()))
	f.Add([]byte("https://a.example/k # x\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if p, err := Parse(data); err == nil {
			out, err := p.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Parse(out); err != nil {
				t.Fatalf("not idempotent: %v", err)
			}
			urls, err := ParseList(p.List())
			if err != nil || len(urls) != len(p.Agents) {
				t.Fatalf("the list does not match: %v, %v", urls, err)
			}
		}
		ParseList(data)
	})
}
