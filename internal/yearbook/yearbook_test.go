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

func TestEntriesToleratesNewerFiles(t *testing.T) {
	got, err := Entries([]byte(`{"version":1,"generated":"later","agents":[
		{"url":"https://a.example/k","name":"A","operator":"Org","source":"new-kind","extra":{"x":1}},
		{"url":"https://a.example/k","name":"Twice","operator":"Org"},
		{"url":"http://b.example/k","name":"B","operator":"Org"},
		{"url":"https://B.example/k","name":"B","operator":"Org"},
		{"url":"https://c.example/k?q","name":"C","operator":"Org"},
		{"url":"https://d.example/k","name":"D\r\nHallmonitor-Status: verified","operator":"Org"},
		{"url":"https://e.example/k","name":"E"},
		{"url":7,"name":"F","operator":"Org"},
		"junk",
		{"url":"https://z.example/k","name":"Z","operator":"Org"}]}`))
	if err != nil || len(got) != 2 || got[0].URL.ID != "https://a.example/k" || got[0].Name != "A" || got[1].Name != "Z" {
		t.Errorf("got %+v, %v", got, err)
	}
	for name, data := range map[string]string{
		"junk": "<html>", "newer version": `{"version":2,"agents":[]}`, "no version": `{"agents":[]}`,
		"too many":  `{"version":1,"agents":[` + strings.Repeat("1,", maxAgents) + `1]}`,
		"too large": strings.Repeat(" ", maxSize+1),
	} {
		if _, err := Entries([]byte(data)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// The shipped file means the same to both readers.
	data, err := os.ReadFile("../../yearbook/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	f, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Entries(data); err != nil || len(got) != len(f.Agents)+len(f.NamedAgents) {
		t.Errorf("read %d of %d agents, %v", len(got), len(f.Agents)+len(f.NamedAgents), err)
	}
}

func FuzzYearbook(f *testing.F) {
	f.Add(file(agent()))
	f.Add([]byte("https://a.example/k # x\r\n"))
	f.Add(namedFile(namedAgent()))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := Entries(data)
		for _, e := range entries {
			if err != nil || !validName(e.Name) || !validName(e.Operator) || e.URL.Key != e.URL.ID || e.ID == "" ||
				(e.UserAgent == "" && e.Addresses != "") || (e.URL.ID == "" && !validID(e.ID)) {
				t.Fatalf("got an unusable entry: %+v, %v", e, err)
			}
		}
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

func namedAgent() NamedAgent {
	return NamedAgent{ID: "a.example/ExampleBot", Name: "Example Bot", Operator: "Example", UserAgent: "ExampleBot",
		Addresses: "https://lists.a.example/bot.json", Source: SourceOperatorDoc, Evidence: "https://a.example/bot", FirstSeen: "2026-12-31"}
}

func namedFile(agents ...NamedAgent) []byte {
	f := File{Version: version, Agents: []Agent{}, NamedAgents: agents}
	data, err := f.Marshal()
	if err != nil {
		panic(err)
	}
	return data
}

func TestNamedAgents(t *testing.T) {
	good := namedAgent()
	f, err := Parse(namedFile(good))
	if err != nil || f.FindNamed(good.ID) == nil || f.FindNamed("a.example/Other") != nil {
		t.Fatalf("got %+v, %v", f, err)
	}
	want := Entry{ID: good.ID, Name: good.Name, Operator: good.Operator, UserAgent: good.UserAgent, Addresses: good.Addresses}
	if got, err := Entries(namedFile(good)); err != nil || len(got) != 1 || got[0] != want {
		t.Errorf("got %+v, %v", got, err)
	}

	// Both readers refuse these, because each could prove the wrong sender.
	for name, change := range map[string]func(*NamedAgent){
		"no ID":                  func(a *NamedAgent) { a.ID = "" },
		"ID without a domain":    func(a *NamedAgent) { a.ID = "/ExampleBot" },
		"ID for another name":    func(a *NamedAgent) { a.ID = "a.example/OtherBot" },
		"ID with a top domain":   func(a *NamedAgent) { a.ID = "example/ExampleBot" },
		"upper-case domain":      func(a *NamedAgent) { a.ID = "A.example/ExampleBot" },
		"list on another domain": func(a *NamedAgent) { a.Addresses, a.Evidence = "https://b.example/bot.json", "https://b.example/bot" },
		"list on a similar name": func(a *NamedAgent) {
			a.Addresses, a.Evidence = "https://nota.example/bot.json", "https://nota.example/bot"
		},
		"list with a user": func(a *NamedAgent) {
			a.Addresses, a.Evidence = "https://a.example@b.example/bot.json", "https://b.example/bot"
		},
		"http list":                func(a *NamedAgent) { a.Addresses = "http://a.example/bot.json" },
		"list with a query":        func(a *NamedAgent) { a.Addresses += "?v=1" },
		"SAIL file as a list":      func(a *NamedAgent) { a.Addresses = "https://a.example/.well-known/sail" },
		"SAIL file elsewhere":      func(a *NamedAgent) { a.SAIL = "https://b.example/.well-known/sail" },
		"SAIL file at a path":      func(a *NamedAgent) { a.SAIL = "https://a.example/bots/.well-known/sail" },
		"http SAIL file":           func(a *NamedAgent) { a.SAIL = "http://a.example/.well-known/sail" },
		"browser's word":           func(a *NamedAgent) { a.UserAgent, a.ID = "Chrome", "a.example/Chrome" },
		"short word":               func(a *NamedAgent) { a.UserAgent, a.ID = "Bot", "a.example/Bot" },
		"two words":                func(a *NamedAgent) { a.UserAgent, a.ID = "Example Bot", "a.example/Example Bot" },
		"header injection in name": func(a *NamedAgent) { a.Name = "A\r\nHallmonitor-Status: verified" },
	} {
		a := namedAgent()
		change(&a)
		if _, err := Parse(namedFile(a)); err == nil {
			t.Errorf("%s: Parse accepted it", name)
		}
		if got, _ := Entries(namedFile(a)); len(got) != 0 {
			t.Errorf("%s: Entries accepted %+v", name, got)
		}
	}

	// An agent without a list is a claim. A list can be elsewhere if the evidence
	// is on the operator's domain.
	for _, list := range []string{"", "https://b.example/bot.json"} {
		a := namedAgent()
		a.Addresses = list
		if _, err := Parse(namedFile(a)); err != nil {
			t.Errorf("%q: %v", list, err)
		}
		if got, _ := Entries(namedFile(a)); len(got) != 1 || got[0].Addresses != list {
			t.Errorf("%q: got %+v", list, got)
		}
		if a.ListElsewhere() != (list != "") {
			t.Errorf("%q: got %v", list, a.ListElsewhere())
		}
	}

	// A SAIL file is used instead of a list, which older versions read.
	for _, list := range []string{"", good.Addresses} {
		a := namedAgent()
		a.Addresses, a.SAIL = list, "https://a.example/.well-known/sail"
		if _, err := Parse(namedFile(a)); err != nil || a.List() != a.SAIL {
			t.Errorf("%q: got %q, %v", list, a.List(), err)
		}
		if got, _ := Entries(namedFile(a)); len(got) != 1 || got[0].Addresses != a.SAIL {
			t.Errorf("%q: got %+v", list, got)
		}
	}

	// Two agents cannot share a User-Agent.
	other := good
	other.ID, other.Addresses = "b.example/ExampleBot", "https://b.example/bot.json"
	if _, err := Parse(namedFile(good, other)); err == nil {
		t.Error("two agents with one User-Agent were accepted")
	}
	if got, _ := Entries(namedFile(good, other)); len(got) != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestSigningAgentWithAName(t *testing.T) {
	a := agent()
	a.UserAgent, a.Addresses = "ExampleBot", "https://b.example/bot.json"
	if got, err := Entries(file(a)); err != nil || len(got) != 1 || got[0].UserAgent != a.UserAgent || got[0].ID != a.URL {
		t.Errorf("got %+v, %v", got, err)
	}
	// An ID from before it signed is kept.
	a.ID = "b.example/ExampleBot"
	if _, err := Parse(file(a)); err != nil {
		t.Error(err)
	}
	if got, _ := Entries(file(a)); len(got) != 1 || got[0].ID != a.ID || got[0].URL.ID != a.URL {
		t.Errorf("got %+v", got)
	}
	for name, change := range map[string]func(*Agent){
		"list without a name": func(a *Agent) { a.UserAgent = "" },
		"invalid ID":          func(a *Agent) { a.ID = "junk" },
	} {
		b := a
		change(&b)
		if _, err := Parse(file(b)); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}
