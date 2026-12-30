// Package yearbook reads and writes the registry of known agents.
//
// The registry is two files. agents.txt lists the directory URLs in the format
// of draft-meunier-webbotauth-registry-04 section 4.2, for other tools.
// agents.json holds the same agents with their names and provenance.
package yearbook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/cabmorris/hallmonitor/internal/canon"
)

const (
	version   = 1
	maxSize   = 16 << 20
	maxAgents = 5000
	maxName   = 100
)

// Sources say how an agent was found.
const (
	SourceOperatorDoc = "operator-doc" // the operator's documentation gives the URL
	SourceProbe       = "probe"        // attendance found the directory
	SourceSubmission  = "submission"   // the operator opened a pull request
	SourceObserved    = "observed"     // a deployment saw the URL in requests
)

var sources = []string{SourceOperatorDoc, SourceProbe, SourceSubmission, SourceObserved}

// Changes in a key history.
const (
	KeyAdded   = "added"
	KeyRemoved = "removed"
)

// File is agents.json.
type File struct {
	Version int     `json:"version"`
	Agents  []Agent `json:"agents"`
}

// Agent is one registry entry. Dates are UTC, as YYYY-MM-DD.
type Agent struct {
	URL       string   `json:"url"` // canonical, without a query
	Name      string   `json:"name"`
	Operator  string   `json:"operator"`
	Source    string   `json:"source"`
	Evidence  string   `json:"evidence"` // a public page or directory of the operator
	FirstSeen string   `json:"first_seen"`
	LastFetch string   `json:"last_fetch"` // the last successful one
	Keys      []string `json:"keys"`       // thumbprints in the last fetch, sorted
	// History is append-only.
	History []KeyChange `json:"history"`
}

// KeyChange records a key that appeared in or left a directory.
type KeyChange struct {
	Date       string `json:"date"`
	Change     string `json:"change"`
	Thumbprint string `json:"thumbprint"`
}

// Parse reads and validates agents.json.
func Parse(data []byte) (*File, error) {
	if len(data) > maxSize {
		return nil, errors.New("yearbook: file too large")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	f := &File{}
	if err := dec.Decode(f); err != nil {
		return nil, fmt.Errorf("yearbook: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("yearbook: data after the registry")
	}
	if f.Version != version {
		return nil, fmt.Errorf("yearbook: unsupported version %d", f.Version)
	}
	if len(f.Agents) > maxAgents {
		return nil, errors.New("yearbook: too many agents")
	}
	seen := make(map[string]bool, len(f.Agents))
	for i := range f.Agents {
		a := &f.Agents[i]
		if err := a.validate(); err != nil {
			return nil, fmt.Errorf("yearbook: %q: %w", a.URL, err)
		}
		if seen[a.URL] {
			return nil, fmt.Errorf("yearbook: %q is listed twice", a.URL)
		}
		seen[a.URL] = true
	}
	return f, nil
}

// Entry is what the library uses from an agent's entry.
type Entry struct {
	URL      canon.URL
	Name     string
	Operator string
}

// Entries reads agents.json for the library, which can be older than the file.
// It ignores fields it does not know and skips entries it cannot use, so that
// the format can grow. Parse is the strict check for the repository.
func Entries(data []byte) ([]Entry, error) {
	if len(data) > maxSize {
		return nil, errors.New("yearbook: file too large")
	}
	var f struct {
		Version int               `json:"version"`
		Agents  []json.RawMessage `json:"agents"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("yearbook: %w", err)
	}
	if f.Version != version {
		return nil, fmt.Errorf("yearbook: unsupported version %d", f.Version)
	}
	if len(f.Agents) > maxAgents {
		return nil, errors.New("yearbook: too many agents")
	}
	out := make([]Entry, 0, len(f.Agents))
	seen := make(map[string]bool, len(f.Agents))
	for _, raw := range f.Agents {
		var a struct {
			URL      string `json:"url"`
			Name     string `json:"name"`
			Operator string `json:"operator"`
		}
		if json.Unmarshal(raw, &a) != nil || !validName(a.Name) || !validName(a.Operator) {
			continue
		}
		u, ok := canonical(a.URL)
		if !ok || seen[u.ID] {
			continue
		}
		seen[u.ID] = true
		out = append(out, Entry{u, a.Name, a.Operator})
	}
	return out, nil
}

// canonical parses a URL that must be in canonical form, without a query.
func canonical(s string) (canon.URL, bool) {
	u, err := canon.Parse(s)
	return u, err == nil && u.Key == s && u.ID == s
}

func (a *Agent) validate() error {
	if _, ok := canonical(a.URL); !ok {
		return errors.New("the URL must be canonical and have no query")
	}
	for _, s := range []string{a.Name, a.Operator} {
		if !validName(s) {
			return fmt.Errorf("invalid name or operator %q", s)
		}
	}
	if !slices.Contains(sources, a.Source) {
		return fmt.Errorf("unknown source %q", a.Source)
	}
	if _, err := canon.Parse(a.Evidence); err != nil {
		return errors.New("the evidence must be an https URL")
	}
	for _, d := range []string{a.FirstSeen, a.LastFetch} {
		if !validDate(d) {
			return fmt.Errorf("invalid date %q", d)
		}
	}
	if a.LastFetch < a.FirstSeen {
		return errors.New("the last fetch is before the first")
	}
	// Replaying the history must give the current keys.
	current := map[string]bool{}
	last := a.FirstSeen
	for _, h := range a.History {
		if !validDate(h.Date) || h.Date < last {
			return errors.New("the key history is out of order")
		}
		last = h.Date
		switch {
		case !validThumbprint(h.Thumbprint):
			return fmt.Errorf("invalid thumbprint %q", h.Thumbprint)
		case h.Change == KeyAdded && !current[h.Thumbprint]:
			current[h.Thumbprint] = true
		case h.Change == KeyRemoved && current[h.Thumbprint]:
			delete(current, h.Thumbprint)
		default:
			return errors.New("the key history contradicts itself")
		}
	}
	if len(a.Keys) != len(current) || !slices.IsSorted(a.Keys) {
		return errors.New("the keys do not match the key history")
	}
	for i, k := range a.Keys {
		if !current[k] || (i > 0 && a.Keys[i-1] == k) {
			return errors.New("the keys do not match the key history")
		}
	}
	return nil
}

// validName accepts text that is safe in an HTTP header, a log and a page. The
// sidecar puts names in headers, so they are ASCII.
func validName(s string) bool {
	if s == "" || len(s) > maxName || strings.TrimSpace(s) != s {
		return false
	}
	for i := range len(s) {
		if s[i] < 0x20 || s[i] > 0x7e || s[i] == '<' || s[i] == '>' {
			return false
		}
	}
	return true
}

func validDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// validThumbprint accepts a base64url SHA-256 value.
func validThumbprint(s string) bool {
	if len(s) != 43 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Record stores the keys of a successful fetch and extends the history.
func (a *Agent) Record(now time.Time, thumbprints []string) {
	date := now.UTC().Format(time.DateOnly)
	keys := slices.Clone(thumbprints)
	slices.Sort(keys)
	keys = slices.Compact(keys)
	for _, k := range a.Keys {
		if !slices.Contains(keys, k) {
			a.History = append(a.History, KeyChange{date, KeyRemoved, k})
		}
	}
	for _, k := range keys {
		if !slices.Contains(a.Keys, k) {
			a.History = append(a.History, KeyChange{date, KeyAdded, k})
		}
	}
	if a.FirstSeen == "" {
		a.FirstSeen = date
	}
	a.Keys, a.LastFetch = keys, date
}

// Extends reports whether a is a later state of old: the same agent, with
// nothing in the history changed or removed.
func (a *Agent) Extends(old *Agent) bool {
	return a.URL == old.URL && a.FirstSeen == old.FirstSeen && a.LastFetch >= old.LastFetch &&
		len(a.History) >= len(old.History) && slices.Equal(a.History[:len(old.History)], old.History)
}

// Find returns the entry for a canonical URL, or nil.
func (f *File) Find(url string) *Agent {
	for i := range f.Agents {
		if f.Agents[i].URL == url {
			return &f.Agents[i]
		}
	}
	return nil
}

// Marshal returns agents.json, sorted by URL.
func (f *File) Marshal() ([]byte, error) {
	slices.SortFunc(f.Agents, func(a, b Agent) int { return strings.Compare(a.URL, b.URL) })
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(f); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// List returns agents.txt.
func (f *File) List() []byte {
	var b bytes.Buffer
	b.WriteString("# Agents that publish Web Bot Auth keys, by their key directory.\n")
	b.WriteString("# agents.json has their names and provenance. cmd/attendance writes both files.\n")
	for i := range f.Agents {
		b.WriteString(f.Agents[i].URL + "\n")
	}
	return b.Bytes()
}

// ParseList reads the https entries of a registry list. It returns an error for
// a line that is not in the draft's format, and skips data URLs, which hold
// inline cards.
func ParseList(data []byte) ([]string, error) {
	if len(data) > maxSize || !utf8.Valid(data) {
		return nil, errors.New("yearbook: the list is too large or not UTF-8")
	}
	var out []string
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(data))
	n := 0
	for line := range strings.SplitSeq(text, "\n") {
		n++
		line, _, _ = strings.Cut(line, "#")
		if line = strings.TrimRight(line, " \t"); line == "" || strings.HasPrefix(line, "data:") {
			continue
		}
		if _, err := canon.Parse(line); err != nil {
			return nil, fmt.Errorf("yearbook: line %d is not an https URL", n)
		}
		out = append(out, line)
	}
	return out, nil
}
