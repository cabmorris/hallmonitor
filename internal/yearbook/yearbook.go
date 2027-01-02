// Package yearbook reads and writes the registry of known agents.
//
// The registry is two files. agents.json holds the agents with their names and
// provenance: those that sign are in agents, and those that only name themselves
// are in named_agents. agents.txt lists the directory URLs of agents in
// the format of draft-meunier-webbotauth-registry-04 section 4.2, for other tools.
package yearbook

import (
	"bytes"
	"cmp"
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
	// NamedAgents publish no keys. Versions before 0.3 ignore them, and would try
	// to fetch keys for them if they were in Agents.
	NamedAgents []NamedAgent `json:"named_agents,omitempty"`
}

// NamedAgent is an agent that is known by its User-Agent. Without Addresses, it
// can only be a claim.
type NamedAgent struct {
	ID        string `json:"id"` // the operator's domain, a slash and UserAgent
	Name      string `json:"name"`
	Operator  string `json:"operator"`
	UserAgent string `json:"user_agent"`          // the product token, such as ExampleBot
	Addresses string `json:"addresses,omitempty"` // the URL of the operator's address list
	// SAIL is the URL of the operator's SAIL file, which is used instead of
	// Addresses. It has its own field because versions before 0.4 cannot read one.
	SAIL      string `json:"sail,omitempty"`
	Source    string `json:"source"`
	Evidence  string `json:"evidence"` // the operator's page that gives UserAgent and Addresses
	FirstSeen string `json:"first_seen"`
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

	// ID is set only for an agent that was in NamedAgents before it published
	// keys, so that it keeps the ID it had. The ID is otherwise URL.
	ID string `json:"id,omitempty"`
	// UserAgent, Addresses and SAIL are as in NamedAgent.
	UserAgent string `json:"user_agent,omitempty"`
	Addresses string `json:"addresses,omitempty"`
	SAIL      string `json:"sail,omitempty"`
}

// List returns the URL that says where the agent sends from, or "".
func (a *Agent) List() string { return cmp.Or(a.SAIL, a.Addresses) }

// List returns the URL that says where the agent sends from, or "".
func (a *NamedAgent) List() string { return cmp.Or(a.SAIL, a.Addresses) }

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
	if len(f.Agents)+len(f.NamedAgents) > maxAgents {
		return nil, errors.New("yearbook: too many agents")
	}
	seen := make(map[string]bool, len(f.Agents)+len(f.NamedAgents))
	once := func(kind, s string) error {
		if s == "" {
			return nil
		}
		if seen[kind+s] {
			return fmt.Errorf("yearbook: %q is listed twice", s)
		}
		seen[kind+s] = true
		return nil
	}
	for i := range f.Agents {
		a := &f.Agents[i]
		if err := a.validate(); err != nil {
			return nil, fmt.Errorf("yearbook: %q: %w", a.URL, err)
		}
		if err := errors.Join(once("id ", a.URL), once("id ", a.ID), once("user agent ", a.UserAgent)); err != nil {
			return nil, err
		}
	}
	for i := range f.NamedAgents {
		a := &f.NamedAgents[i]
		if err := a.validate(); err != nil {
			return nil, fmt.Errorf("yearbook: %q: %w", a.ID, err)
		}
		if err := errors.Join(once("id ", a.ID), once("user agent ", a.UserAgent)); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Entry is what the library uses from an agent's entry.
type Entry struct {
	URL       canon.URL // the zero value for an agent that publishes no keys
	ID        string
	Name      string
	Operator  string
	UserAgent string // empty if the agent is known only by its signature
	Addresses string // an address list or a SAIL file, or empty if the operator publishes neither
}

// Entries reads agents.json for the library, which can be older than the file.
// It ignores fields it does not know and skips entries it cannot use, so that
// the format can grow. Parse is the strict check for the repository.
func Entries(data []byte) ([]Entry, error) {
	if len(data) > maxSize {
		return nil, errors.New("yearbook: file too large")
	}
	var f struct {
		Version     int               `json:"version"`
		Agents      []json.RawMessage `json:"agents"`
		NamedAgents []json.RawMessage `json:"named_agents"`
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("yearbook: %w", err)
	}
	if f.Version != version {
		return nil, fmt.Errorf("yearbook: unsupported version %d", f.Version)
	}
	if len(f.Agents)+len(f.NamedAgents) > maxAgents {
		return nil, errors.New("yearbook: too many agents")
	}
	out := make([]Entry, 0, len(f.Agents)+len(f.NamedAgents))
	seen := make(map[string]bool, cap(out))
	seenUA := map[string]bool{}
	add := func(raw json.RawMessage, signs bool) {
		var a struct {
			URL       string `json:"url"`
			ID        string `json:"id"`
			Name      string `json:"name"`
			Operator  string `json:"operator"`
			UserAgent string `json:"user_agent"`
			Addresses string `json:"addresses"`
			SAIL      string `json:"sail"`
			Evidence  string `json:"evidence"`
		}
		if json.Unmarshal(raw, &a) != nil || !validName(a.Name) || !validName(a.Operator) {
			return
		}
		e := Entry{ID: a.ID, Name: a.Name, Operator: a.Operator}
		if signs {
			u, ok := canonical(a.URL)
			if !ok {
				return
			}
			e.URL = u
			if !validID(e.ID) {
				e.ID = u.ID
			}
		}
		if validateNamed(a.UserAgent, a.Addresses, a.SAIL) == nil && !seenUA[a.UserAgent] {
			e.UserAgent, e.Addresses = a.UserAgent, cmp.Or(a.SAIL, a.Addresses)
		}
		if !signs && (e.UserAgent == "" || !matchesID(e.ID, e.UserAgent, a.Addresses, a.SAIL, a.Evidence)) {
			return
		}
		if seen[e.ID] || (signs && seen[e.URL.ID]) {
			return
		}
		seen[e.ID], seenUA[e.UserAgent] = true, true
		if signs {
			seen[e.URL.ID] = true
		}
		out = append(out, e)
	}
	for _, raw := range f.Agents {
		add(raw, true)
	}
	for _, raw := range f.NamedAgents {
		add(raw, false)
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
	if err := validateCommon(a.Name, a.Operator, a.Source, a.Evidence); err != nil {
		return err
	}
	if a.ID != "" && !validID(a.ID) {
		return fmt.Errorf("invalid ID %q", a.ID)
	}
	if a.UserAgent != "" || a.Addresses != "" || a.SAIL != "" {
		if err := validateNamed(a.UserAgent, a.Addresses, a.SAIL); err != nil {
			return err
		}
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

func (a *NamedAgent) validate() error {
	if err := validateCommon(a.Name, a.Operator, a.Source, a.Evidence); err != nil {
		return err
	}
	if err := validateNamed(a.UserAgent, a.Addresses, a.SAIL); err != nil {
		return err
	}
	if !validDate(a.FirstSeen) {
		return fmt.Errorf("invalid date %q", a.FirstSeen)
	}
	if !matchesID(a.ID, a.UserAgent, a.Addresses, a.SAIL, a.Evidence) {
		return errors.New("the ID must be the operator's domain, a slash and the user agent. A SAIL file must be on that domain, and so must an address list or the evidence")
	}
	return nil
}

func validateCommon(name, operator, source, evidence string) error {
	for _, s := range []string{name, operator} {
		if !validName(s) {
			return fmt.Errorf("invalid name or operator %q", s)
		}
	}
	if !slices.Contains(sources, source) {
		return fmt.Errorf("unknown source %q", source)
	}
	if _, err := canon.Parse(evidence); err != nil {
		return errors.New("the evidence must be an https URL")
	}
	return nil
}

func validateNamed(userAgent, addresses, sail string) error {
	if !validUserAgent(userAgent) {
		return fmt.Errorf("invalid user agent %q: want a product token", userAgent)
	}
	if addresses != "" && !validListURL(addresses) {
		return fmt.Errorf("invalid address list %q: want a canonical https URL without a query", addresses)
	}
	if canon.IsSAIL(addresses) {
		return errors.New("a SAIL file goes in sail, and not in addresses")
	}
	if sail != "" && (!validListURL(sail) || !canon.IsSAIL(sail)) {
		return fmt.Errorf("invalid SAIL file %q: want https://DOMAIN/.well-known/sail", sail)
	}
	return nil
}

// validUserAgent accepts a product token. It needs a letter and a length that no
// ordinary word in a browser's User-Agent has by accident.
func validUserAgent(s string) bool {
	if len(s) < 4 || len(s) > maxName {
		return false
	}
	for i := range len(s) {
		if !IsTokenByte(s[i]) {
			return false
		}
	}
	return !slices.Contains(browserTokens, s)
}

// browserTokens are in the User-Agent of ordinary browsers.
var browserTokens = []string{"Mozilla", "AppleWebKit", "KHTML", "Gecko", "Chrome", "Chromium", "Safari", "Mobile",
	"Version", "Firefox", "Edg", "EdgA", "EdgiOS", "CriOS", "FxiOS", "OPR", "Windows", "Macintosh", "Intel", "Linux",
	"X11", "Win64", "x86_64", "Android", "iPhone", "iPad", "compatible", "like", "HeadlessChrome"}

// IsTokenByte reports whether c can be part of a product token. It leaves out
// the punctuation of HTTP tokens that no known agent uses.
func IsTokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}

func validListURL(s string) bool {
	u, err := canon.Parse(s)
	return err == nil && u.ID == s && u.Fetch == s
}

// validID accepts a domain, a slash and a product token.
func validID(id string) bool {
	domain, token, ok := strings.Cut(id, "/")
	if !ok || !validUserAgent(token) || !strings.Contains(domain, ".") {
		return false
	}
	u, err := canon.Parse("https://" + domain + "/")
	return err == nil && u.ID == "https://"+domain+"/"
}

// matchesID reports whether id names userAgent, and any list is on id's domain. A
// list can also be elsewhere if the evidence is on that domain. The registry tool
// then checks that the evidence links to the list. A SAIL file speaks only for the
// host that serves it, so it must be on id's domain.
func matchesID(id, userAgent, list, sail, evidence string) bool {
	_, token, _ := strings.Cut(id, "/")
	return validID(id) && token == userAgent && (sail == "" || onDomain(id, sail)) && (list == "" || onDomain(id, list) || onDomain(id, evidence))
}

// ListElsewhere reports whether a's list is outside the domain in its ID.
func (a *NamedAgent) ListElsewhere() bool {
	return a.Addresses != "" && !onDomain(a.ID, a.Addresses)
}

// onDomain reports whether a URL is on the domain in id, or below it.
func onDomain(id, url string) bool {
	domain, _, _ := strings.Cut(id, "/")
	u, err := canon.Parse(url)
	if err != nil {
		return false
	}
	host, _, _ := strings.Cut(strings.TrimPrefix(u.ID, "https://"), "/")
	return host == domain || strings.HasSuffix(host, "."+domain)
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

// FindNamed returns the entry for an ID, or nil.
func (f *File) FindNamed(id string) *NamedAgent {
	for i := range f.NamedAgents {
		if f.NamedAgents[i].ID == id {
			return &f.NamedAgents[i]
		}
	}
	return nil
}

// Marshal returns agents.json, sorted by URL and ID.
func (f *File) Marshal() ([]byte, error) {
	slices.SortFunc(f.Agents, func(a, b Agent) int { return strings.Compare(a.URL, b.URL) })
	slices.SortFunc(f.NamedAgents, func(a, b NamedAgent) int { return strings.Compare(a.ID, b.ID) })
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
