package directory

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cabmorris/hallmonitor/internal/toml"
)

// SAIL is a format for published addresses (draft-kelley-webbotauth-sail-00). It
// names each agent, and can say that an agent sends from nowhere else.
//
// The draft says to follow up to five redirects (section 3). The guard follows
// none, so the registry has the URL that answers directly.

const (
	sailSchema = "draft-kelley-webbotauth-sail-00"
	maxSAIL    = 512 << 10           // section 4.1
	maxSAILAge = 30 * 24 * time.Hour // section 5
	maxSAILID  = 128                 // section 4.3.1
)

// SAIL is a SAIL file. It is immutable.
type SAIL struct {
	services map[string]sailService // by name, in lowercase
	prefixes map[netip.Prefix]sailPrefix
	bits     [2][]int // the lengths in prefixes, longest first: IPv4, then IPv6

	expires time.Time     // zero if absent
	after   time.Duration // from when the file is received
}

type sailService struct {
	exhaustive bool         // it sends from nowhere else
	sets       map[int]bool // indexes of its prefix sets
}

type sailPrefix struct {
	sets      []int // the sets that have it, without the ones that say nothing
	exclusive bool  // no other service of the operator sends from it
}

// sailSet is a prefix set, or the prefixes that a service lists directly.
type sailSet struct {
	prefixes  []netip.Prefix
	exclusive bool
	used      bool // a service sends from it
}

// ParseSAIL reads a SAIL file. It refuses the whole file if any part of it is
// invalid (section 4.2), or if a prefix is too wide to prove a sender.
func ParseSAIL(data []byte) (*SAIL, error) {
	doc, err := toml.Parse(data)
	if err != nil {
		return nil, err
	}
	s, err := newSAIL(doc)
	if err != nil {
		return nil, fmt.Errorf("SAIL file: %w", err)
	}
	return s, nil
}

func newSAIL(doc toml.Table) (*SAIL, error) {
	if v, _ := doc["schema"].(string); v != sailSchema {
		return nil, errors.New("unsupported schema")
	}
	s := &SAIL{services: map[string]sailService{}, prefixes: map[netip.Prefix]sailPrefix{}}
	if err := s.readDates(doc); err != nil {
		return nil, err
	}

	tables, err := optional[[]toml.Table](doc, "prefix_sets")
	if err != nil {
		return nil, err
	}
	var sets []sailSet
	names := map[string]int{}
	total := 0
	read := func(t toml.Table) (sailSet, error) {
		list, err := readPrefixes(t)
		if total += len(list); err == nil && total > maxPrefixes {
			err = errors.New("too many prefixes")
		}
		return sailSet{prefixes: list}, err
	}
	for _, t := range tables {
		name, err := identifier(t["name"])
		if err != nil {
			return nil, err
		}
		if _, ok := names[name]; ok {
			return nil, fmt.Errorf("the prefix set %q is listed twice", name)
		}
		set, err := read(t)
		if err != nil {
			return nil, err
		}
		if set.exclusive, err = optional[bool](t, "exclusive"); err != nil {
			return nil, err
		}
		names[name] = len(sets)
		sets = append(sets, set)
	}

	if tables, err = optional[[]toml.Table](doc, "services"); err != nil {
		return nil, err
	}
	for _, t := range tables {
		name, err := identifier(t["name"])
		if err != nil {
			return nil, err
		}
		if _, ok := s.services[name]; ok {
			return nil, fmt.Errorf("the service %q is listed twice", name)
		}
		service := sailService{sets: map[int]bool{}}
		if service.exhaustive, err = optional[bool](t, "exhaustive"); err != nil {
			return nil, err
		}
		refs, err := optional[[]any](t, "prefix_sets")
		if err != nil {
			return nil, err
		}
		for _, ref := range refs {
			id, err := identifier(ref)
			if err != nil {
				return nil, err
			}
			i, ok := names[id]
			if !ok {
				return nil, fmt.Errorf("there is no prefix set %q", id)
			}
			sets[i].used, service.sets[i] = true, true
		}
		own, err := read(t)
		if err != nil {
			return nil, err
		}
		if len(own.prefixes) > 0 {
			own.used, service.sets[len(sets)] = true, true
			sets = append(sets, own)
		}
		s.services[name] = service
	}
	s.resolve(sets)
	return s, nil
}

// readDates reads the keys that say how long the file is valid (section 4.3).
func (s *SAIL) readDates(doc toml.Table) error {
	modified, ok := doc["modified"].(time.Time)
	if !ok {
		return errors.New("modified is missing or not a date")
	}
	var err error
	if s.expires, err = optional[time.Time](doc, "expires"); err != nil {
		return err
	}
	after, err := optional[int64](doc, "expires_after")
	if err != nil {
		return err
	}
	_, hasDate := doc["expires"]
	_, hasAfter := doc["expires_after"]
	switch {
	case !hasDate && !hasAfter:
		return errors.New("there is no expiry")
	case hasDate && !s.expires.After(modified):
		return errors.New("expires is not later than modified")
	case after < 0:
		return errors.New("expires_after is negative")
	}
	s.after = maxSAILAge
	if hasAfter {
		s.after = time.Duration(min(after, int64(maxSAILAge/time.Second))) * time.Second
	}
	return nil
}

// resolve merges the sets (section 4.4.3).
func (s *SAIL) resolve(sets []sailSet) {
	for i, set := range sets {
		if !set.used && !set.exclusive {
			continue // it says nothing
		}
		for _, p := range set.prefixes {
			m := s.prefixes[p]
			if n := len(m.sets); n == 0 || m.sets[n-1] != i {
				m.sets = append(m.sets, i)
			}
			m.exclusive = m.exclusive || set.exclusive
			s.prefixes[p] = m
		}
	}
	for p := range s.prefixes {
		f := family(p.Addr())
		if !slices.Contains(s.bits[f], p.Bits()) {
			s.bits[f] = append(s.bits[f], p.Bits())
		}
	}
	for _, b := range s.bits {
		slices.SortFunc(b, func(x, y int) int { return y - x })
	}
}

func family(a netip.Addr) int {
	if a.Is4() {
		return 0
	}
	return 1
}

// Expires returns when a file received at a time stops being valid (section 5).
func (s *SAIL) Expires(received time.Time) time.Time {
	end := received.Add(s.after)
	if !s.expires.IsZero() && s.expires.Before(end) {
		return s.expires
	}
	return end
}

// Check implements Addresses, with the rules of section 7. A service that the file
// does not name is NotListed, because the file says nothing about it.
func (s *SAIL) Check(agent string, a netip.Addr) Answer {
	service, ok := s.services[strings.ToLower(agent)]
	if !ok {
		return NotListed
	}
	for _, bits := range s.bits[family(a)] {
		p, err := a.Prefix(bits)
		if err != nil {
			break
		}
		m, ok := s.prefixes[p]
		if !ok {
			continue
		}
		// The longest prefix decides alone (section 4.4.3).
		if slices.ContainsFunc(m.sets, func(i int) bool { return service.sets[i] }) {
			return Listed
		}
		if m.exclusive {
			return Refuted
		}
		break
	}
	if service.exhaustive {
		return Refuted
	}
	return NotListed
}

// Ranges implements Addresses.
func (s *SAIL) Ranges(agent string) int {
	service := s.services[strings.ToLower(agent)]
	n := 0
	for _, m := range s.prefixes {
		if slices.ContainsFunc(m.sets, func(i int) bool { return service.sets[i] }) {
			n++
		}
	}
	return n
}

// optional returns the value of a key, or the zero value if there is none.
func optional[T any](t toml.Table, key string) (T, error) {
	v, exists := t[key]
	out, ok := v.(T)
	if exists && !ok {
		return out, fmt.Errorf("%s has the wrong type", key)
	}
	return out, nil
}

// identifier reads a name, which is an HTTP token. Case does not count (section
// 4.3.1).
func identifier(v any) (string, error) {
	s, _ := v.(string)
	if s == "" || len(s) > maxSAILID {
		return "", errors.New("a name is missing or too long")
	}
	for i := range len(s) {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
			return "", fmt.Errorf("invalid name %q", s)
		}
	}
	return strings.ToLower(s), nil
}

func readPrefixes(t toml.Table) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, key := range []string{"ipv4_prefixes", "ipv6_prefixes"} {
		list, err := optional[[]any](t, key)
		if err != nil {
			return nil, err
		}
		for _, v := range list {
			text, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%s has the wrong type", key)
			}
			p, err := parsePrefix(text, key == "ipv4_prefixes")
			if err != nil {
				return nil, err
			}
			out = append(out, p)
		}
	}
	return out, nil
}
