// Package hallmonitor identifies the bots and agents that send HTTP requests.
//
// It reports which agent sent a request, and whether that is proven. It never
// decides whether to allow a request. An agent is proven by a Web Bot Auth
// signature (draft-ietf-webbotauth-httpsig-protocol-01) or, with
// [WithPublishedAddresses], by an address that its operator publishes.
//
//	monitor, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
//	if err != nil {
//		return err
//	}
//	defer monitor.Close()
//	http.ListenAndServe(addr, hallmonitor.Middleware(monitor)(handler))
//
// A handler then calls [FromContext] to read the [Result]. Result.Agent is set
// only when the sender is proven:
//
//	res, _ := hallmonitor.FromContext(r.Context())
//	if res.Agent != nil {
//		log.Printf("sent by %s", res.Agent.ID)
//	}
//
// A request that names no known agent is [Unknown]. It can come from a person, or
// from a bot that does not say what it is.
package hallmonitor

import (
	"context"
	_ "embed" // for the registry
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/cabmorris/hallmonitor/internal/bridge"
	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/directory"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/named"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
	"github.com/cabmorris/hallmonitor/internal/verify"
	"github.com/cabmorris/hallmonitor/internal/yearbook"
)

// Status says whether the sender of a request is known and proven. These three
// values are the only ones there will ever be.
type Status int

const (
	// Unknown means that nothing in the request identifies its sender. It never
	// means that the sender is a person.
	Unknown Status = iota
	// Unverified means that the request names an agent and that this is not
	// proven. Result.Reason says why.
	Unverified
	// Verified means that the agent is proven. Result.Method says how.
	Verified
)

// String returns "unknown", "unverified" or "verified".
func (s Status) String() string {
	switch s {
	case Unverified:
		return "unverified"
	case Verified:
		return "verified"
	}
	return "unknown"
}

// MarshalText returns the same text as String, so that JSON and logs contain
// the word and not a number.
func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads what MarshalText writes.
func (s *Status) UnmarshalText(text []byte) error {
	for _, v := range []Status{Unknown, Unverified, Verified} {
		if string(text) == v.String() {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("hallmonitor: unknown status %q", text)
}

// Values of Result.Method.
const (
	methodSignature = "web-bot-auth"
	methodUserAgent = "user-agent"
	methodAddress   = "published-ip"
)

// Values of Result.Reason for a request that is not signed. The others are in
// internal/verify.
const (
	reasonAddressNotChecked = "address_not_checked"
	reasonAddressNotListed  = "address_not_listed"
	reasonAddressRefuted    = "address_refuted"
	reasonAddressUnknown    = "address_unknown"
	reasonListUnavailable   = "list_unavailable"
	reasonNoAddressList     = "no_address_list"
)

// Result is what a request says about its sender.
//
// Verified does not say that the agent is well behaved. With the method
// "web-bot-auth", the holder of a key published at the agent's URL signed the
// request, and a signature can be replayed until it expires. With "published-ip",
// the request names the agent and came from an address that its operator
// publishes for it, which is weaker: it covers everyone who can send from there.
type Result struct {
	Status Status `json:"status"`

	// Agent is the agent that sent the request. It is set when Status is
	// Verified, and nil otherwise. If several signatures are verified, it is the
	// agent of the first.
	Agent *Agent `json:"agent,omitempty"`

	// Claimed is the agent that an Unverified request names. It is not proven:
	// anyone can name any agent. Use it for logs and metrics, and never to
	// decide who sent the request. It is nil when Status is not Unverified, and
	// when a signed request names no valid agent URL.
	Claimed *Agent `json:"claimed,omitempty"`

	// Method is how the request was identified. It is empty when Status is
	// Unknown. Values may be added, so callers must handle ones they do not
	// know. The current values are:
	//
	//	web-bot-auth  a signature, valid or not
	//	user-agent    the User-Agent names an agent, which is never proof
	//	published-ip  the User-Agent names an agent, and the address is its operator's
	Method string `json:"method,omitempty"`

	// Reason says why Status is Unverified, and is empty otherwise. Use it for
	// logs and metrics. Values may be added, so callers must handle ones they
	// do not know. The current values with the method web-bot-auth are:
	//
	//	malformed              a header is invalid, or a label has no matching member
	//	missing_parameter      created, expires or keyid is absent
	//	missing_component      a required component is not signed, or a signed header is absent
	//	unsupported_component  a signed component is not implemented
	//	too_many_signatures    more than 4 Web Bot Auth signatures
	//	not_yet_valid          created is in the future
	//	expired                expires has passed
	//	window_too_long        expires is too long after created
	//	authority_mismatch     the request's host is not in WithHostnames
	//	unsupported_alg        the algorithm is not accepted
	//	alg_mismatch           the algorithm does not match the key
	//	test_key               the key is a published test key
	//	key_unavailable        the agent does not publish the key, or it could not be fetched
	//	unsupported_key        the key's type, size or declared use is not accepted
	//	key_not_yet_valid      the key's nbf is in the future
	//	key_expired            the key's exp has passed
	//	bad_signature          the signature does not match the request
	//
	// The current values with the method user-agent are:
	//
	//	address_not_checked    WithPublishedAddresses is not in use
	//	address_not_listed     the operator does not list the client's address. Its list can be incomplete
	//	address_refuted        the operator says that this agent does not send from the client's address
	//	address_unknown        the client's address is private or unreadable; see WithTrustedProxies
	//	list_unavailable       the operator's address list is not loaded
	//	no_address_list        the registry has no address list for the agent, so it cannot be proven
	Reason string `json:"reason,omitempty"`
}

// Agent is a bot or agent.
type Agent struct {
	// ID identifies the agent. The same agent has the same ID in every
	// version, so it is safe to store and compare. Compare the whole string and
	// do not parse it. For a listed agent that signs, it is the url in
	// yearbook/agents.json, unless the entry has an id. An agent that moves its
	// keys to another URL gets a new ID.
	ID string `json:"id"`
	// Name is the agent's name in the registry. It is empty if Listed is false.
	Name string `json:"name,omitempty"`
	// Operator is who runs the agent, from the registry. It is empty if Listed
	// is false.
	Operator string `json:"operator,omitempty"`
	// Listed says whether the agent is in the registry. It means known, not
	// approved. It is not proof either: a Claimed agent can be listed too.
	Listed bool `json:"listed"`
}

// Monitor identifies the senders of requests. Create one with New and share
// it: it is safe for concurrent use, and it holds the key cache.
type Monitor struct {
	verifier    *verify.Verifier
	directory   *directory.Directory
	static      verify.StaticKeys
	registry    atomic.Pointer[registry] // replaced, never changed
	trustedHost bool
	addresses   bool // check addresses against the operators' lists
	proxies     []netip.Prefix
}

type registry struct {
	byURL       map[string]Agent
	byUserAgent map[string]namedAgent
}

// namedAgent is an agent that requests can name in User-Agent.
type namedAgent struct {
	Agent
	list string // the URL of its operator's address list or SAIL file, or empty
}

//go:embed yearbook/agents.json
var registryFile []byte

func init() {
	bridge.Registry = registryFile
	bridge.Ready = func(m any) <-chan struct{} { return m.(*Monitor).directory.Ready() }
	bridge.SetAddresses = func(m any, url string, list []byte) error { return m.(*Monitor).directory.SetAddresses(url, list) }
}

// New returns a Monitor. Call Close when it is no longer needed.
//
// It needs WithHostnames or WithAnyHostname, and returns an error without either.
//
// By default it fetches the keys of any agent that a request names. Fetches use
// https, follow no redirects and never connect to a private address.
//
// New also starts fetching the keys of every agent in the registry, and keeps
// them fresh until Close. It downloads newer versions of the registry too, unless
// WithoutRegistryUpdates is given, and with WithPublishedAddresses the operators'
// address lists. It does not wait for any of this.
func New(opts ...Option) (*Monitor, error) {
	c := config{static: verify.StaticKeys{}}
	for _, o := range opts {
		o(&c)
	}
	switch {
	case !c.hostnamesGiven && !c.anyHostname:
		c.fail("no hostnames: pass WithHostnames with the hosts you serve, or WithAnyHostname")
	case c.hostnamesGiven && c.anyHostname:
		c.fail("WithHostnames and WithAnyHostname cannot be used together")
	}
	if err := errors.Join(c.errs...); err != nil {
		return nil, err
	}
	m := &Monitor{
		static:      c.static,
		trustedHost: c.trustForwardedHost,
		addresses:   c.publishedAddresses,
		proxies:     c.trustedProxies,
	}
	known, err := yearbook.Entries(bridge.Registry)
	if err != nil {
		return nil, fmt.Errorf("hallmonitor: %w", err)
	}
	updates := directory.Registry{URL: bridge.RegistryURL, Accept: m.acceptRegistry}
	if c.noRegistryUpdates {
		updates.URL = ""
	}
	m.directory = directory.New(directory.Config{
		Pinned:        m.setRegistry(known),
		Registry:      updates,
		PinnedOnly:    c.registryOnly,
		InlineTimeout: c.fetchTimeout,
		CacheFile:     c.cacheFile,
		Logger:        c.logger,
	})
	m.verifier = verify.New(verify.Config{
		Keys:        keySource{c.static, m.directory},
		Hostnames:   c.hostnames,
		MaxValidity: c.maxValidity,
		Logger:      c.logger,
	})
	return m, nil
}

// acceptRegistry uses a downloaded registry. Keys always come from the agent, so
// a bad registry cannot make a signature verify as another agent's. With
// WithPublishedAddresses it can make an address do so, because it says where
// each operator's list is.
func (m *Monitor) acceptRegistry(data []byte) (directory.Pins, error) {
	known, err := yearbook.Entries(data)
	if err != nil {
		return directory.Pins{}, err
	}
	if len(known) == 0 {
		return directory.Pins{}, errors.New("the registry has no usable agents")
	}
	return m.setRegistry(known), nil
}

// setRegistry replaces the registry and returns what to keep loaded for it.
func (m *Monitor) setRegistry(known []yearbook.Entry) (pins directory.Pins) {
	next := &registry{make(map[string]Agent, len(known)), map[string]namedAgent{}}
	for _, e := range known {
		a := Agent{ID: e.ID, Name: e.Name, Operator: e.Operator, Listed: true}
		if e.URL.ID != "" {
			next.byURL[e.URL.ID] = a
			if _, ok := m.static[e.URL.Key]; !ok { // static keys are never fetched
				pins.Agents = append(pins.Agents, e.URL)
			}
		}
		if e.UserAgent != "" {
			next.byUserAgent[e.UserAgent] = namedAgent{a, e.Addresses}
			if m.addresses && e.Addresses != "" {
				pins.AddressLists = append(pins.AddressLists, e.Addresses)
			}
		}
	}
	m.registry.Store(next)
	return pins
}

// Close stops background work and, with WithCacheFile, saves the key cache. A
// Monitor still works after Close, but fetches no more keys or address lists.
func (m *Monitor) Close() error { return m.directory.Close() }

// Identify reports who sent r. It does not change r or read its body.
//
// It makes no network call for a request that is not signed, or when the agent's
// keys are cached. Otherwise it waits for one fetch, up to the limit set by WithFetchTimeout or until r's context
// ends.
func (m *Monitor) Identify(r *http.Request) Result {
	// Most requests are not signed, so check that first.
	if len(r.Header["Signature-Input"]) == 0 {
		return m.identifyNamed(r)
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	msg := sigbase.FromRequest(r, scheme, sigbase.NormalizeAuthority(m.host(r), scheme))
	res := m.verifier.Verify(r.Context(), &msg)
	if !res.Signed {
		return m.identifyNamed(r)
	}
	// A signature that fails is reported, whatever the address says.
	agent := m.agent(res.Agent.ID)
	if res.Verified {
		return Result{Status: Verified, Agent: agent, Method: methodSignature}
	}
	return Result{Status: Unverified, Claimed: agent, Method: methodSignature, Reason: string(res.Reason)}
}

// identifyNamed identifies a request that has no Web Bot Auth signature by the
// agent that its User-Agent names. An address without a name is no evidence,
// because it does not say which of the operator's services sent the request.
func (m *Monitor) identifyNamed(r *http.Request) Result {
	known := m.registry.Load().byUserAgent
	if len(known) == 0 {
		return Result{}
	}
	var claimed *Agent
	var reason string
	var addr netip.Addr
	for token := range named.Tokens(r.UserAgent()) {
		a, ok := known[token]
		if !ok {
			continue
		}
		if claimed == nil && m.addresses {
			addr = named.ClientAddr(r, m.proxies)
		}
		agent := a.Agent // a copy, made only for a known name
		why := m.checkAddress(a.list, token, addr)
		if why == "" {
			return Result{Status: Verified, Agent: &agent, Method: methodAddress}
		}
		if claimed == nil { // report the first, unless a later one is proven
			claimed, reason = &agent, why
		}
	}
	if claimed == nil {
		return Result{}
	}
	return Result{Status: Unverified, Claimed: claimed, Method: methodUserAgent, Reason: reason}
}

// checkAddress returns why addr does not prove that a request came from the
// agent that names itself token, or "" if it does.
func (m *Monitor) checkAddress(list, token string, addr netip.Addr) string {
	if list == "" {
		return reasonNoAddressList
	}
	if !m.addresses {
		return reasonAddressNotChecked
	}
	if !directory.IsPublic(addr) {
		return reasonAddressUnknown
	}
	l := m.directory.Addresses(list)
	if l == nil {
		return reasonListUnavailable
	}
	switch l.Check(token, addr) {
	case directory.Listed:
		return ""
	case directory.Refuted:
		return reasonAddressRefuted
	}
	return reasonAddressNotListed
}

// agent returns a copy of the registry's entry for an agent URL, or an unlisted
// agent. It returns nil if url is empty.
func (m *Monitor) agent(url string) *Agent {
	if url == "" {
		return nil
	}
	a, ok := m.registry.Load().byURL[url]
	if !ok {
		a.ID = url
	}
	return &a
}

// host returns the host the client asked for.
func (m *Monitor) host(r *http.Request) string {
	if m.trustedHost {
		// Proxies append to this header, so the last value is the one from the
		// nearest proxy. A client can forge the earlier ones.
		if v := r.Header["X-Forwarded-Host"]; len(v) > 0 {
			last := v[len(v)-1]
			if h := strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:]); h != "" {
				return h
			}
		}
	}
	return r.Host
}

// keySource uses static keys for agents that have them, and never fetches for
// those agents.
type keySource struct {
	static    verify.StaticKeys
	directory *directory.Directory
}

func (k keySource) Lookup(ctx context.Context, agent canon.URL, keyID string) *jwk.Key {
	if set, ok := k.static[agent.Key]; ok {
		return set[keyID]
	}
	return k.directory.Lookup(ctx, agent, keyID)
}
