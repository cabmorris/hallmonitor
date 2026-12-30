// Package hallmonitor identifies bots and agents from HTTP requests that carry
// Web Bot Auth signatures (draft-ietf-webbotauth-httpsig-protocol-01).
//
// It reports whether a request was signed, whether the signature is verified,
// and which agent sent it. It never decides whether to allow a request.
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
// A request without a Web Bot Auth signature is [Unsigned]. That means unknown:
// it can come from a person or from a bot that does not sign.
package hallmonitor

import (
	"context"
	_ "embed" // for the registry
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/cabmorris/hallmonitor/internal/bridge"
	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/directory"
	"github.com/cabmorris/hallmonitor/internal/jwk"
	"github.com/cabmorris/hallmonitor/internal/sigbase"
	"github.com/cabmorris/hallmonitor/internal/verify"
	"github.com/cabmorris/hallmonitor/internal/yearbook"
)

// Status says whether a request was signed and whether the signature is proven.
// These three values are the only ones there will ever be.
type Status int

const (
	// Unsigned means that no Web Bot Auth signature is present. The sender is
	// unknown.
	Unsigned Status = iota
	// Unverified means that the request is signed, but the signature could not
	// be proven. Result.Reason says why.
	Unverified
	// Verified means that the signature was proven against a key published at
	// the agent's URL.
	Verified
)

// String returns "unsigned", "unverified" or "verified".
func (s Status) String() string {
	switch s {
	case Unverified:
		return "unverified"
	case Verified:
		return "verified"
	}
	return "unsigned"
}

// MarshalText returns the same text as String, so that JSON and logs contain
// the word and not a number.
func (s Status) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText reads what MarshalText writes.
func (s *Status) UnmarshalText(text []byte) error {
	for _, v := range []Status{Unsigned, Unverified, Verified} {
		if string(text) == v.String() {
			*s = v
			return nil
		}
	}
	return fmt.Errorf("hallmonitor: unknown status %q", text)
}

// method is the value of Result.Method for Web Bot Auth.
const method = "web-bot-auth"

// Result is what a request says about its sender.
//
// When Status is Verified, the holder of a key published at the agent's URL
// signed the request. That does not say the agent is well behaved, and a
// signature can be replayed until it expires.
type Result struct {
	Status Status `json:"status"`

	// Agent is the agent that sent the request. It is set when Status is
	// Verified, and nil otherwise. If several signatures are verified, it is the
	// agent of the first.
	Agent *Agent `json:"agent,omitempty"`

	// Claimed is the agent that an Unverified request names. It is not proven:
	// anyone can name any agent. Use it for logs and metrics, and never to
	// decide who sent the request. It is nil when Status is not Unverified, and
	// when the request names no valid agent URL.
	Claimed *Agent `json:"claimed,omitempty"`

	// Method is how the request was identified. The only value now is
	// "web-bot-auth". It is empty when Status is Unsigned. Values may be added,
	// so callers must handle ones they do not know.
	Method string `json:"method,omitempty"`

	// Reason says why Status is Unverified, and is empty otherwise. Use it for
	// logs and metrics. Values may be added, so callers must handle ones they
	// do not know. The current values are:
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
	Reason string `json:"reason,omitempty"`
}

// Agent is a bot or agent.
type Agent struct {
	// ID identifies the agent. The same agent URL gives the same ID in every
	// version, so it is safe to store and compare. Compare the whole string and
	// do not parse it. For a listed agent, it is the url in
	// yearbook/agents.json. An agent that moves its keys to another URL gets a
	// new ID.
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
	registry    atomic.Pointer[map[string]Agent] // by ID; replaced, never changed
	trustedHost bool
}

//go:embed yearbook/agents.json
var registryFile []byte

func init() {
	bridge.Registry = registryFile
	bridge.Ready = func(i any) <-chan struct{} { return i.(*Monitor).directory.Ready() }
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
// WithoutRegistryUpdates is given. It does not wait for any of this.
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
	m := &Monitor{static: c.static, trustedHost: c.trustForwardedHost}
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

// acceptRegistry uses a downloaded registry. The registry only gives names to
// agent URLs, and keys always come from the agent, so a bad one cannot make a
// request verify as another agent.
func (m *Monitor) acceptRegistry(data []byte) ([]canon.URL, error) {
	known, err := yearbook.Entries(data)
	if err != nil {
		return nil, err
	}
	if len(known) == 0 {
		return nil, errors.New("the registry has no usable agents")
	}
	return m.setRegistry(known), nil
}

// setRegistry replaces the registry and returns the agents whose keys to keep
// loaded.
func (m *Monitor) setRegistry(known []yearbook.Entry) (pinned []canon.URL) {
	registry := make(map[string]Agent, len(known))
	for _, e := range known {
		registry[e.URL.ID] = Agent{ID: e.URL.ID, Name: e.Name, Operator: e.Operator, Listed: true}
		if _, ok := m.static[e.URL.Key]; !ok { // static keys are never fetched
			pinned = append(pinned, e.URL)
		}
	}
	m.registry.Store(&registry)
	return pinned
}

// Close stops background work and, with WithCacheFile, saves the key cache. An
// Monitor still works after Close, but fetches no more keys.
func (m *Monitor) Close() error { return m.directory.Close() }

// Identify reports who sent r. It does not change r or read its body.
//
// It makes no network call when the agent's keys are cached. Otherwise it waits
// for one fetch, up to the limit set by WithFetchTimeout or until r's context
// ends.
func (m *Monitor) Identify(r *http.Request) Result {
	// Most requests are unsigned, so check that first.
	if len(r.Header["Signature-Input"]) == 0 {
		return Result{}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	msg := sigbase.FromRequest(r, scheme, sigbase.NormalizeAuthority(m.host(r), scheme))
	res := m.verifier.Verify(r.Context(), &msg)
	if !res.Signed {
		return Result{}
	}
	agent := m.agent(res.Agent.ID)
	if res.Verified {
		return Result{Status: Verified, Agent: agent, Method: method}
	}
	return Result{Status: Unverified, Claimed: agent, Method: method, Reason: string(res.Reason)}
}

// agent returns a copy of the registry's entry for id, or an unlisted agent. It
// returns nil if id is empty.
func (m *Monitor) agent(id string) *Agent {
	if id == "" {
		return nil
	}
	a, ok := (*m.registry.Load())[id]
	if !ok {
		a.ID = id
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
