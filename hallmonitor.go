// Package hallmonitor identifies bots and agents from HTTP requests that carry
// Web Bot Auth signatures (draft-ietf-webbotauth-httpsig-protocol-01).
//
// It reports whether a request was signed, whether the signature is verified,
// and which agent sent it. It never decides whether to allow a request.
//
//	id, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
//	if err != nil {
//		return err
//	}
//	defer id.Close()
//	http.ListenAndServe(addr, hallmonitor.Middleware(id)(handler))
//
// A handler then calls [FromContext] to read the [Result].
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

// method is the value of Result.Method for Web Bot Auth.
const method = "web-bot-auth"

// Result is what a request says about its sender.
//
// When Status is Unverified, Agent is a claim. Anyone can put any agent's URL
// in a request, so do not treat an unverified Agent as the sender. When Status
// is Verified, the holder of a key published at the agent's URL signed the
// request. That does not say the agent is well behaved, and a signature can be
// replayed until it expires.
type Result struct {
	Status Status

	// Agent is the agent that the request names. It is nil when Status is
	// Unsigned, and when no agent URL could be read. If several signatures are
	// verified, it is the agent of the first.
	Agent *Agent

	// Method is how the request was identified. The only value now is
	// "web-bot-auth". It is empty when Status is Unsigned. Values may be added,
	// so callers must handle ones they do not know.
	Method string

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
	Reason string
}

// Agent is a bot or agent.
type Agent struct {
	// ID identifies the agent. It is stable and opaque: compare it, store it
	// and log it, but do not parse it, because its format can change.
	ID string
	// Name is the agent's name in the registry. It is empty if Listed is false.
	Name string
	// Operator is who runs the agent, from the registry. It is empty if Listed
	// is false.
	Operator string
	// Listed says whether the agent is in the registry. It does not depend on
	// Status: an unverified request can name a listed agent.
	Listed bool
}

// Identifier identifies the senders of requests. Create one with New and share
// it: it is safe for concurrent use, and it holds the key cache.
type Identifier struct {
	verifier    *verify.Verifier
	directory   *directory.Directory
	registry    map[string]Agent // by ID
	trustedHost bool
}

//go:embed yearbook/agents.json
var registryFile []byte

func init() {
	bridge.Registry = registryFile
	bridge.Ready = func(i any) <-chan struct{} { return i.(*Identifier).directory.Ready() }
}

// New returns an Identifier. Call Close when it is no longer needed.
//
// With no options, it accepts signatures for any host, and it fetches the keys
// of any agent that a request names. Fetches use https, follow no redirects and
// never connect to a private address.
//
// New also starts fetching the keys of every agent in the registry, and keeps
// them fresh until Close. It does not wait for those fetches.
func New(opts ...Option) (*Identifier, error) {
	c := config{static: verify.StaticKeys{}}
	for _, o := range opts {
		o(&c)
	}
	if err := errors.Join(c.errs...); err != nil {
		return nil, err
	}
	known, err := yearbook.Parse(bridge.Registry)
	if err != nil {
		return nil, fmt.Errorf("hallmonitor: %w", err)
	}
	registry := make(map[string]Agent, len(known.Agents))
	var pinned []canon.URL
	for _, a := range known.Agents {
		u, err := canon.Parse(a.URL)
		if err != nil {
			return nil, fmt.Errorf("hallmonitor: registry: %w", err)
		}
		registry[u.ID] = Agent{ID: u.ID, Name: a.Name, Operator: a.Operator, Listed: true}
		if _, ok := c.static[u.Key]; !ok { // static keys are never fetched
			pinned = append(pinned, u)
		}
	}
	d := directory.New(directory.Config{
		Pinned:        pinned,
		PinnedOnly:    c.registryOnly,
		InlineTimeout: c.fetchTimeout,
		CacheFile:     c.cacheFile,
		Logger:        c.logger,
	})
	return &Identifier{
		directory:   d,
		registry:    registry,
		trustedHost: c.trustForwardedHost,
		verifier: verify.New(verify.Config{
			Keys:        keySource{c.static, d},
			Hostnames:   c.hostnames,
			MaxValidity: c.maxValidity,
			Logger:      c.logger,
		}),
	}, nil
}

// Close stops background work and, with WithCacheFile, saves the key cache. An
// Identifier still works after Close, but fetches no more keys.
func (i *Identifier) Close() error { return i.directory.Close() }

// Identify reports who sent r. It does not change r or read its body.
//
// It makes no network call when the agent's keys are cached. Otherwise it waits
// for one fetch, up to the limit set by WithFetchTimeout or until r's context
// ends.
func (i *Identifier) Identify(r *http.Request) Result {
	// Most requests are unsigned, so check that first.
	if len(r.Header["Signature-Input"]) == 0 {
		return Result{}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	m := sigbase.FromRequest(r, scheme, sigbase.NormalizeAuthority(i.host(r), scheme))
	res := i.verifier.Verify(r.Context(), &m)
	if !res.Signed {
		return Result{}
	}
	out := Result{Status: Unverified, Method: method, Reason: string(res.Reason)}
	if res.Verified {
		out.Status = Verified
	}
	if res.Agent.ID != "" {
		agent, ok := i.registry[res.Agent.ID]
		if !ok {
			agent.ID = res.Agent.ID
		}
		out.Agent = &agent
	}
	return out
}

// host returns the host the client asked for.
func (i *Identifier) host(r *http.Request) string {
	if i.trustedHost {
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
