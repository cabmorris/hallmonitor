package hallmonitor

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/cabmorris/hallmonitor/internal/canon"
	"github.com/cabmorris/hallmonitor/internal/named"
	"github.com/cabmorris/hallmonitor/internal/verify"
)

// Option configures a Monitor. New reports options with invalid values.
type Option func(*config)

type config struct {
	hostnames          []string
	hostnamesGiven     bool
	anyHostname        bool
	trustForwardedHost bool
	registryOnly       bool
	noRegistryUpdates  bool
	publishedAddresses bool
	trustedProxies     []netip.Prefix
	static             verify.StaticKeys
	maxValidity        time.Duration
	fetchTimeout       time.Duration
	cacheFile          string
	logger             *slog.Logger
	errs               []error
}

func (c *config) fail(format string, args ...any) {
	c.errs = append(c.errs, fmt.Errorf("hallmonitor: "+format, args...))
}

// WithHostnames sets the hosts that you serve. A signed request for any other
// host is Unverified with reason authority_mismatch. A name without a port
// accepts every port. Wildcards are not supported.
//
// This stops replays from other sites. A site that an agent visits receives a
// signed request, and can send it on to you with its own Host.
func WithHostnames(names ...string) Option {
	return func(c *config) {
		c.hostnamesGiven = true
		if len(names) == 0 {
			c.fail("WithHostnames needs at least one hostname")
		}
		for _, n := range names {
			if n == "" || strings.ContainsAny(n, "/*@, ") {
				c.fail("invalid hostname %q: want a host with an optional port", n)
				continue
			}
			c.hostnames = append(c.hostnames, n)
		}
	}
}

// WithAnyHostname accepts signed requests for any host, instead of a list from
// WithHostnames. Use it only if something in front of this server rejects
// requests for hosts that you do not serve. Otherwise any site that an agent
// visits can replay the agent's signed request here, and it is Verified.
func WithAnyHostname() Option {
	return func(c *config) { c.anyHostname = true }
}

// WithTrustForwardedHost reads the request's host from X-Forwarded-Host when
// that header is present, using its last value. Use it only behind a proxy that
// sets the header on every request, because otherwise clients can.
func WithTrustForwardedHost() Option {
	return func(c *config) { c.trustForwardedHost = true }
}

// WithPublishedAddresses also proves an agent by its address. A request that is
// not signed is Verified if its User-Agent names an agent in the registry, and it
// comes from an address that the agent's operator publishes. Result.Method is
// then "published-ip".
//
// This is weaker than a signature, so it is off by default. Without it, a request
// that names an agent is Unverified with reason address_not_checked.
//
// The lists are downloaded when New is called, and then in the background. Until
// a list is loaded, the reason is list_unavailable. Behind a proxy, use
// WithTrustedProxies too.
func WithPublishedAddresses() Option {
	return func(c *config) { c.publishedAddresses = true }
}

// WithTrustedProxies names the proxies in front of this server, as addresses or
// prefixes such as "10.0.0.0/8". For a request from one of them, the client's
// address is read from X-Forwarded-For. It is the last entry there that is not
// one of these proxies.
//
// Each proxy must append the address it received the request from, or replace the
// header with it. List only your own proxies: anyone else in the list can choose
// the address that WithPublishedAddresses checks. Without this option,
// X-Forwarded-For is never read.
func WithTrustedProxies(proxies ...string) Option {
	return func(c *config) {
		if len(proxies) == 0 {
			c.fail("WithTrustedProxies needs at least one address or prefix")
		}
		for _, s := range proxies {
			p, err := named.ParseProxy(s)
			if err != nil {
				c.fail("invalid proxy %q: want an address or a prefix such as 10.0.0.0/8", s)
				continue
			}
			c.trustedProxies = append(c.trustedProxies, p)
		}
	}
}

// WithRegistryOnly verifies only agents in the registry, and agents given to
// WithStaticKeys. Other signed requests are Unverified with reason
// key_unavailable, and their keys are not fetched.
func WithRegistryOnly() Option {
	return func(c *config) { c.registryOnly = true }
}

// WithoutRegistryUpdates uses only the registry that is built into this version.
// By default, a Monitor downloads the newest registry from this project's GitHub
// repository when it starts and about once a day. Without updates, agents added
// later still verify by signature, but without a name, and not with
// WithRegistryOnly.
func WithoutRegistryUpdates() Option {
	return func(c *config) { c.noRegistryUpdates = true }
}

// WithStaticKeys supplies an agent's keys as a JSON Web Key Set, so they are
// never fetched. agentURL is the https URL that the agent sends in
// Signature-Agent. It is repeatable. For the same agent, the last call wins.
func WithStaticKeys(agentURL string, jwks []byte) Option {
	return func(c *config) {
		u, err := canon.Parse(agentURL)
		if err != nil {
			c.fail("invalid agent URL %q: want an absolute https URL", agentURL)
			return
		}
		if err := c.static.Add(u, jwks); err != nil {
			c.fail("keys for %s: %w", agentURL, err)
			return
		}
		if len(c.static[u.Key]) == 0 {
			c.fail("keys for %s: no valid public key", agentURL)
		}
	}
}

// WithMaxValidity sets the longest accepted time between a signature's created
// and expires. The default is 24 hours.
func WithMaxValidity(d time.Duration) Option {
	return func(c *config) {
		if d < time.Second {
			c.errs = append(c.errs, errors.New("hallmonitor: the maximum validity must be at least 1s"))
			return
		}
		c.maxValidity = d
	}
}

// WithFetchTimeout limits how long Identify waits for keys that are not cached.
// The default is 1 second.
func WithFetchTimeout(d time.Duration) Option {
	return func(c *config) {
		if d <= 0 {
			c.errs = append(c.errs, errors.New("hallmonitor: the fetch timeout must be positive"))
			return
		}
		c.fetchTimeout = d
	}
}

// WithCacheFile saves the key cache to path, and loads it in New, so that a
// restarted process can verify requests at once. Anyone who can write the file
// can choose the keys, so keep it in a directory that only this process can
// write.
func WithCacheFile(path string) Option {
	return func(c *config) { c.cacheFile = path }
}

// WithLogger sets the logger. Each signature is logged at debug level, without
// its value. The default discards logs.
func WithLogger(l *slog.Logger) Option {
	return func(c *config) { c.logger = l }
}
