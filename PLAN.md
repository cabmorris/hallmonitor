# Hall Monitor: Implementation Plan

Hall Monitor is an open-source Go library and sidecar that identifies bots and agents. For each request, it reports which agent sent it and whether that is proven. An agent is proven by a Web Bot Auth signature (HTTP Message Signatures for automated traffic) or, if the caller turns it on, by an address that its operator publishes. It does not decide whether to allow the request.

## 1. Goals and non-goals

| Goals | Non-goals |
|---|---|
| Identify bots and agents that sign, or that name themselves, from an HTTP request | Authorization: allow, deny, rate limiting, or policy |
| Return a stable, protocol-agnostic result | Detecting bots that do not say what they are (proposed in section 15) |
| Run fast: p99 under 100µs per check with a warm cache | Replay prevention: nonce stores or enforcement |
| Drop into Go apps and in front of any stack | Signing on behalf of production agents (the signer exists for testing) |
| Maintain an open registry of known agents | Redistributing third-party bot directories |

## 2. Decisions

| Area | Decision |
|---|---|
| Name | Hall Monitor. Module `github.com/<owner>/hallmonitor`. Take `<owner>` from the git remote |
| License | Apache-2.0 |
| Ownership | Personal project, personal GitHub account |
| Spec | Pin to `draft-ietf-webbotauth-httpsig-protocol-01`. Registry format follows `draft-meunier-webbotauth-registry-04`. Keep the tag check, header parsing and agent-URL rules in one package each, because the working group is still debating them |
| Scope | Identification only. Never rejects a request |
| Result statuses | `Unknown`, `Unverified`, `Verified`. A closed set that never changes |
| Agent identity | One opaque `Agent.ID` string per agent, for every method. For an agent that signs, the key directory URL named by `Signature-Agent`, normalized per section 7. For a listed agent without keys, its operator's domain and its name, such as `openai.com/ChatGPT-User`. An agent that starts to sign keeps the ID it has, through the registry's `id` field |
| Names and addresses | A name in `User-Agent` is a claim. With `WithPublishedAddresses`, the name together with an address that the operator publishes for it is proof. Off by default, because it is weaker than a signature. See section 7 |
| Client address | The address of the connection. `X-Forwarded-For` is read only for a connection from a proxy in `WithTrustedProxies` |
| Legacy header | Accept the bare-string `Signature-Agent` form as a one-member dictionary. |
| Other HTTP signatures | Signatures without `tag="web-bot-auth"` belong to other protocols and are ignored. A request with only those is treated as one without signatures |
| Algorithms | Ed25519, RSA-PSS-SHA512, ECDSA P-256 SHA-256. Reject HMAC |
| Validity window | Reject signatures valid for longer than 24h (configurable). Allow 60s clock skew |
| Directory redirects | Never followed |
| Directory response signatures | Validated when present. Not required for keys fetched directly |
| Known test keys | Rejected. The draft's test vectors use these keys, so tests disable the check through an unexported switch |
| Key validity | Honor `nbf` and `exp` on each key |
| Input limits | At most 4 Web Bot Auth signatures per request, 8 KiB per signature header, RSA keys of 2048 to 4096 bits |
| Unlisted agents | Open mode by default: fetch any agent URL behind the SSRF guard. Registry-only mode is one config switch |
| Multiple signatures | Every signature evaluated independently. `Agent` is the first verified signature in header order |
| Agent URL scheme | `https` only, including agents supplied through `WithStaticKeys`. Any other scheme is `malformed` |
| Authority check | Compare the signed `@authority` against configured hostnames. The caller must configure them or accept any host explicitly, because a site that an agent visits can replay its request elsewhere with the original `Host`. `@authority` is rebuilt from the request's host. If that host is not one of the configured hostnames, the reason is `authority_mismatch`. Never trust `X-Forwarded-Host` unless configured to |
| Request scheme | `https` when the request arrived over TLS. Otherwise a proxy may have ended TLS, so a signature that covers the scheme is checked as `https` first and then as `http` |
| Dependencies | Go standard library and `golang.org/x` only. Support the two most recent Go releases (1.26 and 1.27 as of December 2026) |
| Versioning | v0.x until the WG draft is near final, then v1.0 |
| Observability | `log/slog` structured logs. The sidecar writes Prometheus text format directly, without the Prometheus client library |
| Configuration | Sidecar: flags and `HALLMONITOR_*` environment variables, no config file. Library: functional options |

## 3. Public API

The entire public surface. Everything else lives in `internal/`.

```go
package hallmonitor

func New(opts ...Option) (*Monitor, error)
func (m *Monitor) Identify(r *http.Request) Result
func (m *Monitor) Close() error
func Middleware(m *Monitor) func(http.Handler) http.Handler
func NewContext(ctx context.Context, res Result) context.Context
func FromContext(ctx context.Context) (Result, bool)

type Status int

func (s Status) String() string // "unknown", "unverified", "verified"
func (s Status) MarshalText() ([]byte, error)
func (s *Status) UnmarshalText(text []byte) error

const (
    Unknown    Status = iota // nothing in the request identifies its sender
    Unverified               // the request names an agent, which is not proven
    Verified                 // the agent is proven, by the method in Method
)

type Result struct {
    Status  Status
    Agent   *Agent // who sent the request. Set only when Verified
    Claimed *Agent // who the request says sent it. Set only when Unverified, if an agent could be read
    Method  string // "web-bot-auth", "user-agent" or "published-ip". Open set: callers must handle unknown values
    Reason  string // informational. Open set: callers must handle unknown values
}

type Agent struct {
    ID       string // opaque. The same agent has the same ID in every version
    Name     string // from the registry, if listed
    Operator string // from the registry, if listed
    Listed   bool   // present in the registry
}
```

A claim never appears in `Agent`, so code that reads only `Agent` cannot be fooled by a forged request. In JSON, a `Result` has the keys `status`, `agent`, `claimed`, `method` and `reason`, and leaves out the ones without a value.

Options:

| Option | Default | Purpose |
|---|---|---|
| `WithHostnames(names ...string)` | None: `New` fails without this or `WithAnyHostname` | Hostnames accepted in the signed authority |
| `WithAnyHostname()` | Off | Accept any hostname. Cannot be combined with `WithHostnames` |
| `WithTrustForwardedHost()` | Off | Read the authority from `X-Forwarded-Host` |
| `WithPublishedAddresses()` | Off | Also prove an agent by an address that its operator publishes |
| `WithTrustedProxies(proxies ...string)` | None | Proxies, as addresses or prefixes, whose `X-Forwarded-For` gives the client's address |
| `WithRegistryOnly()` | Off | Verify only agents in the registry |
| `WithoutRegistryUpdates()` | Updates on | Use only the built-in registry |
| `WithStaticKeys(agentURL string, jwks []byte)` | None | Supply an agent's keys directly. No fetch is made for that agent |
| `WithMaxValidity(d time.Duration)` | 24h | Longest accepted signature lifetime |
| `WithFetchTimeout(d time.Duration)` | 1s | Limit on an inline directory fetch |
| `WithCacheFile(path string)` | Off | Snapshot location for warm starts |
| `WithLogger(l *slog.Logger)` | Discard | Structured logs |

Reason codes for `Unverified` with the method `web-bot-auth`: `malformed`, `missing_component`, `too_many_signatures`, `bad_signature`, `expired`, `not_yet_valid`, `window_too_long`, `test_key`, `unsupported_alg`, `authority_mismatch`, `key_unavailable`, `missing_parameter`, `unsupported_component`, `alg_mismatch`, `unsupported_key`, `key_expired`, `key_not_yet_valid`.

| Case | Reason |
|---|---|
| `created`, `expires` or `keyid` is absent | `missing_parameter` |
| A label has no `Signature` or `Signature-Agent` member, or a covered component is listed twice | `malformed` |
| A covered component is one the verifier does not implement | `unsupported_component` |
| A required component is not covered, or a covered header is absent from the request | `missing_component` |
| `alg` names HMAC or an unknown algorithm | `unsupported_alg` |
| `alg` does not match the key's type | `alg_mismatch` |
| The key's type, curve or RSA size is not accepted | `unsupported_key` |
| The key is outside its `nbf` / `exp` | `key_not_yet_valid`, `key_expired` |

Reason codes for `Unverified` with the method `user-agent`:

| Case | Reason |
|---|---|
| `WithPublishedAddresses` is not in use | `address_not_checked` |
| The operator does not list the client's address, and its list can be incomplete | `address_not_listed` |
| The operator's SAIL file says that the agent does not send from the client's address | `address_refuted` |
| The client's address is not public, or cannot be read | `address_unknown` |
| The operator's list is not loaded | `list_unavailable` |
| The registry has no list for the agent, with or without `WithPublishedAddresses` | `no_address_list` |

## 4. Stable-interface rules

| Rule | What it protects |
|---|---|
| Result fields describe identification, never protocol mechanics | Spec format changes stay internal |
| The three statuses are permanent. New nuance goes into `Reason` | Caller logic never changes |
| `Reason` and `Method` are open sets | Adding values breaks nobody |
| `Agent.ID` is documented as opaque. Parsing it is unsupported | The identifier format can change with the spec |
| Configuration uses functional options | New settings never break callers |
| All protocol code lives in `internal/` | Go's compiler blocks outside imports |
| The verifier can support several draft versions at once | Spec revisions need no caller changes |
| Proxy header names are fixed and mirror `Result` | Proxy users get the same guarantee as library users |
| Changes are additive once people use the library in production. Per-signature detail, key IDs, covered components and timestamps go to logs and metrics in v0, and may later be added as a field marked unstable | Starting small costs nothing; removing fields would |

## 5. Packages

| Package | Responsibility |
|---|---|
| `hallmonitor` (root) | Public API: `Monitor`, `Result`, `Agent`, options, middleware, context helpers |
| `internal/sfv` | RFC 9651 structured-field parser for `Signature-Agent`, `Signature-Input`, `Signature`. Low allocation |
| `internal/sigbase` | RFC 9421 signature base construction |
| `internal/verify` | Algorithm dispatch and checks: window, tag, components, authority, test keys |
| `internal/jwk` | JWK parsing, RFC 7638 / RFC 8037 thumbprints and key lookup by `keyid` |
| `internal/directory` | Key directory fetch, cache, refresh, SSRF guard, directory-signature validation. Address lists and registry updates, through the same guard |
| `internal/toml` | The part of TOML that SAIL files use. It refuses anything else |
| `internal/named` | Names in `User-Agent`, and the client's address |
| `internal/yearbook` | Registry loading and validation |
| `internal/canon` | Agent URL canonicalization |
| `cmd/hallmonitor` | Sidecar binary: reverse proxy, nginx `auth_request` target, Envoy `ext_authz` target |
| `cmd/hallmonitor-sign` | Signer and test client |
| `cmd/attendance` | Registry crawler |
| `yearbook/` (data) | The registry file and its provenance records |

## 6. Key directory fetching and caching

The hot path makes no network calls when keys are cached. Never fetch per request.

| Behavior | Specification |
|---|---|
| Startup | Preload directories for every registry entry |
| Cache key | `(agent URL, keyid)`. Never `keyid` alone |
| TTL | From `Cache-Control` / `Expires`. Floor 5 minutes, ceiling 24 hours. The floor also applies to `no-store` and `no-cache` |
| Expired entry | Serve it and trigger a refresh for up to 1 hour past expiry. After that, treat it as a miss |
| Size limit | 10,000 agent URLs, least recently used evicted first. Registry agents are never evicted |
| Refresh | Background, with jitter, before expiry. Callers keep receiving cached keys during refresh |
| Cache miss, known URL with unknown keyid | Refetch, rate-limited to one per agent URL per minute |
| Cache miss, unknown URL (open mode) | Fetch inline with a 1s timeout. Concurrent misses for the same URL share one fetch |
| Fetch failure | Keep existing cached keys. With no usable cached key, the result is `Unverified` with `key_unavailable` |
| Negative cache | At most 5 minutes |
| Successful fetch that omits a key | Removes that key from the cache |
| Retry | Bounded exponential backoff with jitter. Honor `Retry-After` |
| Concurrency | 2 fetches at a time per host, 32 in total. When the limit is reached, return `key_unavailable` without waiting |
| Warm start | If a cache file is configured, write a snapshot and load it at startup. Leave out directories served with `no-store` |

The 5-minute floor on `no-store` is a deliberate departure from RFC 9111. ChatGPT's directory is served with `no-store` (checked 2026-12-29), and honoring it would mean one fetch per request. Record this in the README. The same check measured fetches of 170 to 440ms, which is why the inline timeout is 1s.

Address lists, fetched only with `WithPublishedAddresses`:

| Behavior | Specification |
|---|---|
| Which lists | Those in the registry. A request can never name one |
| When | At startup and in the background, never while a request waits |
| Format | JSON with `prefixes`, each an `ipv4Prefix` or an `ipv6Prefix`. A single address needs no length, because Amazon writes them that way. A URL with the path `/.well-known/sail` is a SAIL file instead, described below |
| Rejected whole | A list with a private address, an IPv4 prefix shorter than /12, an IPv6 prefix shorter than /28, or an entry that cannot be read |
| Limits | 1 MiB, or 512 KiB for a SAIL file, and 10,000 prefixes |
| TTL | From `Cache-Control` / `Expires`. Floor 30 minutes, ceiling 24 hours |
| Fetch failure | The last good list stays in use for 7 days after it was fetched. After that the reason is `list_unavailable` |
| Warm start | Lists are not in the cache file |

SAIL files follow `draft-kelley-webbotauth-sail-00`, an individual draft:

| Behavior | Specification |
|---|---|
| Parser | `internal/toml`. It refuses the whole file for dotted keys, inline tables, multi-line strings, floats and dates without an offset. So a valid file that uses one of these is `list_unavailable` |
| Schema | Only `draft-kelley-webbotauth-sail-00` |
| Names | The agent's `user_agent` is looked up without regard to case, as section 4.3.1 says. Whether a request names the agent is still decided by section 7 of this plan, where case counts |
| Expiry | The earliest of `expires`, `expires_after` and 30 days. After that the reason is `list_unavailable`, also when the operator's site is down. Section 5 would allow an old file then |
| Refresh | Halfway to the expiry, or sooner if HTTP caching says so, but at least 30 minutes apart while the file is valid |
| Redirects | Not followed, which departs from section 3. The registry has the URL that answers directly |
| Wide prefixes | Refused, as in the other format. The draft sets no limit |

SSRF guard, applied to every fetch:
- HTTPS only
- no redirects
- block private, loopback, link-local and multicast addresses, checked after DNS resolution and at connect time
- 64 KiB response cap after decoding for key directories. Address lists and the registry have caps of their own
- maximum 32 keys per directory
- 5s wall-clock timeout for background fetches; 1s for inline fetches
- require media type `application/http-message-signatures-directory+json` at the well-known path only. The draft sets no media type for other directory URLs

## 7. Verification flow

1. If there is no `Signature-Input` or `Signature`, identify the request by name, as described below.
2. Parse `Signature-Input` and `Signature`. Ignore every signature whose `tag` is not `web-bot-auth`. If none remain, identify the request by name.
3. Parse `Signature-Agent`. If it is missing or cannot be parsed, return `Unverified` with `malformed`.
4. For each remaining signature label, cheapest checks first:
   - Check `created`, `expires`, the window limit and clock skew.
   - Check required components: `@authority` or `@target-uri`, plus `signature-agent` (with the label's `key` parameter in dictionary form, without it in legacy form).
   - Check the authority against configured hostnames.
   - Resolve the key by `(agent URL, keyid)`. Reject known test keys and keys outside `nbf` / `exp`.
   - Build the signature base and verify it.
5. Choose the primary agent: the first verified signature in header order. If none verified, use the first signature and its reason.
6. Attach registry metadata: name, operator, listed.
7. Return the `Result`. Log per-signature detail at debug level.

If the signature headers themselves cannot be parsed, no tag can be read. Return `Unverified` with `malformed` only when the raw `Signature-Input` contains `web-bot-auth` or a `Signature-Agent` header is present. Otherwise identify the request by name.

A request without a Web Bot Auth signature is identified by name:

1. Compare each word of `User-Agent` with the `user_agent` of every registry entry. Whole words only, and case counts. If none match, return `Unknown`. A listed address without a name is also `Unknown`, because it does not say which of the operator's services sent the request.
2. If the entry has no list, return `Unverified` with `no_address_list`. Without `WithPublishedAddresses`, return `Unverified` with `address_not_checked`.
3. Find the client's address. For a connection from a trusted proxy, read `X-Forwarded-For` from the right and take the first entry that is not a trusted proxy. An entry that cannot be read makes the address unknown. At most 32 entries are read.
4. If the operator's list for that agent has the address, return `Verified` with the method `published-ip`. Otherwise return `Unverified`, with `address_refuted` if the operator says that the agent does not send from there, and `address_not_listed` if not.
5. If the request names several agents, a proven one wins. If none is proven, use the first.

A signature that fails stays `Unverified`, even if the address matches. The caller must be able to see the failure.

Key ID rules:

- A `keyid` is the key's thumbprint. If no thumbprint matches, it can also be the `kid` of a key in the same agent's directory.
- This departs from draft -01 section 5.2, where `keyid` MUST be a thumbprint, and from section 5.5, where a `kid` at the well-known path MUST be one. Google signs with short IDs such as `DYiMjA` and publishes them as `kid` (checked 2027-01-01).
- A `kid` only selects a key. The signature must still verify with it, and the lookup always uses the agent URL too.
- A thumbprint wins over a `kid`. A `kid` that two different keys share finds neither, and one longer than 256 bytes is ignored.
- A known test key is refused under any `kid`.
- The proof in a signed directory response still needs a thumbprint. CI relies on it for submissions.

Agent URL rules:

| Input | Directory fetched | `Agent.ID` |
|---|---|---|
| A URL with a path | The URL as sent | The URL, normalized, without its query |
| A URL without a path | The URL plus `/.well-known/http-message-signatures-directory` | The expanded URL |

- The rules are the same for the dictionary form and the legacy form.
- Expanding a URL without a path departs from draft -01 section 5.5, which says to fetch the value as sent. Google documents `g="https://agent.bot.goog"` as its header and publishes its keys at the well-known path (checked 2026-12-29). Fetching the origin returns a web page.
- Normalize per RFC 3986 sections 6.2.2 and 6.2.3. Compare byte for byte.
- The path is part of the identity. Two paths on one host are two agents.
- The query is sent in the fetch and is part of the cache key, but not part of `Agent.ID`.

## 8. Sidecar (`cmd/hallmonitor`)

- Modes: reverse proxy, nginx `auth_request` endpoint, Envoy `ext_authz` endpoint over HTTP (the gRPC version would need a third-party dependency).
- In the nginx and Envoy modes, rebuild the original method, host and URI from headers the proxy sets. Read those headers only in those modes.
- The client's address in nginx mode comes from `X-Original-Addr`, which nginx sets and which is not passed on. It does not come from `X-Forwarded-For`, because changing that header would break a signature that covers it. Without the header the address is unknown.
- The client's address in Envoy mode comes from `X-Forwarded-For`, so Envoy's own address must be in `-trusted-proxies`.
- Strip any inbound `Hallmonitor-*` headers before setting its own.
- Headers set for the upstream: `Hallmonitor-Status`, `Hallmonitor-Method`, `Hallmonitor-Reason`, `Hallmonitor-Agent-Id`, `Hallmonitor-Agent-Name`, `Hallmonitor-Agent-Operator`, `Hallmonitor-Agent-Listed`, `Hallmonitor-Claimed-Agent-Id`. The `Hallmonitor-Agent-*` headers have a value only when the status is `verified`.
- `-hostnames` is required. `*` accepts any host.
- `-registry-updates=false` uses only the built-in registry.
- `-published-addresses` and `-trusted-proxies` match the library's options.
- Always passes the request through. Never returns 4xx because of a signature.
- Endpoints: `/healthz`, `/readyz` (ready once the registry is preloaded), `/metrics`.
- Ship a static binary, a Docker image, and integration guides for nginx, Envoy, Caddy, Traefik and CloudFront.

## 9. Registry (`yearbook`) and crawler (`attendance`)

Every entry contains only data Hall Monitor fetched from the agent's own domain. Third-party lists are places to look, never data to copy. Cloudflare Radar data is CC BY-NC 4.0 and must not be used.

| Source | Method |
|---|---|
| Operator documentation | Hand-curated seed. Each entry cites the operator's public document |
| Probing | `attendance` requests `/.well-known/http-message-signatures-directory` on a list of candidate operator domains. Candidate domains may come from permissively licensed lists such as ai.robots.txt (MIT) |
| PR submissions | CI fetches the directory and requires a valid signed directory response proving control of the URL |
| Passive discovery | Deployments log observed `Signature-Agent` URLs locally. Sharing back is opt-in only and off by default |

Entry fields:
- canonical URL
- name and operator
- source (`operator-doc`, `probe`, `submission`, `observed`)
- evidence link
- first seen and last successful fetch
- current key thumbprints
- append-only key history
- optional: `user_agent`, `addresses` (the URL of the operator's address list), `sail` (the URL of its SAIL file) and `id`

`sail` has its own field because versions before 0.4 cannot read a SAIL file. They ignore the field, so the agent is a claim. If an entry has both, `sail` is used.

An agent that publishes no keys is in `named_agents`, with an `id`, name, operator, `user_agent`, source, evidence and first-seen date. `addresses` is optional. Without it the agent can only be a claim, as for an operator that publishes no list. Older versions ignore that array.

A wrong address list can prove the wrong sender, which a wrong name cannot. So an entry with one has extra rules:

| Rule | Enforced by |
|---|---|
| In `named_agents`, the list or the evidence is on the domain in `id` or below it | `attendance`, and the library when it loads the registry |
| A list outside that domain is linked from the evidence page. Amazon's lists are on `amzndevresources.com` | `attendance name` and `attendance check -base` |
| A SAIL file is on that domain, because it speaks only for the host that serves it | `attendance`, and the library |
| A SAIL file names the agent and has addresses for it | `attendance name` and `attendance check -base` |
| For an agent that signs, the list is on a domain that the operator controls. Google's keys and list are on different domains | The reviewer |
| `user_agent` is not a word that browsers send | `attendance`, and the library |
| Two entries never share a `user_agent` | `attendance`, and the library |
| CI fetches each new or changed list and prints it for the reviewer | `attendance check -base` |
| The evidence is an operator's page that names both the `User-Agent` and the list | The reviewer |

Format: the registry-draft URL list for interoperability, plus a JSON sidecar file for metadata.

Updates:

| Topic | Decision |
|---|---|
| Source | `yearbook/agents.json` on `main`, from `raw.githubusercontent.com`, through the SSRF guard. Merging a pull request publishes it |
| Schedule | At startup and about once a day, with jitter. After a failure, about once an hour |
| Default | On, including with `WithRegistryOnly`. `WithoutRegistryUpdates` turns it off |
| Fallback | The last good list stays in use. The first one is built in |
| Compatibility | The library ignores unknown fields and skips entries it cannot use. An incompatible format goes in a new file |
| Signing | None. The registry supplies names, URLs and the location of address lists. Keys always come from the agent. A wrong entry can mislabel an agent or, for a caller that uses `WithPublishedAddresses`, prove the wrong sender. The owner approves every merge |

## 10. Acceptance criteria

| Criterion | Target |
|---|---|
| Conformance | Passes all test vectors in the pinned draft (appendix E: RSA-PSS and Ed25519, dictionary and legacy forms, signed directory). Tests set the clock to each vector's validity window |
| Interoperability | Verifies requests signed by Cloudflare's `web-bot-auth` TypeScript library. Signed samples are saved in `testdata/` so CI needs no Node.js. The Rust library is optional |
| Latency | p99 under 100µs per `Identify` call with an Ed25519 key and a warm cache, measured on a dedicated machine. CI runs the benchmark and reports it without failing the build, because shared runners are noisy |
| Allocations | Zero allocations in `internal/sfv` on the common path |
| Fuzzing | A `go test -fuzz` target for every parser, run in CI |
| Security | SSRF guard tests for every blocked address class; inbound-header stripping test |
| Coverage | Every reason code has a test that produces it |
| CI | Every push runs `go vet`, `staticcheck`, `go test -race ./...` and `govulncheck ./...`. All must pass |

## 11. Build order

| Milestone | Contents | Done when |
|---|---|---|
| M1: Parse | `internal/sfv`, `internal/canon` | Fuzz targets pass; zero-allocation benchmark passes |
| M2: Verify | `internal/sigbase`, `internal/verify`, `internal/jwk` with static keys | Draft test vectors pass. **Stop for review** |
| M3: Signer | `cmd/hallmonitor-sign` | Round-trip tests pass; Cloudflare interop tests pass |
| M4: Directory | `internal/directory`: fetch, cache, refresh, SSRF guard | Caching and SSRF tests pass |
| M5: Public API | Root package, middleware, context helpers | API documented; latency benchmark passes. **Stop for review** |
| M6: Sidecar | `cmd/hallmonitor`, Docker image, integration guides | Header-stripping test passes; nginx and Envoy examples run |
| M7: Registry | `yearbook` data, `internal/yearbook`, `cmd/attendance` | Seed list published with provenance; crawler probes and records |
| M8: Release | README, examples, `SECURITY.md`, `CONTRIBUTING.md` (including how operators add an agent), pull request to `main` | CI passes. **Stop**: the owner merges and tags v0.1.0 |
| M9: Demo | `demo/` module, Dockerfile, Cloud Run deploy | `demo/deploy.sh` finishes and its checks pass |

M9 starts after the v0.1.0 tag, because the demo installs the published library.

## 12. Demo site

A small web page, hosted on Google Cloud Run, that shows Hall Monitor identifying requests. It is a separate Go module, so nothing in it affects the library.

| Rule | Detail |
|---|---|
| Location | `demo/` with its own `go.mod`. Its dependencies never enter the library module |
| API use | Imports only the public `hallmonitor` package. Go permits `demo/` to import `internal/` because the paths share a prefix, so CI must check for it |
| Library version | Requires a published version. No `replace` line on `main`, because Cloud Run uploads only the `demo/` folder |
| Stack | One Go binary. HTML, CSS and JS embedded with `go:embed`. No npm, no frontend framework |
| CI | Its own job, path-filtered to `demo/**`. A demo failure never blocks library CI |
| Storage | The app logs no requests. It stores nothing except live tests: a random code, a shape, and the result and time of each request to the link. They are in memory only and deleted after 10 minutes. Cloud Run keeps its own request logs, including IP addresses, and the page says so |

What the page shows:

| Panel | Endpoint | Behavior | Expected result |
|---|---|---|---|
| Live test | `POST /live`, `GET /live/{code}`, `/t/{code}` | The visitor picks a shape and gives an agent the link `/t/{code}`. The agent opens it and presses the shape. The visitor's page polls once a second and shows each request | The agent's status, name and proof, and when it arrived |
| Your request | `GET /identify` | Identifies the caller's own request | `unknown` in a browser |
| Signed request | `POST /demo/signed` | The server signs a request with the demo agent key and sends it to its own `/identify` | `verified`, agent = the demo agent |
| Tampered request | `POST /demo/tampered` | Same, but the signature covers an `X-Demo-Note` header whose value changes after signing | `unverified`, reason `bad_signature` |
| Try it yourself | `GET /identify` | Copy-paste `hallmonitor-sign` and curl commands | Whatever the caller sends |
| Known agents | None | Lists the `yearbook` entries from a copy embedded at build time | Registry contents |

The live test can also send the demo agent through its link, with `POST /live/{code}/demo-agent`. With `COLLECTOR_URL`, the agent's page also loads `/c/{code}/{n}/script.js` from a second origin, and the script posts to `/c/{code}/{n}/data` there. The pass shows whether the agent signs those third-party requests. A test keeps its latest 20 requests, and the site keeps 300 tests. The test pages work because the site runs as one instance.

Each of the other endpoints returns the library's `Result` as JSON, in the form that section 3 describes. Each panel shows that JSON and the `Hallmonitor-*` headers the sidecar would set.

`/identify` and `/t/{code}` never reject a request because of its signature. The endpoints in the table, `/c/` on the second origin, `/health`, the page's files and the key directory are the only routes. Do not name a route `/healthz`: Cloud Run reserves some paths ending in `z`.

The demo agent:
- Loads its Ed25519 key from `DEMO_AGENT_SEED`, a base64 32-byte seed. The server refuses to start without it when `BASE_URL` is HTTPS.
- Serves its directory at `/.well-known/http-message-signatures-directory`, with a directory signature and `Cache-Control: max-age=3600`.
- Signs with a small signer inside `demo/`. It shares no code with the library, so it also checks the verifier independently.

Environment:

| Variable | Purpose |
|---|---|
| `PORT` | Listen port. Set by Cloud Run |
| `BASE_URL` | Public URL. Sets the demo agent's URL and the accepted hostname |
| `COLLECTOR_URL` | Optional second origin for the same server. `demo/deploy.sh` finds it |
| `DEMO_AGENT_SEED` | Demo agent key, from Secret Manager |

Local runs: with `BASE_URL=http://localhost:8080`, the demo signs as an `https` agent URL and passes its own keys through `WithStaticKeys`, so no fetch is made and the SSRF guard stays on. The deployed demo does a real directory fetch.

The deployed demo also uses `WithPublishedAddresses`, and trusts `169.254.0.0/16` as a proxy, because Cloud Run's front end connects from there. A local run has no public addresses to check, so it leaves this off.

Cloud Run settings, applied by `demo/deploy.sh`:

| Setting | Value | Reason |
|---|---|---|
| Minimum instances | 0 | No cost when idle |
| Maximum instances | 1 | Limits cost and abuse. Live tests are held in one instance's memory |
| Concurrency | 80 | The demo calls itself, so an instance must handle more than one request at a time |
| Runtime service account | Dedicated, with access to one secret only | The demo fetches URLs that strangers supply |
| Build | `demo/Dockerfile`: multi-stage, static binary, distroless non-root image | Small image, fast start |

## 13. Deferred

- Automatic demo deploys from CI
- Agents that neither sign nor name themselves (proposed in section 15)
- Reading SAIL files, and with them `Claude-Agent` (section 15)
- Shared cache (Redis) for fleets
- Exposing per-signature detail in the public API
- Platform-versus-agent roles if the spec formalizes them (would be an added `Platform *Agent` field)

## 14. Before announcing

- [ ] Check https://datatracker.ietf.org/ipr/ for patent disclosures that name the Web Bot Auth drafts
- [ ] Check whether a newer draft than -01 has been published
- [ ] Review the signature verification and SSRF guard code by hand
- [ ] Run the benchmarks on a dedicated machine

## 15. Roadmap: agents that do not sign

**Layers 1 to 3 are built. The rest is proposed, for the owner's review. Sections 1 to 12 stay in force until it is approved.**

Personal agents come first. A personal agent acts for one person: it browses, fills in forms and buys things. Most of them do not sign every request.

Hall Monitor is the name of the whole product. Web Bot Auth is the first way it identifies an agent, and not the product itself. Proof and claims stay in this library. Probabilities go in a separate module.

| Layer | Evidence | Answer | Where |
|---|---|---|---|
| 1. Signatures | Web Bot Auth | Proof | This library. Built |
| 2. Declared names | The `User-Agent` names a known agent | A claim | This library, in `Claimed`. Built |
| 3. Published addresses | The request names an agent, and comes from an address that its operator publishes for it | Proof, weaker than a signature | This library, opt-in. Built |
| 4. Poppy sessions | A `Poppy-Session` header signed for this request, or a browser that joined a session | Proof | This library, opt-in |
| 5. Detection | Automation traces, network fingerprints, behavior, device signals | A probability, with reasons | A separate module |

### Personal agents

What could identify each one, as of December 2026. Rows marked "survey" rest on one source, a November 2026 survey of personal agents, and are rechecked before anything is built on them.

| Agents | How they reach a site | Layer | Basis |
|---|---|---|---|
| Claude's hosted browser (`Claude-Agent`) | Operator's cloud. Names itself | 3 | Its SAIL file, and Hall Monitor Lab runs, January 2027 |
| Google-Agent | Operator's cloud. Signs some requests | 1, 3 | Published addresses; signing from the survey |
| ChatGPT-User, Claude-User, Perplexity-User, MistralAI-User | Operator's cloud. Fetch pages for a person and name themselves | 3 | Published addresses |
| Muse | Operator's cloud, the person's own Chrome, or the person's iPhone. Joins a Poppy session in most visits to a site that offers one. Signs some requests | 1, 4, 5 | Hall Monitor Lab runs, January 2027; signing from the survey |
| ChatGPT's cloud browser | Operator's cloud. Signs some or all requests, and otherwise gives no name | 1, 5 | Survey |
| Grok Bot, Instinct, Pickle, Amazon Buy for Me | Operator's cloud. Give no name | 5 | Survey |
| Claude in Chrome, Comet, Gemini in Chrome, ChatGPT's and Manus's extensions | The person's own browser, cookies and address | 5 | Survey and vendor write-ups |
| OpenClaw, Hermes Agent | Run by the person, who chooses the `User-Agent` | 2, 5 | Survey |

- An address cannot prove an agent that works in the person's own browser. A joined Poppy session can. Without one, only layer 5 can notice the agent.
- A signature proves who signed. A page fetched through a search service is signed by that service, and not by the personal agent that asked for it.

### Names

| Part | Name | Change |
|---|---|---|
| Product | Hall Monitor | None |
| Library | `hallmonitor` | None. No package is named after Web Bot Auth, and its code is in `internal/` |
| Sidecar and headers | `hallmonitor`, `Hallmonitor-*` | None |
| Identification method | `Result.Method`: `web-bot-auth`, `user-agent` and `published-ip`, then `poppy` | A new value. `Method` is an open set |
| Detection | Hall Monitor Detect: module `hallmonitor-detect`, package `detect` | New. Replaces the codename `waldo` |

### Order of evidence

Web Bot Auth wins over a Poppy session, a Poppy session over an address, and an address over a declared name.

### SAIL

SAIL is a format for published addresses. It is an individual Internet-Draft, `draft-kelley-webbotauth-sail-00`, written for the Web Bot Auth working group. An operator serves one file at `/.well-known/sail`. Claude's covers its hosted browser. OpenAI's covers its connectors, and not ChatGPT's agents.

It says more than the JSON lists do:

| Request | Result |
|---|---|
| Names an agent whose list is marked `exhaustive`, from another address | `Unverified` with `address_refuted` |
| Names an agent from an address that its operator lists as `exclusive` to other services | `Unverified` with `address_refuted` |
| Names an agent, from another address, with neither mark | `Unverified` with `address_not_listed` |
| Names no agent, from a listed address | `Unknown`. SAIL gives no basis for labeling it |

- `exclusive` covers only the operator's own services. It does not say that nobody else uses the address. A list of shared addresses, such as a cloud provider's general ranges, is not accepted.
- Section 6 has the rules for fetching and expiry.

### Layer 4: Poppy sessions

Poppy is the Personal Agent Protocol, version 1.0, from Sierra and Meta. A personal agent signs a token for each request. The token names the agent and gives an ID for the person that is different at every company.

An agent uses it only with a company that publishes `/.well-known/poppy.json`. It has two forms:

| Form | Where it works | How |
|---|---|---|
| Header | The company's APIs, and pages that the agent fetches without a browser | The agent sends `Poppy-Session` with each request |
| Joined browser | The company's website | The file lists `web.browser_session_endpoint`. The browser loads that page and gets a one-time code. The agent authorizes the code with a signed session. The browser then gets a cookie that belongs to the session |

Muse joined in four of five runs in Hall Monitor Lab on January 2, 2027 (UTC):

| Where Muse ran | Runs | Joined |
|---|---|---|
| Its cloud browser | 3 | 2 |
| The person's own Chrome, through Muse's extension | 1 | 1 |
| The person's iPhone, through Muse's app | 1 | 1 |

Limits:

- A missing session proves nothing. The specification says that an agent must join before it browses, and one run did not.
- The first page can load before the browser joins. In two runs it loaded about five seconds earlier.
- The specification says that an agent must never join the person's own browser, because the person's visits would then count as the agent's. Muse did so in Chrome. So in that browser, a session proves that the agent joined, and not that the agent made each request.
- It does not identify an agent in a script that a page loads from another company.
- Only Muse has been tested.

Rules:

- The caller configures its company identifier, which each token must name. Without it the layer is off.
- Client metadata and keys are fetched through the SSRF guard. The URL comes from the request, so the limits of section 6 apply.
- A joined browser keeps its session for a short time. The cookie must not outlive the session.
- A failed token is `Unverified`. The protocol tells the company to answer with an error. That is the caller's job, because Hall Monitor never rejects a request.
- The person's ID and the session ID are personal data. They are never logged, and are not in `Result` unless the owner decides otherwise.

### Layer 5: Hall Monitor Detect

- Its first target is an agent in the person's own browser. Its second is a cloud browser that gives no name.
- Device signals matter most for the first target, because the address and cookies are the person's own. That needs a script on the page, such as a device data collector, and not only the request.
- It takes a `hallmonitor.Result` and other signals, and returns a score with reasons. It never sets `Agent`, `Claimed` or `Status`.
- It lives in its own repository. It changes often, needs traffic data, and may need private rules, because published rules help bots avoid them. The library never imports it.
- It starts in log-only mode. Verified agents are labeled examples to test with, but agents that sign can behave unlike those that do not. False positives are measured before anyone acts on a score.
- It handles personal data, which the library does not. It needs its own privacy rules before it stores anything.

### Order

| Step | Contents | Done when |
|---|---|---|
| 1. Built | Read SAIL files, and add `Claude-Agent` | A real `Claude-Agent` request is `Verified`. The new reason code has a test, and the parser has a fuzz target |
| 2 | Layer 4, with joined browsers | A real agent's session is `Verified`, both as a header and when it joins a browser |
| 3 | Hall Monitor Detect prototype, on agents in the person's own browser | It reports a measured false positive rate on real traffic |

Layer 4 comes before Detect because it gives proof, and because it reaches agents in the person's own browser. A site gets that proof only if it publishes `poppy.json` and the join page. Its verified visits are also labeled examples for Detect.

### Decisions needed

| Decision | Options | Recommendation |
|---|---|---|
| Who runs the join | The library serves the join page and keeps the sessions, or the caller does and the library only verifies. Either one adds to the public API | The caller does. The library then stays free of cookies and stored state |
| A joined session in the person's own browser | `Verified` for every request in that browser, or `Verified` only for the request that authorizes the code | Only for the request that authorizes the code. The caller decides how long to trust the browser |
| Detect's license | Open source, private rules with an open engine, or private | Decide after the prototype |

### Sources

- SAIL: https://datatracker.ietf.org/doc/draft-kelley-webbotauth-sail/
- SAIL files: https://claude.com/.well-known/sail and https://openai.com/.well-known/sail
- Personal Agent Protocol: https://personalagentprotocol.org/docs/1.0/spec
- Survey of personal agents, November 2026: https://rankly.substack.com/p/personal-agents-deep-dive
- Agents in the person's own browser: https://arcjet.com/learn/detect-browser-ai-agents

## References

- Protocol: https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/
- Registry: https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/
- RFC 9421 (HTTP Message Signatures), RFC 9651 (Structured Fields), RFC 7517 (JWK), RFC 7638 (JWK Thumbprint), RFC 8037 (OKP keys), RFC 9111 (HTTP Caching)
- Cloudflare reference implementations: https://github.com/cloudflare/web-bot-auth
