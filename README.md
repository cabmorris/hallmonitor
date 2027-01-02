# Hall Monitor

Hall Monitor tells you which bot or agent sent an HTTP request, and whether that
is proven. It returns one of three statuses:

| Status | Meaning |
|---|---|
| `verified` | The agent is proven |
| `unverified` | The request names an agent, but that is not proven. The agent is only a claim |
| `unknown` | Nothing in the request identifies its sender |

An agent can be identified in three ways:

| Method | Evidence | Status |
|---|---|---|
| `web-bot-auth` | A [Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/) signature, made with a key published at the agent's URL | `verified`, or `unverified` if the check fails |
| `published-ip` | The `User-Agent` names a known agent, and the request came from an address that its operator publishes | `verified` |
| `user-agent` | The `User-Agent` names a known agent, and nothing proves it | `unverified` |

`published-ip` is weaker than a signature, so you [turn it on](#prove-agents-that-do-not-sign).

It does not:

- allow, block or rate-limit requests
- detect bots that do not say what they are
- say that a request came from a person
- say that a verified agent is well behaved
- stop a signed request from being replayed before it expires

It is a Go library and a sidecar for any other stack.

## Use the library

```sh
go get github.com/cabmorris/hallmonitor
```

```go
monitor, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
if err != nil {
	log.Fatal(err)
}
defer monitor.Close()

handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	res, _ := hallmonitor.FromContext(r.Context())
	if res.Agent != nil { // set only when the sender is proven
		log.Printf("sent by %s (%s)", res.Agent.ID, res.Agent.Name)
	}
	// Serve the request.
})
http.ListenAndServe(":8080", hallmonitor.Middleware(monitor)(handler))
```

Without the middleware, call `monitor.Identify(r)`. It needs Go 1.26 or later.

`New` needs `WithHostnames` or `WithAnyHostname`. The other options are optional.

| Option | Effect |
|---|---|
| `WithHostnames` | The hosts that you serve. Signatures made for other hosts are not accepted |
| `WithAnyHostname` | Accept signatures for any host. Safe only if something in front rejects requests for hosts that you do not serve |
| `WithTrustForwardedHost` | Read the host from `X-Forwarded-Host`. Use only behind a proxy that sets it |
| `WithPublishedAddresses` | Also prove an agent by the addresses that its operator publishes |
| `WithTrustedProxies` | The proxies in front of you, whose `X-Forwarded-For` gives the client's address |
| `WithRegistryOnly` | Verify only agents in the registry |
| `WithoutRegistryUpdates` | Use only the registry built into this version |
| `WithStaticKeys` | Supply an agent's keys, so they are never fetched |
| `WithMaxValidity` | Longest accepted signature lifetime. Default 24 hours |
| `WithFetchTimeout` | Longest wait for keys that are not cached. Default 1 second |
| `WithCacheFile` | Keep the key cache between runs |
| `WithLogger` | Log each signature at debug level |

### Prove agents that do not sign

Many agents name themselves in `User-Agent` and do not sign. Some of their
operators publish the addresses that they send from. `WithPublishedAddresses`
checks both:

```go
monitor, err := hallmonitor.New(
	hallmonitor.WithHostnames("example.com"),
	hallmonitor.WithPublishedAddresses(),
	hallmonitor.WithTrustedProxies("10.0.0.0/8"), // only behind a proxy
)
```

| Operator | Names in `User-Agent` | Can be proven by address |
|---|---|---|
| Amazon | `Amazonbot`, `Amzn-SearchBot`, `Amzn-User` | Yes |
| Anthropic | `Claude-Agent`, `Claude-SearchBot`, `Claude-User`, `ClaudeBot` | Yes |
| Google | `Google-Agent`, `Googlebot` | Yes |
| Meta | `meta-externalagent`, `meta-externalfetcher`, `meta-webindexer` | No |
| Mistral AI | `MistralAI-Index`, `MistralAI-User` | Yes |
| OpenAI | `ChatGPT-User`, `GPTBot`, `OAI-SearchBot` | Yes |
| Perplexity | `Perplexity-User`, `PerplexityBot` | Yes |
| Others | `AhrefsBot`, `Applebot`, `bingbot`, `CCBot`, `DuckAssistBot` | Yes |
| ByteDance | `Bytespider` | No |

- An agent without an address list is always `unverified`, with the reason `no_address_list`.
- Anthropic uses one list for `Claude-SearchBot`, `Claude-User` and `ClaudeBot`. An address there proves the operator, and the name says which agent.
- `Claude-Agent` is Claude's hosted browser. Its addresses come from Anthropic's [SAIL](https://datatracker.ietf.org/doc/draft-kelley-webbotauth-sail/) file, which says that it sends from nowhere else. So a request that uses the name from another address has the reason `address_refuted`.
- For other agents the reason is `address_not_listed`. It does not show that the name is false, because a list can be incomplete.
- **Behind a proxy or load balancer, set `WithTrustedProxies`.** Otherwise every request comes from the proxy's address, and the reason is `address_unknown`. List only your own proxies, because anyone in the list can choose the address that is checked.
- An address is weaker proof than a signature. It covers everyone who can send from that address.
- Without the option, these agents are `unverified` with the reason `address_not_checked`.
- A signature always wins. If it fails, the request is `unverified`, whatever its address.
- The lists are downloaded in the background, from the operators' sites. A list is used for up to 7 days after its last download, and a SAIL file until it expires.

## Use the sidecar

The sidecar puts the result in `Hallmonitor-*` request headers for your
application.

```sh
go build ./cmd/hallmonitor
./hallmonitor -upstream http://localhost:3000 -hostnames example.com
```

It runs as a reverse proxy, or answers nginx's `auth_request` and Envoy's
`ext_authz`. [The sidecar guide](docs/integrations/README.md) covers Docker, all
settings, and nginx, Envoy, Caddy, Traefik and CloudFront.

## Try it

Make a key, and start the example server with it:

```sh
go run ./cmd/hallmonitor-sign keygen -out key.pem
go run ./cmd/hallmonitor-sign directory -key key.pem > keys.json
go run ./examples/server -keys keys.json
```

In another terminal, send a request without a signature and one with it:

```sh
curl http://localhost:8080/
go run ./cmd/hallmonitor-sign send -key key.pem -agent https://agent.example/keys http://localhost:8080/
```

The replies are `{"status":"unknown"}` and
`{"status":"verified","agent":{"id":"https://agent.example/keys","listed":false},"method":"web-bot-auth"}`.

`hallmonitor-sign` is for testing. Do not use it to sign for a production agent.

## Read the result

- **`Agent` is set only when the request is `Verified`.** It is who sent the request.
- **`Claimed` is set only when the request is `Unverified`.** It is who the request says it is from. Anyone can name any agent, so use it only in logs and metrics.
- **`Reason` says why a request is `Unverified`.** Use it in logs and metrics. The Go documentation lists the values, and more can be added.
- **`Agent.Listed` says that the agent is in the registry.** It means known, not approved. Whether to trust an agent is your decision.

### Recognize an agent

Compare `Agent.ID` with the agent's `id` in
[`yearbook/agents.json`](yearbook/agents.json), or with its `url` if it has no
`id`. For example:

| Agent | ID |
|---|---|
| ChatGPT Agent | `https://chatgpt.com/.well-known/http-message-signatures-directory` |
| Google-Agent | `https://agent.bot.goog/.well-known/http-message-signatures-directory` |
| ChatGPT-User | `openai.com/ChatGPT-User` |
| Claude-User | `claude.com/Claude-User` |
| Muse (Meta) | `https://muse.ai/.well-known/http-message-signatures-directory` |

```go
const chatGPT = "https://chatgpt.com/.well-known/http-message-signatures-directory"

if res.Agent != nil && res.Agent.ID == chatGPT {
	// ChatGPT sent this request.
}
```

- Compare the whole ID, and do not parse it.
- An agent has the same ID in every version and with every method, so you can store it.
- An agent that moves its keys to another URL gets a new ID.
- Do not compare `Agent.Name`. A name is a label and can change.

### Test your handlers

`NewContext` gives a handler any `Result`, without keys or signatures:

```go
ctx := hallmonitor.NewContext(r.Context(), hallmonitor.Result{
	Status: hallmonitor.Verified,
	Agent:  &hallmonitor.Agent{ID: chatGPT},
})
handler.ServeHTTP(w, r.WithContext(ctx))
```

## How keys are fetched

The first request from an agent makes Hall Monitor fetch the agent's public keys.
Later requests use the cache and make no network calls.

- Fetches use HTTPS only, follow no redirects and never connect to a private address. No option turns this off.
- Keys are cached for as long as the agent's response allows, between 5 minutes and 24 hours.
- **The 5-minute minimum also applies to `no-store` and `no-cache`.** This departs from RFC 9111. ChatGPT's directory is served with `no-store`, and honoring it would mean a fetch for every request. Directories served with `no-store` are not written to the cache file.
- **A short key ID is accepted if the agent publishes a key with that `kid`.** The draft requires the key's thumbprint instead. Google's agent sends short IDs. The signature must still match the key, and an ID that two of the agent's keys share is refused.
- A key that an agent withdraws can stay in use until its cache entry expires, or up to an hour longer if the agent's directory cannot be reached.
- At startup, Hall Monitor fetches the keys of every agent in the registry.

## The registry

[`yearbook/`](yearbook/) lists known agents. Every entry was fetched from the
agent's own domain and records where it was found. Agents that publish keys are in
`agents`, and those that only name themselves are in `named_agents`.

**Hall Monitor keeps its copy up to date.** It downloads `agents.json` from this
repository's `main` branch at startup and about once a day. The download sends no
data about your traffic. `WithoutRegistryUpdates` turns it off.

- A new agent gets its name without an upgrade. A person reviews every new entry before it is merged.
- If a download fails or the file is not valid, the last good list stays in use. The first one is built in.
- Keys always come from the agent, so a wrong entry cannot make a signature verify as another agent's.
- With `WithPublishedAddresses`, the registry also says where each operator's address list is. A wrong entry could then prove the wrong sender, so a new list gets a stricter review.
- Agents that are not listed can still be verified, except with `WithRegistryOnly`.

| File | Contents |
|---|---|
| `agents.txt` | Directory URLs, in the format of [draft-meunier-webbotauth-registry](https://datatracker.ietf.org/doc/draft-meunier-webbotauth-registry/) |
| `agents.json` | Names, operators, sources, evidence and key history |

An entry says who publishes the keys. It does not recommend the agent. To add
yours, see [CONTRIBUTING.md](CONTRIBUTING.md#add-your-agent).

## Specification

Hall Monitor implements `draft-ietf-webbotauth-httpsig-protocol-01`. The draft
can still change, so releases stay at v0 until it is nearly final.

| Topic | Behavior |
|---|---|
| Algorithms | Ed25519, RSA-PSS with SHA-512, ECDSA P-256 with SHA-256 |
| `Signature-Agent` | The dictionary form, and the older bare string |
| Agent URL without a path | Means `/.well-known/http-message-signatures-directory` on that host. The draft says to fetch the URL as sent, but Google's agent sends its origin and publishes its keys at that path |
| Limits | 4 signatures per request, 8 KiB per signature header |

## Speed

`go test -bench Identify .` reports the 99th percentile. On an Apple silicon
laptop, checking an Ed25519 signature with cached keys took 82µs. A browser's
request took under 1µs, and an agent proven by its address about 3µs.

## License

[Apache-2.0](LICENSE)
