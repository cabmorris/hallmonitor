# Hall Monitor

Hall Monitor tells you which bot or agent sent an HTTP request. It checks
[Web Bot Auth](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/)
signatures and returns one of three statuses:

| Status | Meaning |
|---|---|
| `verified` | A key published at the agent's URL signed the request |
| `unverified` | The request is signed, but the signature could not be proven. The agent is only a claim |
| `unsigned` | No Web Bot Auth signature. The sender is unknown |

It does not:

- allow, block or rate-limit requests
- detect bots that do not sign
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
| `WithRegistryOnly` | Verify only agents in the registry |
| `WithoutRegistryUpdates` | Use only the registry built into this version |
| `WithStaticKeys` | Supply an agent's keys, so they are never fetched |
| `WithMaxValidity` | Longest accepted signature lifetime. Default 24 hours |
| `WithFetchTimeout` | Longest wait for keys that are not cached. Default 1 second |
| `WithCacheFile` | Keep the key cache between runs |
| `WithLogger` | Log each signature at debug level |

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

In another terminal, send an unsigned request and a signed one:

```sh
curl http://localhost:8080/
go run ./cmd/hallmonitor-sign send -key key.pem -agent https://agent.example/keys http://localhost:8080/
```

The replies are `{"status":"unsigned"}` and
`{"status":"verified","agent":{"id":"https://agent.example/keys","listed":false},"method":"web-bot-auth"}`.

`hallmonitor-sign` is for testing. Do not use it to sign for a production agent.

## Read the result

- **`Agent` is set only when the request is `Verified`.** It is who sent the request.
- **`Claimed` is set only when the request is `Unverified`.** It is who the request says it is from. Anyone can name any agent, so use it only in logs and metrics.
- **`Reason` says why a request is `Unverified`.** Use it in logs and metrics. The Go documentation lists the values, and more can be added.
- **`Agent.Listed` says that the agent is in the registry.** It means known, not approved. Whether to trust an agent is your decision.

### Recognize an agent

Compare `Agent.ID` with the agent's `url` in
[`yearbook/agents.json`](yearbook/agents.json). For example:

| Agent | ID |
|---|---|
| ChatGPT Agent | `https://chatgpt.com/.well-known/http-message-signatures-directory` |
| Google-Agent | `https://agent.bot.goog/.well-known/http-message-signatures-directory` |
| Muse (Meta) | `https://muse.ai/.well-known/http-message-signatures-directory` |

```go
const chatGPT = "https://chatgpt.com/.well-known/http-message-signatures-directory"

if res.Agent != nil && res.Agent.ID == chatGPT {
	// ChatGPT sent this request.
}
```

- Compare the whole ID, and do not parse it.
- The same agent URL gives the same ID in every version, so you can store it.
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
- A key that an agent withdraws can stay in use until its cache entry expires, or up to an hour longer if the agent's directory cannot be reached.
- At startup, Hall Monitor fetches the keys of every agent in the registry.

## The registry

[`yearbook/`](yearbook/) lists known agents. Every entry was fetched from the
agent's own domain and records where it was found.

**Hall Monitor keeps its copy up to date.** It downloads `agents.json` from this
repository's `main` branch at startup and about once a day. The download sends no
data about your traffic. `WithoutRegistryUpdates` turns it off.

- A new agent gets its name without an upgrade. A person reviews every new entry before it is merged.
- If a download fails or the file is not valid, the last good list stays in use. The first one is built in.
- The registry only gives names to agent URLs. Keys always come from the agent, so a wrong entry cannot make a request verify as another agent.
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
laptop, checking an Ed25519 signature with cached keys took 82µs, and an unsigned
request took under 0.1µs.

## License

[Apache-2.0](LICENSE)
