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
id, err := hallmonitor.New(hallmonitor.WithHostnames("example.com"))
if err != nil {
	log.Fatal(err)
}
defer id.Close()

handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	res, _ := hallmonitor.FromContext(r.Context())
	if res.Status == hallmonitor.Verified {
		log.Printf("signed by %s (%s)", res.Agent.ID, res.Agent.Name)
	}
	// Serve the request.
})
http.ListenAndServe(":8080", hallmonitor.Middleware(id)(handler))
```

Without the middleware, call `id.Identify(r)`. It needs Go 1.26 or later.

| Option | Effect |
|---|---|
| `WithHostnames` | Accept signatures made for these hosts only. Recommended |
| `WithTrustForwardedHost` | Read the host from `X-Forwarded-Host`. Use only behind a proxy that sets it |
| `WithRegistryOnly` | Verify only agents in the registry |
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
`{"agent":"https://agent.example/keys","listed":false,"status":"verified"}`.

`hallmonitor-sign` is for testing. Do not use it to sign for a production agent.

## Read the result

- **`Agent.ID` is an opaque string.** Compare it, store it and log it, but do not parse it.
- **On `Unverified`, `Agent` is a claim.** Anyone can name any agent.
- **`Reason` says why a request is `Unverified`.** Use it in logs and metrics. The Go documentation lists the values, and more can be added.
- **`Agent.Listed` says that the agent is in the registry.** It does not depend on the status.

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
