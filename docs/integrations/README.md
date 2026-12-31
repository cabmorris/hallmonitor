# Running the sidecar

The sidecar identifies the sender of each request and reports it to your
application in `Hallmonitor-*` headers. It never rejects a request because of a
signature.

| Your proxy | Mode | Guide |
|---|---|---|
| None, or any proxy that can forward to another | `proxy` | This page |
| nginx | `nginx` | [nginx.md](nginx.md) |
| Envoy | `envoy` | [envoy.md](envoy.md) |
| Caddy | `proxy` | [caddy.md](caddy.md) |
| Traefik | `proxy` | [traefik.md](traefik.md) |
| CloudFront | `proxy` | [cloudfront.md](cloudfront.md) |

## Build and run

```sh
docker build -t hallmonitor .
docker run -p 8080:8080 \
  -e HALLMONITOR_UPSTREAM=http://app.internal:3000 \
  -e HALLMONITOR_HOSTNAMES=example.com \
  hallmonitor
```

Without Docker:

```sh
go build ./cmd/hallmonitor
./hallmonitor -upstream http://localhost:3000 -hostnames example.com
```

## Headers

The application receives these headers. A header is empty or absent when it does
not apply.

| Header | Value |
|---|---|
| `Hallmonitor-Status` | `unknown`, `unverified` or `verified` |
| `Hallmonitor-Method` | How the request was identified: `web-bot-auth`, `published-ip` or `user-agent`. Empty when `unknown` |
| `Hallmonitor-Reason` | Why the status is `unverified` |
| `Hallmonitor-Agent-Id` | The agent that sent the request. Set only when `verified` |
| `Hallmonitor-Agent-Name` | The agent's name in the registry |
| `Hallmonitor-Agent-Operator` | Who runs the agent, from the registry |
| `Hallmonitor-Agent-Listed` | `true` or `false`: whether the agent is in the registry |
| `Hallmonitor-Claimed-Agent-Id` | The agent that an `unverified` request names. Not proven |

- `unknown` does not mean human. The sender can be a person, or a bot that does not say what it is.
- The `Hallmonitor-Agent-*` headers have a value only when the sender is proven.
- Use `Hallmonitor-Claimed-Agent-Id` only in logs and metrics. Anyone can name any agent.
- [Recognize an agent](../../README.md#recognize-an-agent) by its ID, not by its name.
- `Hallmonitor-Reason` and `Hallmonitor-Method` can gain values. Handle ones you do not know.
- If the status header is absent, the sidecar did not see the request.

**Make the sidecar or proxy the only way to reach the application.** A client
that connects directly can set these headers itself.

## Settings

Each flag has an environment variable: `-cache-file` is `HALLMONITOR_CACHE_FILE`.
A flag wins over its variable.

| Flag | Default | Purpose |
|---|---|---|
| `-mode` | `proxy` | `proxy`, `nginx` or `envoy` |
| `-listen` | `:8080` | Address for requests |
| `-admin-listen` | `:9090` | Address for health checks and metrics. Keep it private |
| `-upstream` | | Upstream URL. Required in `proxy` mode |
| `-hostnames` | | Comma-separated hosts that you serve, or `*` for any. Required |
| `-trust-forwarded-host` | `false` | Read the host from `X-Forwarded-Host`. `proxy` mode only |
| `-published-addresses` | `false` | Also prove an agent by the addresses that its operator publishes |
| `-trusted-proxies` | | Comma-separated addresses or prefixes of the proxies in front, such as `10.0.0.0/8` |
| `-registry-only` | `false` | Verify only agents in the registry |
| `-registry-updates` | `true` | Download new versions of the registry at startup and about once a day |
| `-max-validity` | `24h` | Longest accepted signature lifetime |
| `-fetch-timeout` | `1s` | Longest wait for keys that are not cached |
| `-cache-file` | | File that keeps the key cache between runs |
| `-static-keys` | | Comma-separated `agentURL=file` pairs of key sets that are never fetched |
| `-log-level` | `info` | `debug` logs each signature, without its value |

`-hostnames` stops a signature made for another site from being replayed to
yours. Use `*` only if the proxy in front rejects requests for hosts that you do
not serve.

The sidecar needs outbound HTTPS to fetch agents' keys and address lists, and to
`raw.githubusercontent.com` for registry updates.

## Published addresses

`-published-addresses` proves agents that name themselves but do not sign.
[The README](../../README.md#prove-agents-that-do-not-sign) says what that proves.
The sidecar must know the client's address:

| Setup | `-trusted-proxies` |
|---|---|
| Clients connect to the sidecar | Leave it empty |
| nginx connects to clients | Leave it empty. nginx sends the address in `X-Original-Addr` |
| Envoy, Caddy, Traefik or another proxy connects to clients | That proxy's addresses |
| Another proxy or load balancer in front of those | Its addresses too |

- Each proxy must append the client's address to `X-Forwarded-For`, or replace the header.
- List only your own proxies. Anyone in the list can choose the address that is checked.
- If the reason is always `address_unknown`, a proxy is missing from the list.

## Health and metrics

| Path on the admin address | Reply |
|---|---|
| `/healthz` | 200 while the process runs |
| `/readyz` | 200 once the registry's keys have been requested, 503 before |
| `/metrics` | Prometheus text format |

| Metric | Type |
|---|---|
| `hallmonitor_requests_total{status,reason}` | Counter |
| `hallmonitor_identify_duration_seconds` | Histogram |
| `hallmonitor_upstream_errors_total` | Counter |

## Rules for the proxy in front

A signature covers parts of the request, so the proxy must not change them.

- Keep the `Host` header, or send it in `X-Forwarded-Host` and set `-trust-forwarded-host`.
- Do not rewrite the path or query before the sidecar.
- Do not remove or combine `Signature`, `Signature-Input` and `Signature-Agent`.

## Try it

`deploy/test/run.sh` starts the nginx, Envoy, Caddy and Traefik examples and
sends each one signed, unsigned, tampered and forged requests. It needs Docker and Go.
