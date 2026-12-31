# Caddy

Caddy ends TLS and passes requests to the sidecar, which passes them to your
application. The working example is
[`deploy/caddy/Caddyfile`](../../deploy/caddy/Caddyfile).

1. Run the sidecar with `HALLMONITOR_UPSTREAM` set to your application and `HALLMONITOR_HOSTNAMES` set to your hosts.
2. Point `reverse_proxy` at the sidecar:

```
example.com {
	reverse_proxy hallmonitor:8080
}
```

Caddy keeps the `Host` header by default. Do not set `header_up Host`, and do not
use `uri` or `handle_path` to rewrite the path before the sidecar.

To use `HALLMONITOR_PUBLISHED_ADDRESSES`, set `HALLMONITOR_TRUSTED_PROXIES` to
Caddy's own addresses. Caddy replaces an `X-Forwarded-For` that a client sends.
