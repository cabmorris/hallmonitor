# Traefik

Traefik ends TLS and passes requests to the sidecar, which passes them to your
application. The working example is
[`deploy/traefik/dynamic.yaml`](../../deploy/traefik/dynamic.yaml).

1. Run the sidecar with `HALLMONITOR_UPSTREAM` set to your application and `HALLMONITOR_HOSTNAMES` set to your hosts.
2. Point the router's service at the sidecar:

```yaml
http:
  services:
    hallmonitor:
      loadBalancer:
        servers:
          - url: http://hallmonitor:8080
```

Traefik keeps the `Host` header by default. Leave `passHostHeader` on, and do not
use `StripPrefix`, `AddPrefix` or `ReplacePath` on this router.

To use `HALLMONITOR_PUBLISHED_ADDRESSES`, set `HALLMONITOR_TRUSTED_PROXIES` to
Traefik's own addresses. Traefik replaces an `X-Forwarded-For` that a client sends.
