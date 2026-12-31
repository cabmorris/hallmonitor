# Envoy

Envoy asks the sidecar about each request with the `ext_authz` filter over HTTP,
then adds the result to the request it sends your application. The working
example is [`deploy/envoy/envoy.yaml`](../../deploy/envoy/envoy.yaml).

1. Run the sidecar with `HALLMONITOR_MODE=envoy` and `HALLMONITOR_HOSTNAMES` set to your hosts.
2. Copy the three filters before the router, in order, and the `hallmonitor` cluster.
3. Copy `common_http_protocol_options` into your connection manager.
4. Send a request. Your application receives `Hallmonitor-Status: unknown`.

## What to keep

| Setting | Why |
|---|---|
| First `header_mutation` filter | Removes `Hallmonitor-*` headers that the client sent. Without it they get through when the sidecar is down |
| `headers_with_underscores_action: DROP_HEADER` | Some application servers read `Hallmonitor_Status` as `Hallmonitor-Status` |
| `x-original-content-length` | Envoy sends its check without a body, so the sidecar needs the original length |
| `allowed_headers` matching everything | A signature can cover any header |
| `failure_mode_allow: true` | Requests still pass when the sidecar is down, without the headers |
| `use_remote_address: true` | Envoy sets `X-Forwarded-Proto` itself instead of trusting the client, and appends the client's address to `X-Forwarded-For` |

- If another proxy in front of Envoy ends TLS, follow Envoy's documentation on `xff_num_trusted_hops`.
- To use `HALLMONITOR_PUBLISHED_ADDRESSES`, set `HALLMONITOR_TRUSTED_PROXIES` to Envoy's own addresses.
- Do not set `path_prefix` on the `http_service`. It changes the path that the sidecar checks.
- Only Envoy should be able to reach the sidecar's port.
- The gRPC version of `ext_authz` is not supported.
