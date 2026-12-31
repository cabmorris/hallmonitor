# nginx

nginx asks the sidecar about each request with `auth_request`, then adds the
result to the request it sends your application. The working example is
[`deploy/nginx/nginx.conf`](../../deploy/nginx/nginx.conf).

1. Run the sidecar with `HALLMONITOR_MODE=nginx` and `HALLMONITOR_HOSTNAMES` set to your hosts.
2. Copy the two `upstream` blocks and the three `location` blocks into your configuration, and set the addresses.
3. Reload nginx and send a request. Your application receives `Hallmonitor-Status: unknown`.

`auth_request` needs `ngx_http_auth_request_module`. The official images and most
packages include it. Check with `nginx -V`.

## What to keep

| Lines | Why |
|---|---|
| All eight `proxy_set_header Hallmonitor-*` | Each one also replaces a header that the client sent |
| The six `X-Original-*` headers | The sidecar rebuilds the request from them. Without `X-Original-Addr`, a client could send its own and choose the address that is checked |
| `Host $http_host` | `$host` drops the port, which a signature can cover |
| `error_page ... =200` | Requests still pass when the sidecar is down, without the headers |

- nginx inherits `proxy_set_header` only into blocks that have none of their own. A nested `location` with its own needs all of them again.
- Leave `underscores_in_headers` off, which is the default. Otherwise a client can send `Hallmonitor_Status`, which some application servers read as `Hallmonitor-Status`.
- If another proxy is in front of nginx, list that proxy in `HALLMONITOR_TRUSTED_PROXIES`. The sidecar then reads the client's address from `X-Forwarded-For`.
- Only nginx should be able to reach the sidecar's port. In this mode the sidecar trusts the `X-Original-*` headers.
