# CloudFront

CloudFront passes requests to the sidecar at your origin, which passes them to
your application. `deploy/test` does not cover this setup, because it needs an
AWS account.

1. Run the sidecar at the origin with `HALLMONITOR_UPSTREAM` set to your application and `HALLMONITOR_HOSTNAMES` set to the hosts that visitors use.
2. Set the distribution's origin to the sidecar.
3. Attach an origin request policy that forwards all viewer headers and query strings. The managed policy `AllViewer` does.
4. Limit the origin so that only CloudFront can reach it.

| Setting | Why |
|---|---|
| `AllViewer`, not `AllViewerExceptHostHeader` | By default CloudFront replaces `Host` with the origin's name, and signatures for your site then fail with `authority_mismatch` |
| No path rewrite in CloudFront Functions or Lambda@Edge | A signature can cover the path |

**Cached responses never reach the sidecar.** It sees only the requests that
CloudFront sends to the origin. To identify every request on a path, use the
managed cache policy `CachingDisabled` there.

An origin that needs its own `Host`, such as a Lambda function URL, cannot use
this setup.

To use `HALLMONITOR_PUBLISHED_ADDRESSES`, set `HALLMONITOR_TRUSTED_PROXIES` to
CloudFront's origin-facing addresses, and to those of any load balancer between it
and the sidecar. CloudFront appends the client's address to `X-Forwarded-For`. AWS
publishes its addresses and changes them from time to time.
