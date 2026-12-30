# Demo site

A web page that shows Hall Monitor identifying requests. It is a separate Go
module that uses only the public `hallmonitor` package.

Run it locally:

```sh
cd demo
go run .
```

Then open http://localhost:8080. A local run uses a new key each time and passes
it to the library directly, because the library fetches keys over HTTPS only.

The live test gives you a link for an agent and shows each request to it. The
link's random code, its shape, and the result and time of each request are held
in memory and deleted after 10 minutes. The site needs to run as one instance.

| Variable | Purpose |
|---|---|
| `PORT` | Port to listen on. Default 8080 |
| `BASE_URL` | The site's public URL. Sets the demo agent's URL and the accepted host |
| `DEMO_AGENT_SEED` | The demo agent's key: 32 random bytes in base64. Required when `BASE_URL` is https |

`deploy.sh` deploys the site to Google Cloud Run. `go generate` updates the copy
of the registry that the page lists.
