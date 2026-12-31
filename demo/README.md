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

The deployed site also checks the address of an agent that names itself. A local
run does not, because its visitors have no public address.

The live test gives you a link for an agent and shows each request to it. The
link's random code, its shape, and the result and time of each request are held
in memory and deleted after 10 minutes. The site needs to run as one instance.

With `COLLECTOR_URL`, the agent's page also loads a script from a second origin
and sends data to it. This shows whether an agent signs the requests that a page
makes to other sites. To try it locally:

```sh
COLLECTOR_URL=http://127.0.0.1:8080 go run .
```

| Variable | Purpose |
|---|---|
| `PORT` | Port to listen on. Default 8080 |
| `BASE_URL` | The site's public URL. Sets the demo agent's URL and the accepted host |
| `COLLECTOR_URL` | Optional. A second origin that reaches the same server. `deploy.sh` uses the second address that Cloud Run gives a service |
| `DEMO_AGENT_SEED` | The demo agent's key: 32 random bytes in base64. Required when `BASE_URL` is https |

`deploy.sh` deploys the site to Google Cloud Run. `go generate` updates the copy
of the registry that the page lists.
