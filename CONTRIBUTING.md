# Contributing

## Add your agent

Add your agent to the registry with a pull request. You need to control the
domain that serves its keys.

1. Publish your public keys at `https://<your domain>/.well-known/http-message-signatures-directory`.
2. Sign the directory response with every key in it, as appendix B.1 of the [draft](https://datatracker.ietf.org/doc/draft-ietf-webbotauth-httpsig-protocol/) describes.
3. Add the entry:

   ```sh
   go run ./cmd/attendance add -source submission \
     -name "Example Bot" -operator "Example" \
     -evidence https://example.com/bot \
     https://example.com
   ```

4. Open a pull request with the changes to `yearbook/`.

A maintainer checks that the name and operator match the domain before merging.
Installed copies of Hall Monitor get the new entry within about a day.

The evidence is a public page on your site that describes the agent. CI fetches
your directory again and fails if any key in it did not sign the response.

To change or remove your entry, open a pull request or an issue.

## Update the registry

| Command | Purpose |
|---|---|
| `go run ./cmd/attendance probe example.com` | See whether a domain publishes keys |
| `go run ./cmd/attendance refresh` | Fetch every agent again and record key changes |
| `go run ./cmd/attendance check` | Validate the files |

- Take names and URLs only from the operator's own site.
- Do not copy data from Cloudflare Radar or any list with a non-commercial license.
- Do not edit the key history. It is append-only.

The library logs each `Signature-Agent` URL locally at debug level. It does not
send the URLs to this project.

## Change the code

[`PLAN.md`](PLAN.md) records the design decisions, and [`CLAUDE.md`](CLAUDE.md)
the project rules. Open an issue before you change the public API, add a
dependency or depart from the draft.

```sh
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@2026.2.2 ./...
go test -race ./...
scripts/fuzz.sh 10s
```

`deploy/test/run.sh` tests the proxy examples. It needs Docker.

- A new parser needs a fuzz target, and a new reason code needs a test that produces it.
- Code that decides whether to allow a request does not belong here.
