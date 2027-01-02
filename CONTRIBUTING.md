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

If your agent also names itself in `User-Agent` and you publish its addresses, add
both to the entry:

```sh
go run ./cmd/attendance name -user-agent ExampleBot \
  -addresses https://example.com/bot-addresses.json \
  https://example.com/.well-known/http-message-signatures-directory
```

To change or remove your entry, open a pull request or an issue.

## Add an agent that does not sign

An agent without keys needs a word in `User-Agent` that names it. To be more than
a claim, it also needs a public list of the addresses that it sends from.

```sh
go run ./cmd/attendance name -user-agent ExampleBot \
  -addresses https://example.com/bot-addresses.json \
  -name "Example Bot" -operator "Example" \
  -source operator-doc -evidence https://example.com/bot \
  example.com
```

- Its ID is `example.com/ExampleBot`. It never changes, even if the agent starts to sign.
- The list is JSON: `{"prefixes": [{"ipv4Prefix": "192.0.2.0/24"}]}`, with `ipv6Prefix` for IPv6.
- If you have a SAIL file, use `-sail https://example.com/.well-known/sail` instead of `-addresses`. The file must name the agent.
- Leave out both if there is no list. The agent is then always `unverified`.
- The list must be on the domain in the ID, or a subdomain of it. A list elsewhere is accepted if the evidence page is on that domain and links to the list. CI checks the link.
- The evidence must be a page on the operator's site that gives both the `User-Agent` and the list.
- List only addresses that the agent sends from. A cloud provider's shared ranges are not accepted.

**A wrong list proves the wrong sender.** CI fetches each new list and prints a
`REVIEW` line. The maintainer opens the evidence page and compares both before
merging.

## Update the registry

| Command | Purpose |
|---|---|
| `go run ./cmd/attendance probe example.com` | See whether a domain publishes keys |
| `go run ./cmd/attendance refresh` | Fetch every agent again, record key changes, and report address lists that fail |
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
