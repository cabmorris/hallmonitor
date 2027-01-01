# CLAUDE.md

Hall Monitor identifies bots and agents from HTTP requests, by Web Bot Auth signatures or by names and published addresses. It reports which agent sent a request and whether that is proven. It never decides whether to allow a request. `PLAN.md` holds every design decision and the build order. Read it before starting any milestone, and do not reopen a decision recorded there without asking.

## Scope rules

- Identification only. No allow, deny, rate limiting or policy code anywhere in the repo.
- Middleware and the sidecar never reject a request because of a signature. They annotate and pass through.
- A request that neither signs nor names a known agent is `Unknown`. Never label it human.
- A name in `User-Agent` is only a claim. It is `Verified` only with an address that the operator publishes, and only if the caller uses `WithPublishedAddresses`.
- On `Unverified`, the agent is a claim. It goes in `Result.Claimed`, never in `Result.Agent`. Docs and UI must never present it as proven.

## Public API rules

- The public surface is what `PLAN.md` section 3 defines. Do not add exported identifiers to the root package without asking.
- All protocol code goes in `internal/`.
- `Status` has exactly three values. Never add a fourth. New nuance becomes a `Reason` code.
- `Reason` and `Method` are open sets. Document that callers must handle unknown values.
- `Agent.ID` is opaque. Do not document its URL structure as a contract. The same agent URL must give the same ID in every version.
- Configuration uses functional options. No exported config structs with required fields.
- Once people use Hall Monitor in production, every change to the public API must be additive. Until then, fix the shape first and release it as a new minor version.

## Code rules

- Go standard library and `golang.org/x` only. Ask before adding any other dependency. This rules out YAML, Prometheus client and gRPC libraries.
- Support the two most recent Go releases.
- The hot path makes no network calls and takes no global locks. Use `sync.Map` or sharded maps for caches; use `singleflight` for fetches.
- Parsers handle attacker-controlled input. Every parser gets a fuzz target in the same milestone it is written.
- Every reason code needs a test that produces it.
- Benchmarks live next to the code they measure. Keep `Identify` under 100µs p99 with a warm cache.
- Errors inside `internal/` are typed so they map to reason codes. Never compare error strings.
- Log per-signature detail at debug level with `log/slog`. Never log full signature values or request bodies.

## Security rules

- Every directory fetch goes through the SSRF guard in `internal/directory`: HTTPS only, no redirects, private and loopback addresses blocked after DNS resolution and at connect time, size cap, key cap, timeout. Never add an option that turns it off. Tests and local runs use `WithStaticKeys`.
- The sidecar strips inbound `Hallmonitor-*` headers before setting its own. Never remove that test.
- Reject known test keys from the spec. The switch that allows them in tests is unexported.
- Every cache, queue and header parse has a size limit.
- Never use HMAC or shared-secret algorithms.

## Spec

- Pinned to `draft-ietf-webbotauth-httpsig-protocol-01`. When the spec and this file disagree, stop and ask. The known exceptions are in `PLAN.md` section 6 (`no-store`) and section 7 (legacy URLs, short key IDs).
- Where the spec is ambiguous or contradicts itself, follow the choice recorded in `PLAN.md`. Note the contradiction in a code comment with the section number.
- Keep the draft's test vectors in `testdata/` and run them in CI.

## Registry rules

- Every `yearbook` entry must come from data fetched from the agent's own domain, with provenance recorded.
- Never import data from Cloudflare Radar or any other non-commercial-licensed source.
- Installed versions download `yearbook/agents.json` from `main`. Never make a change that an older version cannot read: add fields, but do not rename, remove or change the meaning of `version`, `url`, `name` and `operator`. An incompatible format goes in a new file.
- The library uses only names, URLs, `User-Agent` words and the location of address lists from the registry. It must never take keys or addresses from it.
- An address list must be on the operator's own domain, or linked from a page there, and that page must also give the `User-Agent`. A wrong one proves the wrong sender.
- Passive discovery stays local by default. Anything sent off the host must be opt-in.

## Demo rules

- The demo lives in `demo/` as its own Go module and imports only the public `hallmonitor` package. Add a CI check that fails if `demo/` imports `hallmonitor/internal`.
- Never add code to the library to support the demo. If the demo needs something the public API lacks, ask.
- No npm or frontend framework. Embed static files with `go:embed`.
- The demo stores nothing about visitors, except in a live test: its random code and shape, and the result and time of each request from its link. Keep that in memory only and delete it after 10 minutes. Never keep addresses or browser details.
- `demo/deploy.sh` is already written. Build the demo to match the endpoints and variables it uses. Don't run it: the owner deploys.

## Commands

```sh
go test ./...
go test -race ./...
go test -bench=. -benchmem ./...
go test -fuzz=FuzzParse -fuzztime=60s ./internal/sfv
go vet ./... && staticcheck ./...
govulncheck ./...
```

CI runs `go vet`, `staticcheck`, `go test -race ./...` and `govulncheck ./...` on every push. Fix any `govulncheck` finding before merging, or ask before suppressing it.

## Writing style for docs, comments and the README

- Plain and direct. Open each section with its main point.
- Concrete nouns and plain verbs. No marketing language, no intensifiers, no filler.
- Parallel facts go in tables.
- One idea per sentence.
- The README opens with what Hall Monitor returns and what it doesn't do. Humor stays in the name, not the prose.
- Docs and comments describe the current design only. Don't mention earlier approaches or revision history.

## Working style

- Start by creating a `build` branch. Commit and push there at the end of each milestone. Never push to `main`, merge, or create a tag.
- Work through `PLAN.md` section 11 in order. Stop for review after M2, M5 and M8. Otherwise continue to the next milestone without asking.
- At each stop, summarize what was built, what was tested, and anything that departs from the plan.
- When a decision isn't covered by `PLAN.md` or this file, ask before choosing.
- Read only the sections of `PLAN.md` and the draft that the current milestone needs. Save the draft text in `docs/spec/` once, then search it there.
- Keep test output short. Run fuzz targets for 10 seconds locally and 60 seconds in CI.
