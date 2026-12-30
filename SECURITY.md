# Security

## Report a vulnerability

Report it privately through
[GitHub](https://github.com/cabmorris/hallmonitor/security/advisories/new). Do
not open a public issue.

Include the version, what an attacker can do, and a request or test that shows
it. Fixes go into the latest release only.

## What counts

| In scope | Example |
|---|---|
| A false `verified` | A request is `verified` for an agent that did not sign it |
| Server-side request forgery | A key fetch reaches a private address, follows a redirect or uses plain HTTP |
| Forged result headers | A client's `Hallmonitor-*` header reaches the application through the sidecar or an example configuration |
| Denial of service | A small request causes large CPU, memory or network use |
| Secret exposure | A log line contains a full signature value |

## What Hall Monitor does not protect against

- **Replay.** Whoever sees a signed request can send it again to the same host until it expires. `WithHostnames` stops replays from other sites. `WithAnyHostname` does not.
- **A wrong name in the registry.** Installed copies download the registry from `main`. A wrong entry can give an agent a misleading name, but cannot make a request verify as another agent. Compare `Agent.ID`, not `Agent.Name`.
- **A compromised agent.** `verified` proves who holds the key, not what they intend.
- **Direct access to your application.** Anyone who can go around the sidecar can set its headers.
- **Write access to the cache file.** Whoever can write it can choose the keys.
