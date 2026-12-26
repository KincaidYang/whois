# Security Policy

## Supported Versions

Only the **latest release** receives security fixes. Older releases are not
patched retroactively — please upgrade to the newest version.

| Version | Supported |
| ------- | --------- |
| latest release | ✅ |
| older releases | ❌ |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Report vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/KincaidYang/whois/security/advisories/new)
("Report a vulnerability" on the Security tab).

Please include:

- A description of the vulnerability and its impact.
- Steps to reproduce (a minimal request/config is ideal).
- The version or commit you tested against.

You can expect an initial response within 7 days. Once a fix is released, the
advisory will be published with credit to the reporter (unless you prefer to
remain anonymous).

## Threat model

What this service defends against, and what it leaves to the operator. A report
about something listed as accepted below is still welcome if it shows a
consequence this section misses.

### Assumptions

- The service runs behind a reverse proxy, which terminates TLS and applies
  per-IP rate limits. The service itself speaks plain HTTP and only limits
  concurrency (`server.rateLimit`, `server.upstreamLimit`) and, per API key,
  requests per minute.
- An instance without `auth.keys` is open on purpose: anyone who can reach it
  may query it. It logs a warning about this at startup.
- The configuration file, the environment, Redis, a configured proxy and the
  address in `server.metricsAddr` are under the operator's control and trusted.
- What the service returns is public registration data.

### Not trusted

- Everything in a request: the path, query parameters, headers and body.
- Everything an upstream sends: WHOIS and RDAP replies, redirects, and what its
  hostname resolves to. Only the server lists themselves (IANA's, and the
  entries built into the program) are trusted to name the right hosts.

### What it defends against

- **Reaching internal networks through the service.** Clients cannot choose the
  server a query goes to. Direct upstream connections to addresses that are not
  publicly routable are refused after name resolution, and redirects may not
  leave HTTPS (`internal/netguard`).
- **Using the service to flood registries.** Results are cached, identical
  queries in progress are shared, and upstream concurrency is capped. `?refresh`
  needs an API key, batch queries are off by default, and every item in a batch
  counts against the key's rate limit.
- **Exhausting the instance.** Request bodies, headers, upstream replies, the
  in-memory cache and the time a query may take are all bounded.
- **Getting past API keys.** With `auth.keys` set, every endpoint on the main
  port except `/health` and `/ready` needs a key, and responses are marked
  `private` so that shared caches do not serve them to others.
- **Leaking internals in errors.** Upstream addresses and network errors are
  logged, not returned.

### Accepted

- On an open instance, `/info`, `/metrics` and `/openapi.json` are open too.
- With keys set, any key can read `/metrics` on the main port, and so the
  totals of all keys together. The names and request counts of single keys are
  only served on `server.metricsAddr`, which needs no key.
- A caller without a key can use up an open instance's concurrency. Limiting
  one client is the reverse proxy's job.
- WHOIS (port 43) is plain text, and a few RDAP servers are only listed with an
  `http` address, so their replies can be altered on the way. RDAP is preferred
  wherever a registry offers it.
- `198.18.0.0/15` is not refused as an upstream address, because the fake-IP
  mode of common proxy tools resolves every name into it. The local-use NAT64
  prefix `64:ff9b:1::/48` is not refused either.
- For queries sent through `proxy.server`, the proxy resolves the name, so the
  service can only check redirects for literal addresses and local names.
- `/mcp` accepts any `Host` header unless `mcp.localhostProtection` is set (see
  [docs/mcp.md](docs/mcp.md)).
- Every response allows cross-origin reads (`Access-Control-Allow-Origin: *`),
  so any web page open in a browser that can reach an instance without
  `auth.keys` can query it, on `localhost` too. It gets public registration data
  and what `/info` and `/metrics` show. Set `auth.keys` where that matters.
- Raw WHOIS text (`?raw`, and `rawText` for a TLD without a parser) is passed on
  unchanged. Some registries print the address that queried them, which is the
  instance's own outbound address.
- Registries that only offer outdated TLS settings or serve a wrong certificate
  cannot be queried. The checks are not relaxed for them.
