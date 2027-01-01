# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> ✅ **v1.0.0 is the first stable release.** The HTTP API, error format,
> configuration file layout and `WHOIS_*` environment variables now follow
> [Semantic Versioning](https://semver.org/): incompatible changes will only
> land in a future major release. The 0.x history below includes the breaking
> changes made on the way to 1.0.0 (each under a **Breaking** heading).

## [Unreleased]

## [1.8.0] - 2027-01-01

🎉 Happy New Year 2027! 新年快乐！🎆🧧🥳

### Added
- `.ac`, `.ag`, `.bz`, `.ch`, `.gl`, `.lc`, `.li`, `.mn`, `.sb`, `.sh`, `.so`
  and `.vc` domains are looked up over RDAP. Their registries run RDAP servers
  that IANA's bootstrap does not list. `.bz` and `.lc` could not be looked up
  at all before; for the others but `.sb` and `.so`, only the unparsed WHOIS
  text was returned. `.sb` and `.so` statuses are now spelled as in RDAP
  (`client transfer prohibited` instead of `clientTransferProhibited`).
- `.рф` (`.xn--p1ai`) WHOIS replies are parsed like `.ru`, whose format they
  share, instead of being returned as unparsed text.

### Changed
- `/metrics` on the main port no longer includes `whois_client_requests_total`.
  With `auth.keys` set, any key could read the name and request count of every
  other key there. The metric is now only served on `server.metricsAddr`: **if
  you scrape it from the main port, set that address and scrape it instead.**
  Instances that already set it are not affected.
- `lastUpdateOfRdapDb` is only returned when the registry states when its
  database was last updated. For `.cn`, `.hk`, `.mo`, `.jp`, `.eu` and their
  IDN equivalents, whose WHOIS replies don't, it held the time of the query
  instead; it is now left out, as RDAP results already did. The README and the
  OpenAPI document describe the field.
- The binary in the Docker images is built without the symbol table and DWARF
  debug information (`-s -w`), like the release archives, which makes it about
  30% smaller. Panic stack traces are unaffected.
- JSON-RPC batches on `/mcp`, which only clients on MCP protocol 2025-03-26 can
  send, follow the rules of `POST /batch`: at most `batch.maxItems` messages and
  queries, and more than one `tools/call` only with `batch.enabled` set. They
  used to be accepted at any length, whatever the setting.
- A whole `/mcp` exchange takes one `server.rateLimit` slot until its response
  has been sent, and `subscriptions/listen` is refused. The tool list never
  changes, so there was nothing to be notified of.
- The documentation was checked against the code. Corrected in the README, the
  OpenAPI document and `docs/errors.md`: when `unicodeName` is returned (always,
  not only for IDNs), the `Cache-Control` values with authentication or
  `?refresh`, what the two concurrency limits cover, and which errors carry
  status 405 or no `Retry-After`. The service itself behaves as before.
- Built-in IANA server lists refreshed (January 2027): `.gf` and `.mq` gained
  an RDAP server, so their lookups go to RDAP first, and their WHOIS servers
  moved to `whois.nic.gf` and `whois.nic.mq`. `.bd` gained a WHOIS server; its
  lookups answered 404 before and now return the unparsed WHOIS text. 21 brand
  TLDs, among them `.sony`, `.toyota`, `.honda`, `.panasonic` and `.sharp`, no
  longer have a WHOIS server — they are still served over RDAP, and `?raw=1`
  answers 404.

### Fixed
- `.cn`, `.中国` and `.中國` lookups that CNNIC refuses with "Queried interval
  is too short." now return 503 `upstream-rate-limited` instead of 500
  `query-failed`, and count as `rate_limited` instead of `bad_response` in
  `whois_upstream_errors_total`.
- `.hk` and `.香港` results include `secureDNS` again. HKIRC now prints the
  value on the line after `DNSSEC:`, where it was not found.
- When a WHOIS server resets the connection without sending anything, one other
  address of the same server is asked, once. Some of the addresses behind
  `whois.hkirc.hk` reset every query, so `.hk` and `.香港` lookups that landed on
  one failed with 500 although the others were working.
- Running out of Redis connections under load no longer counts as a Redis
  failure, which sent every request to the in-memory cache for up to 30 seconds.

### Security
- WHOIS and RDAP replies are capped at 256 KiB instead of 2 MiB. JSON encoding
  can make a reply up to six times larger, so a hostile server answering many
  concurrent queries could use up gigabytes of memory. Real replies are a few
  KiB, the largest seen around 20 KiB; one over the cap is refused, as before.
- The headers of an RDAP response are capped at 64 KiB. Go's default of 10 MiB
  applied before.
- Upstream connections to the deprecated ranges `fec0::/10` (site-local) and
  `192.88.99.0/24` (6to4 relay anycast) are refused. No public registry uses
  them, but a private network may still route them.
- WHOIS fields and not-found messages are only recognized at the start of a
  line. A registrant could put a label such as `Name Server:` in their name or
  address and have it returned as a field of the domain. A `.jp` record for
  another name than the one queried is refused.
- With every `server.rateLimit` slot taken, as many requests again can be
  answered from the cache; further ones get 429. There was no limit before.
- One result may take up 512 KiB and the results of a batch 4 MiB together. A
  larger single result is an error; in a batch, the items that no longer fit are.
- `/metrics` answers at most 10 requests at a time, others get 503.
- Redirects from RDAP servers to a loopback or private address are recognized in
  every spelling (`127.1`, `0x7f.1`, `2130706433`, …), and redirects to local
  names such as `localhost` or `*.internal` are refused. This matters with
  `proxy.server`, where the proxy resolves the name.
- Startup errors about `auth.keys` and `proxy.server` no longer quote the
  configuration, which could write an API key or the proxy password to the log.
- Errors in the log are cut to 512 bytes, so an upstream can't fill it.

## [1.7.0] - 2026-12-22

### Added
- `whois_upstream_errors_total{protocol, tld, reason}` counts failed upstream
  queries, so a failing registry can be told apart from a problem in this
  instance. `reason` is `rate_limited`, `denied`, `timeout`, `connect` or
  `bad_response`; see `docs/metrics.md`.

### Changed
- The MCP Registry publish workflow uses `mcp-publisher` v1.8.41 (was
  v1.8.1), with `--skip-existing` so a rerun after a successful publish
  doesn't fail.
- A failed upstream query is now logged once as `upstream query failed`, with
  the registry's host, protocol, TLD and reason. Before, no failure log had the
  host in a field of its own. This replaces the `upstream registry rate limit`
  message, which was logged once per waiting request and did not name the
  registry.
- When all `server.rateLimit` slots are taken, a single query (HTTP or the
  MCP `whois_lookup` tool) is still answered if its result is cached; only one
  that would have to query a registry gets 429. Slow registries filling the
  slots used to block cached answers too. In `whois_http_requests_total` these
  429s now carry the query's own `type` instead of `unknown`.
- A failed or partial IANA RDAP bootstrap refresh is retried after 5 minutes,
  then at doubling intervals up to an hour, instead of after a whole
  `bootstrap.interval` (usually a day).
- The configuration file is now read with `go.yaml.in/yaml/v4`, the maintained
  successor of `gopkg.in/yaml.v3`. Configurations are parsed exactly as before;
  only the wording of some startup errors for an invalid `config.yaml` differs
  (for example `yaml: construct errors:` instead of `yaml: unmarshal errors:`).
- `.ru`/`.su` statuses are separate entries in `status`:
  `["REGISTERED","DELEGATED","VERIFIED"]` instead of one string with commas
  in it. Clients that split that string themselves need no change; ones that
  compare the whole string do.
- `tools/genserverlist` reads the WHOIS servers from IANA's
  [`tlds.json`](https://data.iana.org/TLD/v1/tlds.json) in one download
  instead of querying `whois.iana.org` once per TLD (about 1,400 queries).
  Both come from IANA's root zone database and produce the same table; a run
  now takes about a second instead of over two minutes. It still writes
  nothing unless every TLD in the root zone has a record.

### Fixed
- `docs/mcp.md` and the README describe what `mcp.localhostProtection`
  actually does: it rejects requests that reach `/mcp` over loopback with a
  non-localhost `Host` header (DNS rebinding from a local browser). It never
  limited who can reach `/mcp` over the network, as the old wording
  suggested; the docs now say how to do that.
- The OpenAPI document declares that `/health` and `/ready` need no
  credential. With authentication enforced it dropped the anonymous option
  everywhere, so the two probes looked as if they required a key.
- The `WhoisBootstrapNeverSucceeds` example alert in `docs/metrics.md` could
  never fire: an instance that had never refreshed successfully has no
  `result="success"` series, and comparing a missing series with `== 0`
  yields nothing. It now uses `unless`, per instance.
- With negative caching off (`cache.negativeExpiration: -1`), a `?refresh=1`
  that finds the resource gone (404), denied (403), or gets an unverified
  WHOIS reply now removes the previously cached result. It used to stay, so
  the next plain query served the old 200 again. Transient upstream failures
  still leave the cached result alone.
- `?refresh=1` responses carry `Cache-Control: no-store`. They had the
  result's `max-age`, so a browser could keep the refresh URL and answer the
  next forced refresh itself.
- With authentication on, every response behind a key defaults to
  `Cache-Control: private, no-store`: `/info`, `/metrics`, `/openapi.json`,
  errors and 401/429 had no `Cache-Control`, so a shared cache could serve
  them to callers without the key. Cacheable results keep their private
  `max-age`.
- A cached `?raw=1` answer is served as `text/plain` like the live one. The
  type was guessed from the body's first byte, so WHOIS text starting with
  `{` turned into `application/json` on a cache hit.
- The query endpoints and `/health`, `/ready`, `/info`, `/metrics` and
  `/openapi.json` answer other methods than GET and HEAD with 405 and an
  `Allow` header; `DELETE /example.com` used to run the query. HEAD now gets
  the same `ETag` and `If-None-Match` handling as GET.
- Outbound upstream connections now refuse every address block IANA's
  special-purpose registries list as not globally reachable, instead of
  only the ones Go's `net/netip` helpers name. Newly refused: `0.0.0.0/8`,
  `192.0.0.0/24`, the documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`),
  `240.0.0.0/4` and the broadcast address, `100::/64`, `2001::/23` (except
  its globally reachable anycast blocks) and `5f00::/16`. 6to4 addresses
  (`2002::/16`) are judged by the IPv4 address they reach, as `64:ff9b::/96`
  already was, so a private IPv4 address can't be reached through them.
  `198.18.0.0/15`, the default fake-IP range of Clash/mihomo, Surge and
  sing-box, and the NAT64 local-use prefix `64:ff9b:1::/48` (whose IPv4
  layout depends on the local gateway) stay allowed.
- Domain names go through one IDNA conversion (UTS #46 lookup mapping,
  bidi rule, DNS length limits) at the entry point, and the cache key, the
  upstream query and the RDAP name check all use its result. Equivalent
  spellings are now one query: `müller.de` with a precomposed ü or with u and
  a combining diaeresis used to become `xn--mller-kva.de` and
  `xn--muller-xyd.de`, and full-width letters were encoded instead of
  mapped. `例子。中国` (ideographic full stop) is accepted, and a top-level
  label over 63 characters is refused. Cache entries made under the old
  spellings simply expire.
- The IANA RDAP bootstrap refresh replaces each category it fetches whole,
  instead of merging it key by key over the compiled table. Entries IANA
  withdrew used to linger, and when IANA split a prefix the old one stayed
  beside the new ones, so which server an address went to depended on map
  iteration order. A category that fails keeps its last good table, or the
  compiled one until it has fetched once; custom entries still go on top.
- A bootstrap file is checked as a whole before it is used: no `services`,
  no entries, a malformed service, identifier or base URL (an absolute
  http(s) URL ending in `/`), an identifier given two servers, or
  overlapping ASN ranges count as a failed fetch, and the category keeps its
  last good table. `{}` used to be committed as an empty table and counted
  as a successful refresh. The monthly list generator uses the same checks,
  so it can no longer write a table with a category missing.
- IP lookups take the longest matching prefix, as RFC 9224 asks when
  bootstrap entries overlap; IANA's files have none today.
- The shared address space `100.64.0.0/10` is refused as well. It was left
  open since 1.4.0 as a fake-IP range, but the common proxy tools use
  `198.18.0.0/15` for that; what does live in `100.64.0.0/10` is carrier-grade
  NAT, Tailscale networks and Alibaba Cloud's internal services, so an
  upstream resolving or redirecting there could reach into them. If you set
  a proxy tool's fake-IP range inside `100.64.0.0/10` yourself, move it to
  `198.18.0.0/15`.
- `.cn` and `.hk` names the registry keeps back from registration (`gov.cn`,
  `www.hk`) answer 404, cached like any other not-found answer. The
  registries' notices for them were not recognized, so each query went
  upstream and ended in a 500.
- `.ru`/`.su` nameservers in their own domain no longer include their glue
  addresses: `ns5.nic.ru. 31.177.67.100, 2a02:…` came out as one
  "nameserver".
- A `.jp` record with an empty `[Name Server]` line no longer lists the next
  line's first word (`[signing`) as a nameserver.
- `.jp` records with empty fields are read correctly. JPRS leaves the
  registration date of older names such as `nic.ad.jp` empty, and
  `registrationDate` then held the next line's label and date; it is now left
  out. Reserved names such as `example.co.jp`, which have no dates at all,
  return their record instead of a 500.
- An empty WHOIS reply counts as a failed query. For a TLD without a parser,
  and for `?raw=1`, it came back as a 200 with no content.
- A domain name with a trailing dot (`example.com.`) is accepted as the same
  name without it instead of being refused with 400.
- WHOIS replies with CRLF line endings no longer leave a `\r` at the end of
  parsed values, such as the `.cn` registrar; every parser now drops
  carriage returns first, as half of them already did.
- A registry's `Retry-After` is read as RFC 9110 delay-seconds, digits only.
  A signed value was accepted, and `-9223372037` overflowed into a one-hour
  back-off.
- RDAP `cidr0_cidrs` entries whose prefix is not an address of the family
  its field names are dropped (`"v4prefix": "bogus"` came out as
  `bogus/24`). Valid prefixes are printed in canonical form
  (`2001:0db8:0000::` as `2001:db8::`).
- A configuration that was meant to set API keys but decoded with none no
  longer starts the service without authentication. `auth.keys` entries that
  are empty (`keys: [null]`, or a list item left blank) used to be dropped,
  and a YAML file with a second document (after `---`) had everything in that
  document ignored, `auth` included; in both cases the service started open,
  with only the usual "no API key authentication configured" warning. Both
  are now startup errors. An explicitly empty list (`keys: []`) still means
  no authentication, and an empty trailing `---` is still accepted.
- An invalid `proxy.server` is reported without echoing the URL, which could
  carry the proxy's username and password into the startup log.
- RDAP queries now give up on a TLS handshake after 10 seconds, directly and
  through a proxy. Before, a server that accepted the connection but never
  completed the handshake kept the connection and a goroutine open after the
  query had timed out. Proxy connections also get the 10-second dial timeout
  direct queries already had.
- A dead HTTP/2 connection to an RDAP server is noticed within about 20
  seconds and replaced. Queries to one registry share a connection, so when
  the other end vanished without closing it, all of them kept timing out until
  the operating system gave up on the connection.
- An invalid `WHOIS_BATCH_MAX_ITEMS` is logged and the configured value kept,
  like the other integer variables; it used to be ignored without a word,
  and surrounding whitespace made a valid number count as invalid.
- The README's privacy note no longer says contact details are never
  returned. That holds for parsed results; for ccTLDs without a parser
  (`"unparsed": true`) and for `?raw=1`, the registry's published WHOIS text
  is returned as is, and may include whatever that registry publishes.
- The README's Docker example runs Redis on a private Docker network instead
  of publishing port 6379, without a password, on every host interface, and
  uses `--network` in place of the legacy `--link`. Its note on environment
  variables now matches their behavior: `false`/`0` are accepted, and an
  unreadable value is logged and ignored.
- The startup warning about an open instance names `mcp.localhostProtection`
  with its current spelling.
- The monthly server-list workflow opens its pull request when a custom RDAP
  entry collides with IANA data, as intended. It ran the generator with
  `go run`, which reports any failing exit as 1, so the collision code (3)
  never reached the script and the job stopped before opening the pull
  request.
- The test suite no longer uses the Redis server in `config.yaml`. It read
  the repository's configuration, which points at `127.0.0.1:6379`, so on a
  machine running Redis there the tests wrote their stand-in results into
  the real `whois:v1:` cache.
- A batch (`POST /batch`, the MCP `whois_batch_lookup` tool, or a JSON-RPC
  batch of tool calls) refused for lack of rate-limit budget now gets a
  `Retry-After` it can actually succeed at. The wait covered only the
  batch's extra items, but every attempt is also charged one token for the
  request itself, which can't be given back, so a client that followed
  `Retry-After` was refused again each time. A batch one item larger than the
  key's whole per-minute budget is now refused as too large instead of being
  told to retry.
- A panic while querying a registry or parsing its reply fails that query with
  a 500 and is logged with its stack. It used to end the whole process, since
  upstream queries run outside the request's own goroutine.
- AS2043 and AS2047 resolve to RIPE NCC's RDAP server. IANA lists them as
  single numbers rather than ranges, and those entries were skipped, so both
  ASNs answered 404.
- A not-found or denied answer served from the negative cache is now the
  same problem document as the live one. The denied case used to change its
  title from "The registry denied the query" to "Access forbidden", and both
  repeated the title in `detail`.
- `.sn` domain lookups return the registry's data again. IANA's bootstrap
  lists `https://rdap.nic.sn/whois43/`, a gateway that returns WHOIS text
  wrapped in JSON rather than an RDAP object, so `.sn` queries came back empty
  and, since 1.4.0, failed. The registry's RDAP service at
  `https://rdap.nic.sn/` is now used instead. The monthly
  server-list refresh keeps reporting an override like this one as soon as
  IANA changes its entry, so the correction can be removed once IANA fixes it.

## [1.6.2] - 2026-12-15

### Changed
- Direct RDAP queries and the IANA bootstrap fetch now offer HTTP/2 alongside
  HTTP/1.1 and use whichever the server picks. They were limited to HTTP/1.1
  by accident: the custom dialer behind the outbound address check makes
  `net/http` disable HTTP/2 unless it is requested explicitly, while proxied
  queries already negotiated it. Registries that support HTTP/2 (Identity
  Digital, PIR, CentralNic, GMO, Google, RIPE, APNIC among them) now serve
  concurrent queries over one connection; the others (Verisign, Nominet,
  DENIC, ARIN) keep using HTTP/1.1. The address check applies as before.
- Dependencies upgraded: `golang.org/x/net` 0.65.0 and
  `modelcontextprotocol/go-sdk` 1.9.1. The latter only fixes how integer tool
  arguments are decoded; the MCP tools here take none, so clients see no
  change.

### Fixed
- An integer `WHOIS_*` environment variable that doesn't parse (for example
  `WHOIS_PORT=80a`) used to be dropped without a word, leaving the config
  file's value in effect with nothing in the logs to explain it. It now keeps
  the current value with a warning naming the variable, as boolean variables
  already did. Surrounding whitespace is accepted.
- `proxy.username` set without `proxy.password` used to send no proxy
  credentials at all. The username is now sent on its own (some proxies take
  a token as the username with an empty password). A password without a
  username is still unusable, and startup now logs a warning about it instead
  of ignoring it silently.
- A WHOIS reply for a TLD without a parser (the `unparsed: true` response)
  and `?raw=1` output used to be cached for the full `cache.expiration`
  whatever it said, so a rate-limit or maintenance notice from the registry
  was served to every client asking about that name for an hour. Such a reply
  now keeps the full TTL only when it contains the queried domain (in ASCII
  or Unicode form); otherwise it is still returned but cached only for
  `cache.negativeExpiration` (60 s by default, and never longer than
  `cache.expiration`), or not at all when negative
  caching is disabled. This affects the 141 TLDs that are served over WHOIS
  without a parser, among them `.ch`, `.at`, `.be`, `.dk`, `.es`, `.it` and
  `.ie`.
- An MCP client on protocol revision 2026-07-28 that disconnected during a
  tool call left the call running, holding one of the `server.rateLimit`
  concurrency slots until the upstream answered or `RequestTimeout` (15 s)
  passed. The call is now canceled as soon as the client goes away, freeing
  the slot at once. The upstream query still completes in the background and
  fills the cache. Clients on older protocol revisions are unaffected.

### Security
- The outbound address check now looks through NAT64 addresses. On a host
  with NAT64, an upstream name resolving into `64:ff9b::/96` (for example
  `64:ff9b::a00:1`) reaches the embedded IPv4 address (`10.0.0.1`), which
  slipped past the check. Such an address is now judged by the IPv4 address
  it translates to, so private, loopback and metadata targets are refused,
  while NAT64 to public IPv4 registries keeps working on IPv6-only hosts.

## [1.6.1] - 2026-12-11

### Security
- Built with Go 1.27.5 (was 1.27.3). `govulncheck` reports five standard
  library advisories as reachable under 1.27.3 and none under 1.27.5:
  - GO-2026-6859 (fixed in 1.27.4): a header race in `net/http`'s
    `MaxBytesReader` could crash an HTTP/1 server. `/batch` and `/mcp` wrap
    request bodies in `MaxBytesReader`.
  - GO-2026-7051: converting a long, invalid Unicode hostname to ASCII could
    use excessive CPU. The domain handler converts client-supplied names with
    `golang.org/x/net/idna` (fixed in 0.64.0), so a client could trigger this
    with a crafted name; `net/http` carries the same code for outgoing
    request hosts (fixed in Go 1.27.5).
  - GO-2026-7038: `encoding/json` could build a large number of unused error
    values while decoding malicious input. Request bodies of `/batch` and
    `/mcp` and upstream RDAP responses are decoded with it.
  - GO-2026-7049: with an `https://` proxy configured, an encrypted
    connection to the proxy could be pooled under a target host's address,
    letting the proxy see later HTTPS requests to that host.
  - GO-2026-7052: inefficient trailer deduplication in the HTTP/2 code that
    upstream RDAP requests go through.

### Changed
- `golang.org/x/net` 0.64.0 (was 0.62.0), `github.com/modelcontextprotocol/go-sdk`
  1.9.0 (was 1.8.0), `github.com/redis/go-redis/v9` 9.24.1 (was 9.23.0) and
  `github.com/prometheus/common` 0.74.0 (was 0.73.1).
- Built-in IANA server lists refreshed (December 2026): 25 GMO Registry
  TLDs, among them `.shop`, `.tokyo`, `.kyoto`, `.yokohama`, `.nagoya`,
  `.okinawa`, `.gmo` and `.canon`, no longer have a WHOIS server — they are
  still served over RDAP (`rdap.gmoregistry.net`), and `?raw=1` answers 404.
  `.pr` gained an RDAP server (Identity Digital), so its lookups go to RDAP
  first, and its WHOIS server moved from `whois.afilias-srs.net` to
  `whois.identitydigital.services`. `.xihuan` was dropped from both lists —
  IANA now marks the TLD as retired — so its lookups answer 404.

## [1.6.0] - 2026-11-10

### Changed
- Upstream RDAP requests and the IANA bootstrap fetch send
  `User-Agent: whois/<version> (+https://github.com/KincaidYang/whois)`
  instead of Go's default `Go-http-client/1.1`, so a registry can tell what
  is querying it and where to report a problem.
- An RDAP registry answering HTTP 429 is reported as 503 with the new problem
  type `upstream-rate-limited`, and the registry's `Retry-After` is passed on
  (in seconds, capped at one hour). It used to come back as a generic 500
  `query-failed` and be logged as an error, which told neither the client
  nor the operator that the registry was throttling this instance or how
  long to back off. As before, the result is not cached. Clients that treat
  every 5xx alike need no change.
- `golang.org/x/net` 0.62.0 (was 0.61.0), and indirect dependencies are
  refreshed to their latest releases. `govulncheck` reports no reachable
  advisories before or after.
- Built-in IANA server lists refreshed (November 2026): `.sc` gained an RDAP
  server, so its lookups go to RDAP first; `.helsinki` was dropped from both
  lists, so its lookups answer 404; `.versicherung` and `.网站`
  (`xn--5tzm5g`) no longer have a WHOIS server — they are still served over
  RDAP, and `?raw=1` answers 404.

### Fixed
- IP addresses and AS numbers no registry answers for — loopback, private,
  reserved or unallocated space, such as `127.0.0.1`, `10.0.0.1`, `fc00::1`,
  `AS0` or `AS64512` — return 404 `not-found` instead of 500 `query-failed`.
  They used to go all the way into the query path before failing for lack of
  a server, logging an error and counting as a 5xx each time, so anyone could
  trip a 5xx alert with `GET /127.0.0.1`. Domains under a TLD with no server
  have answered 404 since 1.2.0.
- `proxy.suffixes: ["all"]` now proxies IP and ASN lookups too. It was
  documented as sending everything through the proxy, but only domain RDAP
  queries went there; IP and ASN queries connected directly, which fails
  outright where the proxy is the only way out. WHOIS (port 43) queries and
  the IANA bootstrap fetch still connect directly, and the documentation now
  says so.
- Docker images report their real version. They are built in `golang:alpine`,
  which has no git, so Go could not stamp version information into the
  binary and every image answered `"version": "dev"` on `/info` and as the
  MCP server version. The Dockerfile now takes `VERSION` and `COMMIT` build
  arguments, which the Docker Hub, GHCR and CNB builds pass; a plain
  `docker build .` without them still reports `dev`. Release archives were
  not affected.

## [1.5.0] - 2026-10-24

### Added
- `server.metricsAddr` (`WHOIS_METRICS_ADDR`): serve `/metrics` on its own
  listen address, such as `127.0.0.1:9100`, without an API key, and stop
  serving it on the main port. With `auth.keys` set, `/metrics` used to be
  readable with any key, and `whois_client_requests_total{client}` shows
  every key's name and request count — a leak between users when keys are
  handed to several of them. Unset (the default) keeps `/metrics` on the
  main port as before. An invalid address, or one already in use, stops
  startup.

### Security
- `/debug/vars` is no longer served. `prometheus/client_golang` imports
  `expvar`, which registers that endpoint on Go's default `ServeMux` as an
  import side effect, and the server routed through the default mux — so
  earlier releases answered it, without a key on instances without
  `auth.keys`, exposing the process command line and memory statistics. The server now builds its own mux, and
  `/debug/vars` falls through to the query handler like any other unknown
  path.
- JSON-RPC batches on `/mcp` are charged per tool call against per-key rate
  limits. The go-sdk still accepts batches from protocol 2025-03-26 clients
  (the version it assumes when `MCP-Protocol-Version` is absent), and the
  auth middleware charged one token per HTTP request, so a key limited to N
  requests per minute could run any number of `whois_lookup` calls in one
  batch. A batch of N `tools/call` messages now costs N tokens, like
  `/batch`; one larger than the key's whole budget is answered 429. Batches
  the SDK rejects whole — sent with a protocol version that forbids
  batching, or holding a message that is not valid JSON-RPC — are not
  charged. Instances
  without `auth.keys` have no per-key budget and are unaffected; their
  concurrency and upstream limits already applied to each call.

## [1.4.1] - 2026-10-23

### Security
- Built with Go 1.27.3 (was 1.27.1). `govulncheck` reported 10 standard
  library advisories reachable from this service on 1.27.1, all fixed in
  1.27.2/1.27.3: the bundled HTTP/2 server and client (GO-2026-6603 Trailer
  memory exhaustion, GO-2026-6610 malformed framing headers, GO-2026-6611
  window-update CPU use, GO-2026-6612 double flow-control refund,
  GO-2026-6617 HPACK encoder race), HTTP/1 connection desync around CONNECT
  (GO-2026-6605, GO-2026-6613), the MIME header memory limit (GO-2026-6608),
  ECH extension validation in `crypto/tls` (GO-2026-6607) and distrust of
  compromised intermediate certificates in `crypto/x509` (GO-2026-6809).
  `golang.org/x/net` moves to 0.61.0 as well, which carries the same HTTP/2
  fixes for the module copy. `govulncheck` is clean after the upgrade.

### Changed
- Dependencies upgraded: `go-redis` 9.23.0, `prometheus/client_golang`
  1.25.0, `golang.org/x/net` 0.61.0, plus indirect `x/sys`, `x/sync`,
  `x/text` and `prometheus/common`. go-redis 9.23.0 gives each client a
  separate, lazily dialed pipeline pool (default 10), and the Redis cache's
  `GET`+`PTTL` read goes through it — so reads no longer wait behind writes
  for the main pool's 10 connections, and the connection ceiling to Redis
  rises from 10 to 20 under bursts.
- Built-in IANA server lists refreshed (October 2026): `.bh` and `.البحرين`
  (`xn--mgbcpq6gpa1a`) now have an RDAP server (`rdap.bhregistry.bh`), so
  their lookups go to RDAP first; `.bh`'s WHOIS server moved from
  `whois.nic.bh` to `whois.bhregistry.bh`, and `.البحرين` gained the same one
  for `?raw=1`. `.juniper` was dropped from both lists — IANA now marks the
  TLD as retired — so its lookups answer 404.

## [1.4.0] - 2026-09-26

### Security
- The MCP Registry release workflow now installs a pinned `mcp-publisher`
  (v1.8.1) and checks its SHA-256 before running it, instead of executing
  whatever the registry's `latest` release served at the time. The binary
  runs with the job's OIDC token.
- Upstream connections can no longer be steered to loopback, private
  (RFC 1918 / ULA), link-local (including the `169.254.169.254` cloud
  metadata endpoint), multicast or unspecified addresses. Registry hosts come
  from trusted tables, but what they resolve to and where an RDAP server
  redirects were not checked: a compromised registry, a poisoned resolver or
  a hostile redirect could make this service issue requests into the network
  it runs in. The check runs at dial time on the resolved address (so DNS
  rebinding cannot slip past it) for RDAP, IANA bootstrap and WHOIS
  connections. Redirects are limited to 5 hops and may not downgrade https to
  http. `100.64.0.0/10` and `198.18.0.0/15` stay reachable, since fake-IP DNS
  modes of common proxy tools resolve every name into them — except Alibaba
  Cloud's metadata endpoint `100.100.100.200`, which sits inside the former.
  Requests through a configured `proxy.server` keep connecting to the proxy
  wherever it is; their redirects get the same scheme and literal-address
  checks.

### Added
- `server.upstreamLimit` (`WHOIS_UPSTREAM_LIMIT`) caps how many upstream
  WHOIS/RDAP queries run at once, counting every lookup — single queries,
  each batch item and MCP calls alike. It defaults to `server.rateLimit`.
  A lookup whose deadline passes while waiting for a free slot is answered
  `429` (problem type `rate-limited`) instead of a generic `500`.
- `whois_upstream_queries_in_flight` gauge: upstream queries currently
  running against that limit.

### Changed
- Built-in IANA server lists refreshed: `.kr` and `.한국` (`xn--3e0b707e`)
  now have an RDAP server (`rdap.nic.or.kr`), so their lookups go to RDAP
  first instead of KISA's WHOIS (`?raw=1` still uses WHOIS); `.radio`'s RDAP
  moved to CentralNic. At the time of this release `rdap.nic.or.kr` presents
  a certificate for `*.kisa.or.kr` on its IPv6 address (IPv4 is fine), so
  `.kr` lookups from hosts that reach it over IPv6 fail until KISA fixes it.
- Builds now require Go 1.27.1, up from 1.27.0 (a routine patch release;
  `govulncheck` reports no reachable advisories on either toolchain), and
  indirect dependencies are refreshed to their latest releases.

### Fixed
- A `?refresh` result can no longer be overwritten by an older regular
  lookup of the same resource. A regular lookup that had already checked it
  was not superseded, then stalled in its cache write (a slow Redis round
  trip is enough), could land its result — possibly a not-found marker — on
  top of the refresh that took over and wrote in the meantime. The check and
  the write now happen under one per-key lock, so the refresh always has the
  last word. This orders writes within one instance; instances sharing Redis
  are not coordinated with each other.
- A single response larger than the whole `cache.memoryMaxBytes` budget is
  no longer stored in the in-memory cache. Making room for it evicted every
  other entry first, so on a small budget one big `?raw` answer could wipe
  the whole hot set. It is now skipped (an older value under the same key is
  dropped); Redis, when configured, still caches it.
- Domain names longer than 253 characters are rejected at input as invalid
  (`400`). Each label was already capped at 63, but not the name as a whole.
- RDAP responses are now checked against the query before being served and
  cached. Anything that merely parsed as JSON used to count as a result:
  `null`, `{}`, an RFC 9083 error object sent with HTTP 200, another object
  class, or a different resource altogether became a `200` with empty fields,
  cached for a full `cache.expiration`. Now the object class must match (when
  given), a domain's `ldhName`/`unicodeName` must be the queried name, an IP
  network's `startAddress`–`endAddress` must cover the queried address or
  prefix, and an autnum's range (when given) must contain the queried ASN.
  Anything else is a `500` that is not cached, except an in-body error object
  with `errorCode` 404, which reads as not-found.
- IP lookups in Brazilian address space (LACNIC redirects them to
  registro.br) no longer fail: registro.br sends the `cidr0_cidrs` length as
  a string, which made the whole response undecodable. A prefix length that
  is not an integer valid for its address family (e.g. `"20.5"`) now drops
  that one entry instead of being coerced into a prefix nobody announced.
- WHOIS answers are reported as not-found only when they carry the
  registry's own not-found message. Every parser used to treat any response
  missing a required field as a nonexistent domain, so a rate-limit or
  maintenance notice, a truncated reply or a changed format became a `404`
  for a registered name, negative-cached for `cache.negativeExpiration`
  (SGNIC's current format, for one, would have been read that way). Such
  answers are now a `500` that is not cached. The not-found messages were
  taken from live queries against each registry (CNNIC, HKIRC, TWNIC, .so,
  .sb, TCI, MONIC, auDA, SGNIC, LANIC, JPRS; EURid and KISA were already
  matched explicitly), and the test fixtures now use those real texts
  instead of invented ones.
- IP network responses now carry every CIDR prefix an RDAP response lists
  (`cidrs`); previously only the last one seen was kept, silently dropping
  earlier blocks when a network was announced as more than one prefix.
  `cidr` still holds the last entry, unchanged from before, for existing
  clients.
- ASN lookups now canonicalize away leading zeros (`as013335` and `as13335`
  now share one cache entry, one flight and one upstream call) and use
  `uint32` instead of the machine word `int`, which overflowed on 32-bit
  builds (`GOARCH=386`, `arm/v7`) for ASNs above roughly 2.1 billion.
- `.jp` WHOIS responses no longer put the registrant's name/organization
  (`[Registrant]`/`[Organization]`) into the `registrar` field — JPRS itself
  is the sole registry-registrar and discloses no separate registrar. That
  data now lands in a new `registrant` field instead.
- Domain lookups under a Public Suffix List *private*-section entry (e.g.
  `test.blogspot.com`) now resolve to the object actually registered with
  the real registry (`blogspot.com` under `.com`) instead of querying the
  subdomain itself, which no registry has ever heard of and always 404s.
- A cache hit's `Cache-Control: max-age` now reflects the entry's actual
  remaining TTL instead of always advertising the full `cache.expiration`.
  Previously a response read moments before expiring still told a
  browser/CDN it was good for a full `cache.expiration` more, letting
  effective staleness reach nearly twice the configured value.
- The in-memory cache now also bounds total size, not just entry count: a
  new `cache.memoryMaxBytes` setting (default 256 MiB) evicts LRU past it
  even under `cache.memoryMaxSize`. Large raw/unparsed WHOIS responses (up
  to ~2 MiB each) could otherwise reach the entry-count limit long before
  any actual memory bound applied.
- A value written to the in-memory cache while Redis was down is no longer
  shadowed by Redis's stale pre-outage copy of the same key once Redis
  recovers: those keys are now purged from Redis on recovery instead of
  being left to linger — and win reads — until their original TTL expires.
- A WHOIS TCP connection's read/write deadline now also takes the query's
  own deadline into account, not just a fixed 10s from when the connection
  was established; a request whose deadline was already close by dial time
  could previously wait out the full 10s regardless.
- Upstream concurrency is now actually bounded. `server.rateLimit` only
  counted requests, so a batch request (one slot, up to five concurrent
  upstream queries) could push upstream load to five times the setting, and a
  query whose callers had all disconnected handed its slot over asynchronously,
  leaving a window in which it ran uncounted; repeated disconnects could stack
  such queries past the limit. Each upstream query now holds its own permit
  from `server.upstreamLimit` for as long as it runs, and a query still
  waiting for a permit when its last caller leaves is dropped without ever
  reaching the registry.
- Startup now fails when `WHOIS_AUTH_KEYS` is set to a value that contains
  no key at all (whitespace, stray commas). Such a value used to replace the
  keys from `auth.keys` with an empty list, silently turning authentication
  off. An empty `WHOIS_AUTH_KEYS` is still treated as unset.
- `.so` and `.sb` WHOIS results no longer carry a trailing carriage return in
  `registrar` and `registrarIanaId`, and their `lastUpdateOfRdapDb` is
  normalized to RFC 3339 again instead of keeping the registry's ` <<<`
  marker. Both registries answer with CRLF line endings, which these two
  parsers did not strip.
- Nameservers from WHOIS responses no longer keep a trailing root dot
  (`.ru`/`.su` print `ns1.example.com.`), matching the RDAP path, which
  already stripped it.
- Three more ways a stale pre-outage Redis value could win after recovery
  are closed: a key whose purge failed (for instance on the purge's own
  timeout, which does not mark Redis unhealthy) is now read from memory
  until the purge succeeds, instead of from Redis; a write that Redis skipped
  because its health flipped mid-call is now tracked like any other
  memory-only write; and a successful write to a key still awaiting purge
  (e.g. a `?refresh` right after recovery) is no longer deleted from Redis by
  the purge that follows it.

## [1.3.0] - 2026-08-22

### Added
- MCP tool calls are now recorded in `whois_http_requests_total` and
  `whois_http_request_duration_seconds` under the resource types `mcp` and
  `mcp_batch`, with the status the query itself produced. Previously the
  endpoint was invisible in the request metrics — only the per-key counter saw
  it, and only on instances with authentication enabled.
- [docs/metrics.md](docs/metrics.md) documents every exported metric, its
  labels and their values, with suggested alerts (bootstrap staleness, cache
  backend errors, 5xx rate, concurrency rejections, slow registries) and a few
  ready-made queries such as the effective cache hit ratio.
- Both MCP tools are now annotated read-only, so clients that put a
  confirmation prompt in front of tools that can act may call them directly.
- `tools/list` and `server/discover` now carry a one-hour `ttlMs` cache hint,
  introduced in MCP protocol revision `2026-07-28`: the tool list is identical
  for every caller and only changes when the service is upgraded. The scope is
  `public` on an open instance and `private` once `auth.keys` is set, so no
  shared intermediary serves an authenticated instance's tool list to callers
  that never presented a key.

### Changed
- Refreshed the compiled-in IANA server lists (August 2026): `.jo` gained a
  WHOIS server, and `.uk` and `.zara` were dropped from the WHOIS map because
  IANA no longer lists one for either. Both are unaffected for normal queries,
  which already went through RDAP — the service prefers it — so only `?raw=1`,
  which is WHOIS-only, now answers 404 for them. `.jo` has no RDAP server, so
  it moves the other way: from "no server known" to a WHOIS lookup.

### Fixed
- CORS preflight now allows the `Mcp-Method` and `Mcp-Name` request headers,
  which MCP protocol revision `2026-07-28` requires on every `/mcp` request.
  Browser-based MCP clients were turned away at preflight and never reached the
  endpoint; clients that are not subject to CORS were unaffected.

### Security
- Builds now require Go 1.27.0, up from 1.26.5. `govulncheck` reports five
  standard-library advisories reachable from the 1.26.5 binary, all fixed in
  1.26.6 and carried into 1.27.0: [GO-2026-6089](https://pkg.go.dev/vuln/GO-2026-6089)
  (`net/http` did not apply `ReadHeaderTimeout` to the unencrypted HTTP/2
  check, so a client could hold a connection open past the header deadline),
  [GO-2026-6218](https://pkg.go.dev/vuln/GO-2026-6218) (quadratic `net/url`
  path resolution), [GO-2026-6090](https://pkg.go.dev/vuln/GO-2026-6090)
  (`crypto/tls` accepted unbounded post-handshake messages),
  [GO-2026-5026](https://pkg.go.dev/vuln/GO-2026-5026) (the copy of
  `golang.org/x/net/idna` vendored into `net/http` accepted ASCII-only
  Punycode labels — the standalone module was already patched in x/net
  0.55.0, well before the version this service was building against) and
  [GO-2026-5972](https://pkg.go.dev/vuln/GO-2026-5972) (`encoding/asn1`
  recursion depth). The 1.27.0 toolchain reports no reachable advisories.

## [1.2.0] - 2026-07-26

### Added
- Memory-only mode: leaving `redis.addr` empty now disables Redis outright — no
  client is created, no connection attempts are made, and `/health` reports the
  `memory` backend. Previously an empty address made the client dial the
  implicit `localhost:6379` and fall back on failure. `cache.requireRedis: true`
  combined with an empty `redis.addr` is now rejected at startup as
  contradictory. `WHOIS_REDIS_ADDR` distinguishes unset (keep the config-file
  value) from explicitly empty (disable Redis), so container deployments can
  opt into memory-only mode without mounting a config file.

### Changed
- The compiled-in IANA lists are now regenerated by `tools/genserverlist`, run
  monthly in CI, which opens a pull request whenever they have drifted. Both
  files are strict mirrors of what IANA publishes: an entry IANA no longer
  reports is dropped rather than kept, and nothing is written unless every
  fetch and all ~1400 `whois.iana.org` lookups succeeded, so a network failure
  cannot be mistaken for a registry withdrawing its server. Custom RDAP
  entries that IANA has since published itself are reported, because they
  override live IANA data and would otherwise mask it indefinitely.
- This run's refresh: `.web` gained an RDAP server, `.circle`, `.got` and
  `.jot` moved from Nominet to Identity Digital, and `.safety` was dropped
  from the WHOIS map — IANA lists no server for it, and the one recorded by
  hand answers "TLD is not supported".
- `/openapi.json` now reflects the running instance's authentication mode:
  when `auth.keys` is configured, the anonymous alternative is dropped from
  the document's `security` requirements, so a generated client knows a
  credential is required rather than merely possible. Open instances serve
  the document unchanged; its `Cache-Control` also switches to `private`
  when authentication is enabled, matching the query endpoints.

### Fixed
- A domain whose TLD has neither a WHOIS nor an RDAP server now answers `404`
  (`not-found`) instead of `500`. Having no server for a TLD is an answer about
  the requested resource, not a server-side failure, and reporting it as one
  put ordinary junk requests (`/favicon.ico`) into the 5xx metrics; the
  `?raw` path already answered `404` for the same condition.
- Equivalent spellings of one IP address or prefix now share a single cache
  entry and a single upstream query: addresses and prefixes are canonicalized
  before use (`2001:0db8:0:0:0:0:0:1` → `2001:db8::1`), and a prefix's host
  bits are masked off (`192.0.2.5/24` → `192.0.2.0/24`), which is also the
  network RFC 9082 defines the `ip` query to name.
- `?refresh` queries no longer attach to a regular deduplicated query already
  in flight for the same resource: the caller asked for a forced upstream
  fetch, but could be handed a result it did not force while the response
  still reported `X-Cache: REFRESH`. Concurrent refreshes still share one
  upstream query with each other, and a refresh owns the cache entry while it
  runs: an ordinary query overlapping it no longer writes that entry, so its
  older result — or its not-found marker — cannot land on top of the refreshed
  one and be served for a full TTL.
- A deduplicated upstream query whose waiters all disconnect now holds exactly
  one concurrency slot, no matter how many waiters canceled. Previously every
  canceled waiter transferred its own slot to the same shared flight, so many
  clients querying one slow resource and disconnecting could occupy the entire
  `server.rateLimit` capacity with a single real upstream request.
- Detached upstream queries are now covered by the graceful-shutdown drain, so
  shutdown waits for their upstream fetch and cache writes (within the existing
  bounded drain window) instead of possibly closing the cache and Redis client
  while a background query was still writing to them.

## [1.1.0] - 2026-07-11

### Added
- Prebuilt release binaries for `linux/loong64` (LoongArch, new-world ABI).

### Security
- Builds now require Go 1.26.5, picking up the upstream `crypto/tls` fix for
  [GO-2026-5856](https://pkg.go.dev/vuln/GO-2026-5856), which was reachable from
  this binary.
- Responses carry `Cache-Control: private` (instead of `public`) when API key
  authentication is enabled, so a shared cache such as a CDN in front of an
  authenticated instance cannot serve cached results to clients that never
  presented a key. Open instances keep `public`.
- An invalid `proxy.server` URL now fails startup instead of being silently
  dropped at first use, which sent traffic the operator meant to route through
  the proxy over the direct connection instead. `proxy.suffixes` entries are
  lowercased on load to match the lookup side; an uppercase suffix could never
  match before.

### Fixed
- Redis cache no longer treats a caller's cancelled/expired request context as a
  Redis failure. Previously a single client disconnecting mid-request could flip
  the shared connection to "unhealthy", forcing every other in-flight request onto
  the memory-only fallback until the next 30s health check. Genuine Redis command
  errors are now also logged and counted (`whois_cache_requests_total{result="error"}`).
- Boolean environment overrides (`WHOIS_REDIS_TLS`, `WHOIS_REDIS_TLS_SKIP_VERIFY`,
  `WHOIS_REQUIRE_REDIS`, `WHOIS_BATCH_ENABLED`, `WHOIS_MCP_LOCALHOST_PROTECTION`) no
  longer silently coerce an unrecognized value to `false`. Values are now parsed
  case-insensitively (`true`/`1`/`false`/`0`); anything else keeps the existing
  setting and logs a warning, so a typo like `True`/`yes` can't quietly disable a
  security-relevant flag such as `redis.tls`.
- The `.la` `Registrar IANA ID` field is now parsed correctly. A stray end-of-input
  anchor in the regex meant the field was only ever captured when it happened to be
  the last line of the response, so it was effectively always empty.
- `.hk`, `.tw` and `.mo` responses now have CRLF line endings normalized before
  parsing (as `.au` already did), so the nameserver list is no longer silently
  dropped when the registry uses `\r\n`.
- The `/mcp` endpoint now caps its request body (256 KiB), matching the existing
  limit on `/batch`; previously the MCP transport read the whole request into
  memory without bound.
- Graceful shutdown now stops accepting new requests before waiting for in-flight
  ones. The previous order waited on the in-flight counter while the listener was
  still admitting requests, so under sustained traffic shutdown could hang
  indefinitely; both waits are now bounded.
- A request whose client disconnects (or whose batch item deadline passes) while
  waiting on a deduplicated upstream query now returns immediately instead of
  blocking for the full query timeout. The shared upstream query still runs to
  completion and populates the cache, and keeps a concurrency slot occupied until
  it finishes, so `server.rateLimit` remains a true cap on concurrent upstream
  work.
- `/batch` rejects request bodies with trailing data after the JSON object;
  previously a valid object followed by a second JSON document was accepted with
  the remainder silently ignored.
- The OpenAPI document now declares that every endpoint accepts anonymous, bearer
  or `X-API-Key` access (enforced only when `auth.keys` is configured) — it
  previously defined the security schemes without any security requirement — and
  CIDR queries are described by a dedicated `/ip/{address}/{prefixlen}` entry
  instead of a path parameter containing a slash, which OpenAPI does not allow.
  Runtime routing is unchanged.

### Changed
- The compiled-in IANA baseline lists were regenerated from live IANA data
  (July 2026): every root-zone TLD was re-verified against `whois.iana.org`.
  This picks up registry migrations (Tucows TLDs to `registry.click`,
  Chinese gTLDs consolidated on `zdns.cn`/`rdap.ngtld.cn`, `.link`, `.music`,
  and others), the new `.merck` TLD, and three new RIPE ASN ranges. Instances
  with `bootstrap.interval` enabled already receive the RDAP portion at
  runtime; the WHOIS TLD map and offline fallbacks now match as well.
- The `/mcp` endpoint now runs in stateless mode and answers tool calls with plain
  `application/json` instead of a server-sent-events stream. The endpoint only
  exposes tools, so sessions carried no state; idle stateful sessions were never
  cleaned up and could be created without bound, and the SSE responses conflicted
  with the server's write timeout. MCP clients following the Streamable HTTP
  specification are unaffected.
- When an IANA RDAP bootstrap category fails to refresh, it now keeps serving its
  most recent successful fetch instead of reverting to the compiled-in baseline
  from build time (under consecutive failures that data can be several refresh
  intervals stale; every failed round is logged and counted). A partial refresh (some
  categories fetched, others failed) is logged as a partial update and recorded as
  `whois_bootstrap_refresh_total{result="partial"}` rather than `success`, and
  `whois_bootstrap_last_fetch_timestamp_seconds` is only advanced on a full
  success.

## [1.0.0] - 2026-06-13

First stable release. From this version on, the HTTP API, error format,
configuration file layout and `WHOIS_*` environment variables are covered by
[Semantic Versioning](https://semver.org/) — see "Versioning & Stability" in
the README. There are no API or configuration-format changes since 0.10.0; the
entries below are operational hardening.

### Security
- The service now logs a startup warning when no `auth.keys` are configured,
  noting that the instance accepts requests from anyone who can reach it (and,
  when `mcp.localhostProtection` is off, that `/mcp` has no DNS-rebinding
  protection). An open instance behind a trusted reverse proxy or on a private
  network is unaffected in behavior; only the warning is new.

### Fixed
- IANA RDAP bootstrap fetches are now capped at 2 MiB, matching the limit
  already applied to WHOIS/RDAP upstream reads; an oversized response is
  rejected instead of read without bound.
- Negative values in numeric configuration settings (`server.port`,
  `server.rateLimit`, `cache.expiration`, `cache.memoryMaxSize`,
  `cache.memoryCleanInterval`, `bootstrap.interval`, `batch.maxItems`) are
  now rejected at startup with a clear error naming the offending key,
  instead of crashing later or silently misbehaving
  (`cache.negativeExpiration` keeps its documented negative "disable"
  semantics).
- `WHOIS_PROXY_SUFFIXES` values are now trimmed of surrounding whitespace and
  empty entries are dropped, matching how `WHOIS_AUTH_KEYS` is parsed; a value
  like `"com, net"` now matches the `net` TLD instead of the unmatchable
  `" net"`.

## [0.10.0] - 2026-06-12

### Added
- **Named API keys with per-key rate limits.** `auth.keys` entries now also
  accept an object form `{key, name, rateLimit}` alongside bare strings
  (fully backward compatible). The name labels the caller in request logs
  (`client` field) and in the new
  `whois_client_requests_total{client, status_code}` Prometheus counter;
  `rateLimit` (requests per minute, token bucket with a full minute's burst)
  answers over-budget requests with an RFC 9457 `429` problem and a
  `Retry-After` header.
- **`POST /batch` bulk queries** (and an MCP `whois_batch_lookup` tool):
  up to `batch.maxItems` (default 10) mixed domain/IP/ASN queries per
  request, each answered independently with per-item status, the regular
  response object in `data` on success and a problem object in `error` on
  failure. Disabled by default (`batch.enabled` / `WHOIS_BATCH_ENABLED`);
  best enabled together with authentication. A batch of N queries costs N
  rate-limit tokens, so batching cannot bypass per-key limits.
- **`?refresh=1` forces a fresh upstream query**, bypassing the cache read
  and overwriting the cached entry (response carries `X-Cache: REFRESH`).
  Only honored on instances with authentication enabled; open instances
  answer `403` (`#refresh-requires-auth`).
- **`WHOIS_BOOTSTRAP_INTERVAL`** environment override (previously the only
  option without one) and a complete environment variable reference table in
  the README (both languages), including an env-only `docker run` example.

## [0.9.0] - 2026-06-11

### Added
- **Optional API key authentication.** A non-empty `auth.keys` list in the
  configuration (or `WHOIS_AUTH_KEYS`, comma-separated) protects every
  endpoint except `/health` and `/ready`. Keys are accepted as
  `Authorization: Bearer <key>` or `X-API-Key: <key>` and compared in
  constant time; failures return an RFC 9457 `401` problem response
  (`#unauthorized`). Authentication is disabled by default.
- **`ETag` and `If-None-Match` conditional requests.** Successful (200)
  responses carry a strong `ETag`; revalidating with `If-None-Match` returns
  `304 Not Modified` with no body. `/openapi.json` supports this too.
- **WHOIS parsers for `.eu` and `.kr`.** EURid domains (`.eu`, `.ею`, `.ευ`)
  and KISA domains (`.kr`, `.한국`) now return parsed fields instead of raw
  WHOIS text. (EURid's port-43 service discloses no dates or status by
  policy; registrar, nameservers and DNSSEC state are what exists.)
- **`secureDNS.keyData`** (RFC 9083 §5.3) for registries that publish DNSKEY
  material instead of DS records (e.g. DENIC).
- Weekly dependabot updates for Go modules and GitHub Actions.

### Fixed
- RDAP: `registrarIanaId` is now taken only from public IDs typed
  `IANA Registrar ID` — `.uk` responses previously returned Nominet's
  registry identifier (`"NOMINET"`) as the IANA ID. Registrar entities are
  also found when nested inside other entities.
- RDAP: DNSSEC is no longer reported unsigned when the registry omits the
  `delegationSigned` boolean but publishes `dsData`/`keyData` (DENIC, among
  others); `dsData` is kept in that case too.
- RDAP: trailing dots stripped from nameserver hostnames (DENIC and Nominet
  return FQDNs like `ns1.denic.de.`).

## [0.8.0] - 2026-06-10

### Breaking
- **API response format rewritten to align with RDAP (RFC 9083).** All field
  names are now camelCase and follow RDAP vocabulary. Every successful
  response carries an `objectClassName` discriminator (`domain` /
  `ip network` / `autnum`). Field mapping:

  | Old (domain) | New |
  |---|---|
  | `Domain Name` | `ldhName` (lowercase; `unicodeName` added for IDNs) |
  | `Registrar` | `registrar` |
  | `Registrar IANA ID` | `registrarIanaId` |
  | `Domain Status` | `status` (ICANN EPP reference URLs stripped, deduped) |
  | `Creation Date` | `registrationDate` |
  | `Registry Expiry Date` | `expirationDate` |
  | `Updated Date` | `lastChangedDate` |
  | `Name Server` | `nameservers` (lowercase) |
  | `DNSSEC` + `DNSSEC DS Data` | `secureDNS` object: `{delegationSigned, dsData: [{keyTag, algorithm, digestType, digest}]}` |
  | `Last Update of Database` | `lastUpdateOfRdapDb` |

  | Old (IP network) | New |
  |---|---|
  | `IP Network` | `handle` |
  | `Address Range` | `startAddress` + `endAddress` (split) |
  | `Network Name` | `name` |
  | `CIDR` | `cidr` |
  | `Network Type` | `type` (empty instead of `"Unknown"` filler) |
  | `Country` | `country` |
  | `Status` | `status` |
  | `Creation Date` | `registrationDate` |
  | `Updated Date` | `lastChangedDate` |
  | `Remarks` | `remarks` |

  | Old (ASN) | New |
  |---|---|
  | `AS Number` | `handle` |
  | `Network Name` | `name` |
  | `Status` | `status` |
  | `Creation Date` | `registrationDate` |
  | `Updated Date` | `lastChangedDate` |

- **Dates normalized to RFC 3339 UTC** across all sources (RDAP and the
  built-in ccTLD WHOIS parsers). Registry-local timestamps (.cn/.tw/.mo/.sg
  UTC+8, .jp UTC+9) are converted to UTC. Date-only values stay `YYYY-MM-DD`.
- **Errors are now RFC 9457 Problem Details** (`application/problem+json`)
  with `{type, title, status, detail}`; the `type` URI points to an anchor in
  [docs/errors.md](docs/errors.md). The old `{"error": ...}` shape is gone.
- **Domains whose TLD has no parser now return JSON**
  (`{"objectClassName": "domain", "unparsed": true, "rawText": "..."}`)
  instead of `text/plain`. Only `?raw=1` returns plain text.
- Cache keys moved from `whois:` to `whois:v1:` (the first version of the
  format that will stabilize in 1.0); entries cached by older releases are
  abandoned (no migration needed, they expire naturally).
- **Configuration file restructured.** Keys are grouped by function and use
  camelCase, matching the API field style. Unknown keys and pre-v0.9 keys now
  fail at startup with a migration hint instead of being silently ignored.
  Environment variable names (`WHOIS_*`) are unchanged. Key mapping:

  | Old | New |
  |---|---|
  | `port` | `server.port` |
  | `ratelimit` | `server.rateLimit` |
  | `loglevel` | `log.level` |
  | `cacheexpiration` | `cache.expiration` |
  | `cache.negativecacheexpiration` | `cache.negativeExpiration` |
  | `cache.requireredis` | `cache.requireRedis` |
  | `cache.memorymaxsize` | `cache.memoryMaxSize` |
  | `cache.memorycleaninterval` | `cache.memoryCleanInterval` |
  | `redis.tlsskipverify` | `redis.tlsSkipVerify` |
  | `proxyserver` | `proxy.server` |
  | `proxyusername` | `proxy.username` |
  | `proxypassword` | `proxy.password` |
  | `proxysuffixes` | `proxy.suffixes` |
  | `bootstrapinterval` | `bootstrap.interval` |
  | `mcp.localhostprotection` | `mcp.localhostProtection` |

### Added
- RFC 9082-style typed query paths: `/domain/{name}`, `/ip/{addr}`,
  `/autnum/{asn}` — return 400 when the resource is not of the path's type.
  The auto-detecting root path is unchanged.
- CIDR prefix queries for IP networks, e.g. `/ip/192.0.2.0/24` or
  `/2001:db8::/32` (also via MCP).
- OpenAPI 3.1 description of the service at `/openapi.json`.
- `X-Cache: HIT/MISS` on query responses and
  `Cache-Control: public, max-age=<cache.expiration>` on successful ones.
- CORS: `Access-Control-Allow-Origin: *` on all responses, with preflight
  `OPTIONS` support.
- `cache.expiration` now defaults to 3600 when unset.
- `CHANGELOG.md` (this file) and `SECURITY.md`.
- golangci-lint in CI.

### Changed
- All Go packages moved under `internal/` and renamed to idiomatic Go names
  (`handle_resources`→`handlers`, `server_lists`→`serverlist`,
  `rdap_tools`→`rdap`, `rdap_tools/structs`→`model`, `whois_tools`→`whois`,
  `mcp_server`→`mcp`). No behavior change; the module no longer exposes any
  importable Go API.

## [0.7.0] - 2026-06-10

### Added
- Request trace ID: `X-Request-ID` accepted/generated per request, returned in
  the response and attached to all logs for that request.
- `?raw=1` on domain queries returns the unparsed WHOIS response as
  `text/plain` (cached separately).
- MCP Streamable HTTP endpoint at `/mcp`.
- Negative caching of not-found/denied results
  (`cache.negativecacheexpiration`, default 60s).
- Redis TLS options (`redis.tls`, `redis.tlsskipverify`).
- Per-TLD Prometheus metrics, bootstrap gauges, cache eviction counter.

### Changed
- Error responses no longer leak internal error details; full errors go to
  logs only.
- Concurrent cache misses for the same key now share one upstream request
  (singleflight).
- Upstream WHOIS/RDAP responses capped at 2 MiB; oversized responses are
  rejected instead of truncated.
- In-memory cache is a true LRU with bounded size.
- Fully-IDN domains (e.g. `例子.中国`) accepted; IDN input converted to
  punycode at entry.

### Fixed
- MCP endpoint now respects concurrency limits, request timeout, and graceful
  shutdown like the main handler.
- MCP DNS-rebinding protection made configurable
  (`mcp.localhostprotection`, default off for reverse-proxy deployments).

## [0.6.0] - 2026-04-05

See the [release notes](https://github.com/KincaidYang/whois/releases/tag/v0.6.0).

## Older releases

See the [GitHub releases page](https://github.com/KincaidYang/whois/releases)
for 0.5.x and earlier.

[1.8.0]: https://github.com/KincaidYang/whois/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/KincaidYang/whois/compare/v1.6.2...v1.7.0
[1.6.2]: https://github.com/KincaidYang/whois/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/KincaidYang/whois/compare/v1.6.0...v1.6.1
[1.6.0]: https://github.com/KincaidYang/whois/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/KincaidYang/whois/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/KincaidYang/whois/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/KincaidYang/whois/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/KincaidYang/whois/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/KincaidYang/whois/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/KincaidYang/whois/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/KincaidYang/whois/compare/v0.10.0...v1.0.0
[0.10.0]: https://github.com/KincaidYang/whois/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/KincaidYang/whois/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/KincaidYang/whois/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/KincaidYang/whois/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/KincaidYang/whois/compare/v0.5.4...v0.6.0
