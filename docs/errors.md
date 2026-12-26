# Error Types

Error responses follow [RFC 9457 (Problem Details for HTTP APIs)](https://www.rfc-editor.org/rfc/rfc9457)
and are served with `Content-Type: application/problem+json`:

```json
{
  "type": "https://github.com/KincaidYang/whois/blob/main/docs/errors.md#not-found",
  "title": "Resource not found",
  "status": 404
}
```

`type` and `title` are stable identifiers you can switch on; `detail`, when
present, is human-readable context that may change between releases.

## not-found

**Status: 404.** The domain, IP network, or ASN is not registered, or the
registry returned no data for it. Not-found results are negatively cached for
a short time (`cache.negativeExpiration`, default 60s).

The same status is returned when the query is well-formed but this service
knows no WHOIS or RDAP server for its TLD — the TLD is not in the root zone,
or its registry publishes neither service — or for the IP address or AS
number: loopback, private, reserved and unallocated space (`127.0.0.1`,
`10.0.0.0/8`, `AS64512`, …) belongs to no registry.

## query-denied

**Status: 403.** The upstream registry refused to answer the query (some
registries deny queries from data centers or rate-limit by source). Denied
results are negatively cached like not-found.

## bad-request

**Status: 400.** The input is not a valid domain, IP address, or ASN — or a
query parameter combination is unsupported (e.g. `?raw=1` on an IP/ASN query,
which has no raw WHOIS form). A `POST /batch` body that is malformed, empty or
over `batch.maxItems` gets the same answer, and so does a JSON-RPC batch on
`/mcp`.

A method the endpoint does not support is answered with this type too, but with
**status 405**, the title "Method not allowed" and an `Allow` header.

## unauthorized

**Status: 401.** The server has API key authentication enabled (`auth.keys` in
config) and the request carried no valid key. Send a configured key as
`Authorization: Bearer <key>` or `X-API-Key: <key>`. Only `/health` and
`/ready` are exempt from authentication.

## refresh-requires-auth

**Status: 403.** The `?refresh` parameter (force a fresh upstream query,
bypassing the cache) was used on an instance that does not have API key
authentication enabled. Refresh is only honored on authenticated instances,
because on an open instance it would let anyone bypass the cache and hammer
upstream registries.

## batch-disabled

**Status: 403.** The `POST /batch` endpoint (or the MCP batch tool) was used
on an instance that has not enabled batch queries. The operator can turn them
on with `batch.enabled` in the configuration. A JSON-RPC batch on `/mcp` with
more than one `tools/call` gets the same answer.

## rate-limited

**Status: 429.** One of three limits was reached: the server's
concurrent-request limit (`server.rateLimit` in config), the budget of
concurrent upstream queries (`server.upstreamLimit`; the request waited for a
free slot until its own deadline), or the API key's per-key rate limit
(`rateLimit` on the key's `auth.keys` entry, requests per minute). A single
query that reaches the concurrent-request limit is still answered if the
result is cached, unless as many others are being answered that way already;
one that needs the registry is rejected. Per-key
rejections carry a `Retry-After` response header with the number of seconds
until the next request is allowed; the two concurrency rejections do not, and
a short delay before retrying is enough. A batch larger than the key's whole
per-minute budget has no `Retry-After` either: it has to be made smaller.

## upstream-rate-limited

**Status: 503.** The upstream registry answered the RDAP query with HTTP 429, or
a `.cn`, `.中国` or `.中國` WHOIS query with "Queried interval is too short.":
it is rate limiting queries from this instance's address. The response
carries the registry's `Retry-After` (in seconds, capped at one hour) when it
sent one. The result is not cached, so a later request queries the registry
again. Operators who see this often should lower the query volume towards
that registry or lengthen `cache.expiration`.

## query-failed

**Status: 500.** The upstream WHOIS/RDAP query failed (network error, upstream
timeout, malformed upstream response). Transient — retrying later usually
succeeds. Details are logged server-side with the request's `X-Request-ID`.

## internal-error

**Status: 500.** An unexpected server-side error (cache backend failure and
similar). Details are logged server-side with the request's `X-Request-ID`.

In a batch, an item still waiting when the request's deadline passed also
reports this type, and its `detail` says so; retry that query separately.
