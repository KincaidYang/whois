# MCP Integration

The service exposes a [Model Context Protocol](https://modelcontextprotocol.io)
endpoint at `/mcp` (Streamable HTTP transport, stateless, plain JSON
responses), so AI assistants can run WHOIS/RDAP lookups as a tool — no
separate MCP server process is needed; every deployment of this service is
already one.

```text
https://your-instance/mcp
```

You can try it against the public demo instance: `https://whois.ddnsip.cn/mcp`.

## Tools

### `whois_lookup`

```json
{ "query": "example.com" }
```

`query` accepts a domain name (IDN/Unicode names work), an IPv4/v6 address or
CIDR prefix, or an ASN (`AS13335`). The result is the same RDAP-style JSON the
REST API returns.

### `whois_batch_lookup`

```json
{ "queries": ["example.com", "8.8.8.8", "AS15169"] }
```

The MCP face of `POST /batch`: disabled unless the operator sets
`batch.enabled: true`, capped at `batch.maxItems` queries per call, and
charged against per-key rate limits at one request per query.

Clients on protocol 2025-03-26 (also assumed when a request carries no
`MCP-Protocol-Version` header) may still send JSON-RPC batches, under the same
rules: at most `batch.maxItems` messages and queries, and more than one
`tools/call` only with `batch.enabled: true`. Each `tools/call` is charged as
one request, the same as sending the calls one by one.

## Client setup

### Claude Code

```bash
claude mcp add --transport http whois https://whois.ddnsip.cn/mcp
```

### Claude Desktop / claude.ai

Settings → Connectors → **Add custom connector**, then enter the `/mcp` URL.

### Cursor

`.cursor/mcp.json` (project) or `~/.cursor/mcp.json` (global):

```json
{
  "mcpServers": {
    "whois": {
      "url": "https://whois.ddnsip.cn/mcp"
    }
  }
}
```

### Other clients

Any client that speaks MCP over Streamable HTTP works the same way: point it
at the `/mcp` URL. There is no SSE requirement — tool calls are answered with
plain `application/json`.

## Authentication

When the instance has API key authentication enabled (`auth.keys` in the
config), `/mcp` requires a key like every other endpoint. Send it as an HTTP
header — either `Authorization: Bearer <key>` or `X-API-Key: <key>`:

```bash
claude mcp add --transport http whois https://your-instance/mcp \
  --header "X-API-Key: your-secret-key"
```

```json
{
  "mcpServers": {
    "whois": {
      "url": "https://your-instance/mcp",
      "headers": { "X-API-Key": "your-secret-key" }
    }
  }
}
```

## Example

> **User:** When does example.com expire, and is DNSSEC enabled?
>
> **Assistant:** *calls `whois_lookup` with `{"query": "example.com"}`* —
> example.com expires on 2026-08-13, and DNSSEC is enabled
> (`secureDNS.delegationSigned: true`).

## Notes for operators

- `mcp.localhostProtection` enables DNS-rebinding protection: a request that
  reaches `/mcp` over a loopback connection (`127.0.0.1` or `::1`) with a
  `Host` header other than localhost is rejected. This stops a web page in a
  browser on the same machine from reaching the server through a rebound DNS
  name. It does **not** restrict who can reach `/mcp` over the network:
  requests arriving on any other interface are not checked, and the server
  listens on all interfaces. To keep `/mcp` to one machine, publish the port
  on loopback only (e.g. `docker run -p 127.0.0.1:8043:8043`) or firewall it;
  to admit only known callers, set `auth.keys`. Keep it `false` behind a
  reverse proxy on the same machine, whose requests arrive over loopback with
  the public hostname and would be rejected.
- MCP calls share the same concurrency limiter, request timeout, cache and
  rate-limit accounting as plain HTTP queries. When every concurrency slot is
  taken, `whois_lookup` still answers from the cache.
- Both tools are annotated read-only, so clients that gate acting tools behind
  a confirmation prompt can call them straight away.
- `tools/list` and `server/discover` carry a one-hour `ttlMs` cache hint: the
  tool list is the same for every caller and only changes when the service
  itself is upgraded. The scope is `public` on an open instance and `private`
  once `auth.keys` is set, so no shared intermediary serves an authenticated
  instance's tool list to callers that never presented a key.
