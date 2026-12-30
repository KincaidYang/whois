# Notes for coding agents

A single Go binary that answers WHOIS/RDAP queries over HTTP and MCP. The
README covers what it does and how it is configured.

## Principles

- Keep it small: one self-contained process, with Redis optional. Prefer
  improving what is there to adding features, dependencies or coordination
  between instances.
- Be considerate to registries: no racing of WHOIS against RDAP, no second
  WHOIS query to the registrar, no WHOIS retry when RDAP fails. The one repeat
  is a WHOIS connection reset before any reply: one other address of the same
  server is asked, once.
- The HTTP API, configuration keys and MCP tool inputs are stable within 1.x
  (see "Versioning & Stability" in `README_EN.md`).
- Return what the registry said. Leave a field out rather than guess it.
- Read the threat model in `SECURITY.md` before reporting or fixing a security
  issue. It lists what is accepted on purpose.

## Conventions

- `internal/serverlist/rdap_servers.go` and `whois_servers.go` are generated
  mirrors of IANA's data; do not edit them. A monthly workflow regenerates them.
  Additions and corrections go in `rdap_servers_custom.go`.
- When a TLD moves to RDAP, comment out its parser in `whoisParsers`. Delete the
  parser once the move has proved stable; git history keeps it.
- A change users can notice needs an entry under `Unreleased` in
  `CHANGELOG.md`, and the same edit in `README.md` and `README_EN.md` if it
  touches either.
- An API change also needs `internal/handlers/openapi.json` updated, and a new
  error type or metric `docs/errors.md` or `docs/metrics.md`.

## Checks

```bash
gofmt -l .
go vet ./...
golangci-lint run
go test -race ./...
```

The tests in the root package share one in-process cache, so `-count=2` fails
there. To look for flaky tests, run `go test -count=1` several times.
