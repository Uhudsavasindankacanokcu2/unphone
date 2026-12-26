# Contributing

`unphone` uses the Go standard library only (`go 1.22`, zero external dependencies).

## Layout

- `internal/collect/` — macOS (`lsof`/`ps`/`codesign`/`LaunchAgents`) and Linux (`/proc/net/*`, systemd) collectors
- `internal/intel/` — Label-boundary-safe telemetry, DoH, AI API, and cloud domain classifier
- `internal/dns/` — RFC 1035 UDP/TCP sinkhole with DoH (RFC 8484) and DoT (RFC 7858) upstreams
- `internal/blocker/` — `hosts`, `pf`, `nft` (`--resolve`), `dnsmasq`, `unbound`, and `adguard` exporters
- `internal/audit/` — Privacy scoring, baseline JSON snapshots, and diffing
- `internal/ui/` — Embedded zero-CDN web topology dashboard

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go test -fuzz=FuzzParseQuestion -fuzztime=5s ./internal/dns
go build -o unphone ./cmd/unphone && ./unphone test
```

See open `good first issue` / `help wanted` issues for focused tasks.
