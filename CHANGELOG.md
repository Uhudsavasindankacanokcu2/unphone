# Changelog

## 1.5.0 - 2026-12-26

- Added Response Policy Zone (`--format rpz`) BIND 9 / Knot Resolver / PowerDNS Recursor zone exporter (`$TTL 300`, SOA/NS header, apex + wildcard `CNAME .` rules) to `unphone rules`.
- Added dual-stack IPv4+IPv6 hosts export (`--format hosts6` / `--format hosts --ipv6`).
- Added explicit `permissions: contents: read` in `.github/workflows/ci.yml`.

## 1.4.0 - 2026-12-26

- Added first-party DNS CNAME-cloaking unmasking in `unphone shield` (`dns.InspectAnswerCNAMEs`): upstream UDP/TCP/DoH/DoT answers whose CNAME chains resolve into blocked telemetry domains are sinkholed, recorded with `cname-cloak:<rule>` and `cname_blocked` stats, and never cached unless the queried domain is explicitly allowlisted.
- Added Little Snitch `.lsrules` Rule Group JSON exporter (`unphone rules --format lsrules`).

## 1.3.0 - 2026-12-26

- Added `sing-box` (v1.8+ headless rule-set JSON) and `clash` (Clash/Mihomo domain rule-provider YAML) formats to `unphone rules`.
- Added `unphone doctor [--json]` reporting active system DNS servers (`/etc/resolv.conf` and `scutil --dns`), `/etc/hosts` managed block status and rule count, active DoH sockets, and local `127.0.0.1:5353` / `:7777` listeners.
- Added `workflow_dispatch` trigger in CI.

## 1.2.1 - 2026-12-26

- Replaced bare `http.ListenAndServe` in `unphone ui` and `unphone shield --ui` with `&http.Server{ReadHeaderTimeout: 10 * time.Second}` (caught via `unhack code`).

## 1.2.0 - 2026-12-26

- Added RFC 8484 DNS-over-HTTPS (`https://...`) and RFC 7858 DNS-over-TLS (`tls://...`) upstreams to `unphone shield`.
- Added `unphone rules --format nft --resolve`, `dnsmasq`, `unbound`, `adguard`, and `--remove-hosts` rollback flag.
- Added `PPID`, binary path, and cached macOS `codesign` Authority / Team ID provenance on flagged connections.
- Added DNS parser fuzz tests (`FuzzParseQuestion`, `FuzzDecodeName`, `FuzzSinkholeHandlePacket`).

## 1.1.0 - 2026-12-26

- Added DoH resolver classification (domains + IPs) and expanded offline rules to 300+.
- Added RFC 1035 DNS-over-TCP serving, `TC=1` upstream fallback, `--allow` overrides, `--blocklist` files, real TTL caching, JSONL `--log`, and `--ui`.
- Added listening socket auditing, persistence agent enrichment, `audit --save-baseline/--diff`, and `unphone watch`.

## 1.0.0 - 2026-12-26

Initial release: macOS (`lsof`/`ps`/`LaunchAgents`) and Linux (`/proc/net/*`/systemd) socket audit, offline domain classifier, RFC 1035 UDP DNS sinkhole, `hosts`/`pf`/`nft`/`list` exporters, `unphone top`, and embedded dark-mode SVG topology UI.
