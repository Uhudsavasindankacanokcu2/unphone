# Changelog

## [1.2.1] - 2026-12-26

- **Slow-header DoS hardening:** replaces bare `http.ListenAndServe` calls in `unphone ui` and `unphone shield --ui` with `&http.Server{ReadHeaderTimeout: 10 * time.Second}`, caught while dogfooding `unhack code`.

## [1.2.0] - 2026-12-26

- **Encrypted DNS upstreams:** `unphone shield` now supports RFC 8484 DNS-over-HTTPS (`https://...`) and RFC 7858 DNS-over-TLS (`tls://...`) forwarding with offline TLS tests.
- **Live-resolved `nftables` & resolver exports:** adds `unphone rules --format nft --resolve` (populating real `blocked_v4`/`blocked_v6` elements), `dnsmasq`, `unbound`, `adguard`, and `--remove-hosts` rollback CLI flag.
- **Process provenance:** adds `PPID`, binary path, and cached macOS `codesign` Authority / Team ID enrichment on flagged external connections.
- **Fuzzing & CI:** adds DNS parser fuzz tests (`FuzzParseQuestion`, `FuzzDecodeName`, `FuzzSinkholeHandlePacket`) and upgrades workflows to Node 24.

## v1.1.0 - 2026-12-26

- **DoH detection & 300+ rules:** added `doh` classification for major DNS-over-HTTPS resolvers (domains + well-known resolver IPs) and expanded curated telemetry rules covering OpenTelemetry/Grafana/Honeycomb/Splunk/Elastic, Reddit/Snap/Pinterest/Quora pixels, Windows/Edge/Apple Siri/Spotlight, Raycast/Notion/Figma/Linear/Vercel/Cursor/Windsurf, and Vizio/Sony/Hisense/TCL ACR.
- **DNS Shield v1.1:** added RFC 1035 DNS-over-TCP serving + `TC=1` upstream TCP fallback, label-boundary-safe `--allow` overrides, hosts/plain `--blocklist` file loader, real minimum RR TTL caching (`15s..300s`), JSONL `--log`, and unified `--ui <addr>` live dashboard.
- **Listeners, persistence enrichment & drift watch:** inspects LAN-exposed listening sockets (`lsof` `LISTEN` / `/proc/net`), enriches macOS `LaunchAgents`/`LaunchDaemons` and Linux systemd units with `run_at_load`/`keep_alive`/missing-binary/suspicious-path/telemetry flags, and adds `unphone audit --save-baseline/--diff` plus `unphone watch`.
- **Upgraded dashboard:** live search filter, DoH category filter, Listening Sockets panel, Persistence Agents risk badges, live DNS Shield stats panel (`/api/dns`), and one-click Copy `hosts`/`pf` buttons.

## v1.0.0 - 2026-12-26

Initial production release.

- Cross-platform socket collector supporting macOS (`lsof` + `ps` + `LaunchAgents`) and Linux (`/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` + systemd user units).
- Curated offline domain classification database (150+ rules) across telemetry, AI APIs, cloud infrastructure, and local traffic with label-boundary-safe suffix matching.
- Zero-dependency RFC 1035 UDP DNS forwarder/sinkhole (`unphone shield`) with `zero` and `nxdomain` modes, bounded TTL cache, and compression-pointer loop protection.
- Reversible blocklist exporter (`unphone rules`) supporting `hosts` (atomic apply + `.unphone.bak`), macOS `pf`, Linux `nftables`, and plain `list` formats.
- Deterministic 0-100 privacy exposure score (`unphone audit --json|--md`) and live terminal monitor (`unphone top`).
- Embedded zero-CDN dark-mode web topology dashboard (`unphone ui`).
