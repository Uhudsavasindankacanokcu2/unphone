# Changelog

## v1.0.0 - 2026-12-26

Initial production release.

- Cross-platform socket collector supporting macOS (`lsof` + `ps` + `LaunchAgents`) and Linux (`/proc/net/{tcp,tcp6,udp,udp6}` + `/proc/<pid>/fd` + systemd user units).
- Curated offline domain classification database (150+ rules) across telemetry, AI APIs, cloud infrastructure, and local traffic with label-boundary-safe suffix matching.
- Zero-dependency RFC 1035 UDP DNS forwarder/sinkhole (`unphone shield`) with `zero` and `nxdomain` modes, bounded TTL cache, and compression-pointer loop protection.
- Reversible blocklist exporter (`unphone rules`) supporting `hosts` (atomic apply + `.unphone.bak`), macOS `pf`, Linux `nftables`, and plain `list` formats.
- Deterministic 0-100 privacy exposure score (`unphone audit --json|--md`) and live terminal monitor (`unphone top`).
- Embedded zero-CDN dark-mode web topology dashboard (`unphone ui`).
