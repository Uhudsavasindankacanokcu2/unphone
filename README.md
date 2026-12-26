<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="unphone" src="assets/logo-light.svg" width="460">
</picture>

Outbound socket monitor, telemetry classifier, and local DNS sinkhole supporting RFC 8484 DoH and RFC 7858 DoT upstreams on macOS and Linux. Single Go stdlib binary with a zero-CDN topology dashboard.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unphone/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unphone/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unphone?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unphone/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/unphone/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unphone/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Security advisories](https://github.com/Uhudsavasindankacanokcu2/unphone/security/advisories/new) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

<p align="center">
  <img src="assets/terminal.svg" alt="Verbatim unphone test, doctor, and sing-box export output" width="880">
</p>

## What it does

- **Socket, listener & persistence audit (`audit`, `watch`, `top`):** reads active TCP/UDP sockets and LAN-exposed listeners on macOS (`lsof`, `ps`, cached `codesign` Authority/Team ID) and Linux (`/proc/net/*`, `/proc/<pid>/{fd,stat,exe}`), plus `LaunchAgents`/`LaunchDaemons` and systemd units with binary-existence and suspicious-path checks.
- **Offline classifier (`check`):** 307 label-boundary-safe domain rules (255 telemetry) covering OS, browser, SaaS, dev-tool, ad-network, and smart-TV ACR endpoints plus DNS-over-HTTPS bypass resolvers. Measured `BenchmarkClassify`: 81.28 ns/op (1 alloc) on Apple M2.
- **Encrypted local DNS sinkhole (`shield`):** RFC 1035 UDP/TCP forwarder (`zero` or `nxdomain` mode) with `--upstream https://...` (DoH) or `--upstream tls://...` (DoT), first-party CNAME-cloaking unmasking on upstream answers, real minimum-TTL caching, `--allow` overrides, hosts/plain `--blocklist` files, optional JSONL `--log`, and integrated `--ui`.
- **Reversible exporters (`rules`):** outputs `/etc/hosts` (`--ipv6` / `hosts6`, atomic `--apply-hosts` / `--remove-hosts` with `.unphone.bak`), macOS `pf`, Linux `nftables` (`--resolve` populates `blocked_v4`/`blocked_v6`), `dnsmasq`, `unbound`, BIND/Knot/PowerDNS `rpz`, `adguard`, `sing-box` JSON rule-sets, `clash` / Mihomo YAML rule-providers, Little Snitch `.lsrules` JSON rule groups, and plain domain lists.
- **Local posture check (`doctor`):** reports system DNS servers (`/etc/resolv.conf` and `scutil --dns` on macOS), whether an `# BEGIN UNPHONE` block is installed in `/etc/hosts`, active DoH socket count, and whether `:5353` / `:7777` are listening.

<p align="center">
  <img src="assets/console.svg" alt="unphone embedded dashboard and reversible resolver pipeline" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/unphone
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unphone/main/scripts/install.sh | sh
```

```sh
go install github.com/Uhudsavasindankacanokcu2/unphone/cmd/unphone@latest
```

## Commands

```sh
unphone audit
unphone audit --save-baseline baseline.json
unphone audit --diff baseline.json
unphone doctor
unphone top --category telemetry
unphone ui --listen 127.0.0.1:7777
unphone shield --listen 127.0.0.1:5353 --upstream https://1.1.1.1/dns-query --ui 127.0.0.1:7777
unphone shield --listen 127.0.0.1:5353 --upstream tls://1.1.1.1:853
unphone rules --format nft --resolve > unphone.nft
unphone rules --format sing-box > unphone.json
unphone rules --format clash > unphone.yaml
unphone rules --format lsrules > unphone.lsrules
unphone rules --format rpz > rpz.unphone.zone
unphone rules --remove-hosts /etc/hosts
unphone check vortex.data.microsoft.com
unphone test
```

## Where unphone fits

GUI firewalls like `Little Snitch` and `LuLu` provide interactive per-packet prompting on macOS, and `Pi-hole` shines as a dedicated LAN resolver stack. `unphone` does not install a kernel extension or replace a full packet filter; it is a single headless binary for auditing outbound telemetry on macOS/Linux hosts, testing baseline drift, running a lightweight DoH/DoT sinkhole on loopback, and exporting clean rulesets for whichever resolver you already run.

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
