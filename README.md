# unphone

Live outbound egress monitor, telemetry snitch, and encrypted local DNS sinkhole (UDP/TCP/DoH/DoT) for macOS and Linux. Single zero-dependency Go binary with an embedded topology dashboard.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unphone/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unphone/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unphone)](https://github.com/Uhudsavasindankacanokcu2/unphone/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="unphone audit and encrypted DoH/DoT DNS sinkhole output" width="840">
</p>

## Features

- **Cross-platform socket, listener & provenance audit:** maps active TCP/UDP connections and LAN-exposed listeners back to process names, PPID, binary paths, and (on macOS) cached `codesign` Authority & Team ID on macOS (`lsof`/`ps`/`codesign`) and Linux (`/proc/net/*` + `/proc/<pid>/{fd,stat,exe}`). Audits persistence items (`LaunchAgents`, `LaunchDaemons`, and systemd units) with binary-existence, suspicious-path, and telemetry-keyword checks.
- **Offline telemetry & DoH classifier:** 300+ label-boundary-safe domain suffix rules covering OS, browser, SaaS, developer-tool, ad-network, and smart-TV ACR telemetry plus DNS-over-HTTPS bypass resolvers (`dns.google`, `cloudflare-dns.com`, `dns.quad9.net`, etc.), AI API providers, and cloud infrastructure.
- **Zero-dependency DNS sinkhole with DoH & DoT upstream:** `unphone shield` runs an RFC 1035 UDP/TCP DNS forwarder (`zero` or `nxdomain` mode) forwarding allowed queries over plain UDP/TCP (`TC=1` fallback), **DNS-over-HTTPS (`https://...`, RFC 8484)**, or **DNS-over-TLS (`tls://...`, RFC 7858)** with real-TTL caching, `--allow` overrides, hosts/plain `--blocklist` files, optional JSONL `--log`, and integrated `--ui`.
- **Reversible blocklists for every resolver:** `unphone rules` exports `/etc/hosts` (atomic `--apply-hosts` + `--remove-hosts` rollback with `.unphone.bak`), macOS `pf` anchor rules, **Linux `nftables` with live DNS IP resolution (`--format nft --resolve`)**, `dnsmasq`, `unbound`, `adguard`, or plain lists.
- **Privacy score, baselines & watch:** transparent 0-100 score (`unphone audit`, `--json`, `--md`), baseline drift comparison (`--save-baseline`, `--diff`), and live `unphone watch` alerts.
- **Live TUI & embedded Web UI:** `unphone top` for terminal monitoring, `unphone ui` for a zero-CDN dark-mode SVG topology dashboard (`127.0.0.1:7777`) with live search, DoH filter, listeners, agent risk badges, DNS stats, and one-click Copy `hosts`/`pf`.

## How it compares

| Capability | `unphone` | `Little Snitch` | `LuLu` | `Pi-hole` |
| --- | :---: | :---: | :---: | :---: |
| Single zero-dependency CLI binary | yes | commercial app | macOS app | Docker/stack |
| macOS + Linux socket & persistence audit | yes | macOS only | macOS only | no |
| Built-in DoH/DoT forwarding DNS sinkhole | yes | no | no | via cloudflared/unbound |
| Live `nft --resolve`, `unbound`, `dnsmasq`, `pf`, `hosts` | yes | no | no | no |
| `codesign` Authority / Team ID provenance | yes | yes | yes | no |
| Headless CI/baseline diff (`audit --diff`) | yes | no | no | no |

## Install

**Homebrew:**

```sh
brew install Uhudsavasindankacanokcu2/tap/unphone
```

**Install script (macOS / Linux, verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unphone/main/scripts/install.sh | sh
```

**Go:**

```sh
go install github.com/Uhudsavasindankacanokcu2/unphone/cmd/unphone@latest
```

**Docker (scratch, non-root `65532:65532`):**

```sh
docker build -t unphone .
docker run --rm -p 127.0.0.1:5353:5353/udp unphone
```

## Quick start

```sh
unphone audit
unphone audit --md > report.md
unphone top --category telemetry
unphone ui --listen 127.0.0.1:7777
unphone shield --listen 127.0.0.1:5353 --upstream https://1.1.1.1/dns-query --mode zero
unphone shield --listen 127.0.0.1:5353 --upstream tls://1.1.1.1:853 --ui 127.0.0.1:7777
unphone rules --format nft --resolve > unphone.nft
unphone rules --format unbound > unphone.conf
unphone rules --remove-hosts /etc/hosts
unphone check vortex.data.microsoft.com
unphone test
```

## Benchmarks

Measured with `make bench` on Apple M2 (`darwin/arm64`, Go 1.27.4):

| Benchmark | Time/op | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkClassify` | 81.28 ns | 48 B | 1 |

## License

[MIT](LICENSE)
