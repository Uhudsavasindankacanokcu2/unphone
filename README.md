# unphone

Live outbound egress monitor, telemetry snitch, and local DNS sinkhole for macOS and Linux. Single zero-dependency Go binary with an embedded topology dashboard.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unphone/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unphone/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unphone)](https://github.com/Uhudsavasindankacanokcu2/unphone/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="unphone audit and DNS sinkhole output" width="840">
</p>

## Features

- **Cross-platform socket audit:** maps active TCP/UDP connections back to process names and binary paths on macOS (`lsof`/`ps`) and Linux (`/proc/net/*` + `/proc/<pid>/fd`). Audits persistence items (`LaunchAgents` / systemd user units).
- **Offline telemetry classifier:** 201 label-boundary-safe domain suffix rules (165 telemetry) covering Apple, Microsoft/VS Code, Adobe, Google Analytics/Firebase/Ads, Sentry, Datadog, Amplitude, Mixpanel, Segment, PostHog, NVIDIA, Logitech, Samsung/LG/Roku TVs, Xiaomi, Tuya, ByteDance, Meta, plus AI API providers (`anthropic`, `openai`, `gemini`, `deepseek`, `openrouter`, `xai`, `groq`, `cursor`, `copilot`) and cloud infrastructure.
- **Privacy score & exports:** transparent 0-100 score (`unphone audit`, `--json`, `--md`).
- **Live TUI & embedded Web UI:** `unphone top` for terminal monitoring, `unphone ui` for a zero-CDN dark-mode SVG topology dashboard (`127.0.0.1:7777`).
- **Zero-dependency DNS sinkhole:** `unphone shield` runs an RFC 1035 UDP DNS forwarder (`zero` or `nxdomain` mode) with bounded TTL cache and pointer-loop protection.
- **Reversible blocklists:** `unphone rules` outputs `/etc/hosts` (with atomic apply + `.unphone.bak`), macOS `pf` anchor rules, Linux `nftables` rulesets, or plain domain lists.

## Install

**Install script (macOS / Linux, verifies `SHA256SUMS`):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unphone/main/scripts/install.sh | sh
```

**Homebrew:**

```sh
brew install Uhudsavasindankacanokcu2/unphone/unphone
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
unphone shield --listen 127.0.0.1:5353 --upstream 1.1.1.1:53 --mode zero
unphone rules --format pf > unphone.pf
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
