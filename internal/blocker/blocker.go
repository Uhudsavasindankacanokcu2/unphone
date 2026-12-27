package blocker

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	HostsBeginMarker = "# BEGIN UNPHONE"
	HostsEndMarker   = "# END UNPHONE"
)

// Render renders a deterministic blocklist in the requested format:
// hosts, hosts6, pf, nft, dnsmasq, unbound, adguard, sing-box, clash, lsrules, rpz, or list.
func Render(format string, domains []string) (string, error) {
	return RenderWithResolvedIPs(format, domains, nil, nil)
}

// RenderWithResolvedIPs renders a blocklist, populating nftables sets with v4/v6
// elements when resolved IP slices are supplied.
func RenderWithResolvedIPs(format string, domains []string, v4, v6 []string) (string, error) {
	clean := dedupeSort(domains)
	switch strings.ToLower(format) {
	case "hosts":
		var b strings.Builder
		b.WriteString(HostsBeginMarker + "\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "0.0.0.0 %s\n", d)
		}
		b.WriteString(HostsEndMarker + "\n")
		return b.String(), nil

	case "hosts6", "hosts-ipv6":
		var b strings.Builder
		b.WriteString(HostsBeginMarker + "\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "0.0.0.0 %s\n", d)
			fmt.Fprintf(&b, ":: %s\n", d)
		}
		b.WriteString(HostsEndMarker + "\n")
		return b.String(), nil

	case "pf":
		var b strings.Builder
		b.WriteString("# unphone macOS PF anchor rules\n")
		b.WriteString("# load with: sudo pfctl -a com.apple/unphone -f unphone.pf\n")
		b.WriteString("table <unphone_blocked> persist {\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "    %s,\n", d)
		}
		b.WriteString("}\n")
		b.WriteString("block drop out quick to <unphone_blocked>\n")
		return b.String(), nil

	case "nft":
		var b strings.Builder
		b.WriteString("# unphone Linux nftables ruleset\n")
		b.WriteString("# load with: sudo nft -f unphone.nft\n")
		b.WriteString("table inet unphone {\n")
		b.WriteString("    set blocked_v4 {\n")
		b.WriteString("        type ipv4_addr; flags interval;\n")
		if len(v4) > 0 {
			fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(dedupeSort(v4), ", "))
		}
		b.WriteString("    }\n")
		b.WriteString("    set blocked_v6 {\n")
		b.WriteString("        type ipv6_addr; flags interval;\n")
		if len(v6) > 0 {
			fmt.Fprintf(&b, "        elements = { %s }\n", strings.Join(dedupeSort(v6), ", "))
		}
		b.WriteString("    }\n")
		b.WriteString("    chain output {\n")
		b.WriteString("        type filter hook output priority 0; policy accept;\n")
		b.WriteString("        ip daddr @blocked_v4 drop\n")
		b.WriteString("        ip6 daddr @blocked_v6 drop\n")
		b.WriteString("    }\n")
		b.WriteString("}\n")
		if len(v4) == 0 && len(v6) == 0 {
			b.WriteString("# tip: pass --resolve to populate blocked_v4 / blocked_v6 elements via DNS\n")
		}
		return b.String(), nil

	case "dnsmasq":
		var b strings.Builder
		b.WriteString("# unphone dnsmasq blocklist\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "address=/%s/0.0.0.0\n", d)
			fmt.Fprintf(&b, "address=/%s/::\n", d)
		}
		return b.String(), nil

	case "unbound":
		var b strings.Builder
		b.WriteString("# unphone unbound local-zone blocklist\n")
		b.WriteString("server:\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "    local-zone: \"%s.\" always_nxdomain\n", d)
		}
		return b.String(), nil

	case "adguard":
		var b strings.Builder
		b.WriteString("! unphone AdGuard / Pi-hole compatible filter list\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "||%s^\n", d)
		}
		return b.String(), nil

	case "coredns":
		var b strings.Builder
		b.WriteString("# unphone CoreDNS hosts blocklist\n")
		b.WriteString("hosts {\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "    0.0.0.0 %s\n", d)
			fmt.Fprintf(&b, "    :: %s\n", d)
		}
		b.WriteString("    fallthrough\n")
		b.WriteString("}\n")
		return b.String(), nil

	case "sing-box", "singbox":
		payload := struct {
			Version int `json:"version"`
			Rules   []struct {
				DomainSuffix []string `json:"domain_suffix"`
			} `json:"rules"`
		}{
			Version: 1,
			Rules: []struct {
				DomainSuffix []string `json:"domain_suffix"`
			}{
				{DomainSuffix: clean},
			},
		}
		buf, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return "", err
		}
		return string(buf) + "\n", nil

	case "clash", "mihomo":
		var b strings.Builder
		b.WriteString("# unphone Clash / Mihomo domain rule-provider\n")
		b.WriteString("payload:\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "  - '+.%s'\n", d)
		}
		return b.String(), nil

	case "lsrules", "littlesnitch":
		payload := struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Rules       []struct {
				Action        string   `json:"action"`
				Process       string   `json:"process"`
				RemoteDomains []string `json:"remote-domains"`
			} `json:"rules"`
		}{
			Name:        "unphone Telemetry Blocklist",
			Description: "Telemetry and tracker domains exported by unphone",
			Rules: []struct {
				Action        string   `json:"action"`
				Process       string   `json:"process"`
				RemoteDomains []string `json:"remote-domains"`
			}{
				{
					Action:        "deny",
					Process:       "any",
					RemoteDomains: clean,
				},
			},
		}
		buf, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return "", err
		}
		return string(buf) + "\n", nil

	case "rpz":
		var b strings.Builder
		b.WriteString("; unphone Response Policy Zone (BIND 9 / Knot / PowerDNS)\n")
		b.WriteString("$TTL 300\n")
		b.WriteString("@ IN SOA localhost. hostmaster.localhost. (\n")
		b.WriteString("    1       ; serial\n")
		b.WriteString("    3600    ; refresh\n")
		b.WriteString("    600     ; retry\n")
		b.WriteString("    86400   ; expire\n")
		b.WriteString("    300 )   ; minimum\n")
		b.WriteString("@ IN NS localhost.\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "%s CNAME .\n", d)
			fmt.Fprintf(&b, "*.%s CNAME .\n", d)
		}
		return b.String(), nil

	case "list":
		return strings.Join(clean, "\n") + "\n", nil

	default:
		return "", fmt.Errorf("unsupported format %q (expected hosts, hosts6, pf, nft, dnsmasq, unbound, adguard, coredns, sing-box, clash, lsrules, rpz, or list)", format)
	}
}

// ResolveDomains concurrently resolves domains into unique IPv4 and IPv6 lists.
func ResolveDomains(domains []string, timeout time.Duration) (v4, v6 []string) {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	clean := dedupeSort(domains)
	var mu sync.Mutex
	seen4 := make(map[string]bool)
	seen6 := make(map[string]bool)
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	resolver := &net.Resolver{}

	for _, d := range clean {
		wg.Add(1)
		go func(dom string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			addrs, err := resolver.LookupIPAddr(ctx, dom)
			if err != nil {
				return
			}
			mu.Lock()
			for _, a := range addrs {
				if a.IP.IsLoopback() || a.IP.IsUnspecified() || a.IP.IsPrivate() {
					continue
				}
				if ip4 := a.IP.To4(); ip4 != nil {
					s := ip4.String()
					if !seen4[s] {
						seen4[s] = true
						v4 = append(v4, s)
					}
				} else {
					s := a.IP.String()
					if !seen6[s] {
						seen6[s] = true
						v6 = append(v6, s)
					}
				}
			}
			mu.Unlock()
		}(d)
	}
	wg.Wait()
	sort.Strings(v4)
	sort.Strings(v6)
	return v4, v6
}

// MergeHostsSection inserts or replaces the managed UNPHONE block inside hosts content.
func MergeHostsSection(existing, section string) string {
	start := strings.Index(existing, HostsBeginMarker)
	end := strings.Index(existing, HostsEndMarker)
	if start >= 0 && end >= start {
		after := end + len(HostsEndMarker)
		if after < len(existing) && existing[after] == '\n' {
			after++
		}
		return existing[:start] + section + existing[after:]
	}
	if existing != "" && !strings.HasSuffix(existing, "\n") {
		existing += "\n"
	}
	return existing + "\n" + section
}

// RemoveHostsSection cleanly removes the managed UNPHONE block from hosts content.
func RemoveHostsSection(existing string) string {
	start := strings.Index(existing, HostsBeginMarker)
	end := strings.Index(existing, HostsEndMarker)
	if start < 0 || end < start {
		return existing
	}
	after := end + len(HostsEndMarker)
	if after < len(existing) && existing[after] == '\n' {
		after++
	}
	return strings.TrimRight(existing[:start], "\n") + "\n" + existing[after:]
}

// ApplyHostsFile atomically updates path with a backup (.unphone.bak).
func ApplyHostsFile(path, section string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	bak := path + ".unphone.bak"
	if _, err := os.Stat(bak); os.IsNotExist(err) {
		if err := os.WriteFile(bak, raw, 0o644); err != nil {
			return err
		}
	}
	merged := MergeHostsSection(string(raw), section)
	tmp := path + ".unphone.tmp"
	if err := os.WriteFile(tmp, []byte(merged), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// RemoveHostsFile atomically strips the managed UNPHONE block from path.
func RemoveHostsFile(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	cleaned := RemoveHostsSection(string(raw))
	tmp := path + ".unphone.tmp"
	if err := os.WriteFile(tmp, []byte(cleaned), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func dedupeSort(domains []string) []string {
	seen := make(map[string]bool, len(domains))
	out := make([]string, 0, len(domains))
	for _, d := range domains {
		c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
