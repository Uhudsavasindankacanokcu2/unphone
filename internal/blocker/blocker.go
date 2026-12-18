package blocker

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	HostsBeginMarker = "# BEGIN UNPHONE"
	HostsEndMarker   = "# END UNPHONE"
)

// Render renders a deterministic blocklist in the requested format:
// hosts, pf, nft, or list.
func Render(format string, domains []string) (string, error) {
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
		b.WriteString("    set blocked_v4 { type ipv4_addr; flags interval; }\n")
		b.WriteString("    chain output {\n")
		b.WriteString("        type filter hook output priority 0; policy accept;\n")
		b.WriteString("        ip daddr @blocked_v4 drop\n")
		b.WriteString("    }\n")
		b.WriteString("}\n")
		b.WriteString("# resolved domains:\n")
		for _, d := range clean {
			fmt.Fprintf(&b, "# %s\n", d)
		}
		return b.String(), nil

	case "list":
		return strings.Join(clean, "\n") + "\n", nil

	default:
		return "", fmt.Errorf("unsupported format %q (expected hosts, pf, nft, or list)", format)
	}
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

// ApplyHostsFile atomically updates path with a backup (.bak).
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
