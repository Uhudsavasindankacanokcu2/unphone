package collect

import (
	"context"
	"net"
	"runtime"
	"sync"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

// Connection represents one active TCP or UDP socket owned by a local process.
type Connection struct {
	PID        int            `json:"pid"`
	Process    string         `json:"process"`
	BinaryPath string         `json:"binary_path,omitempty"`
	User       string         `json:"user,omitempty"`
	Proto      string         `json:"proto"`
	LocalAddr  string         `json:"local_addr"`
	RemoteIP   string         `json:"remote_ip"`
	RemotePort int            `json:"remote_port"`
	Hostname   string         `json:"hostname,omitempty"`
	State      string         `json:"state,omitempty"`
	Category   intel.Category `json:"category"`
	Vendor     string         `json:"vendor"`
	Severity   string         `json:"severity,omitempty"`
}

// LaunchAgent represents a background persistence item discovered locally.
type LaunchAgent struct {
	Label   string `json:"label"`
	Path    string `json:"path"`
	Program string `json:"program,omitempty"`
	Scope   string `json:"scope"` // user, system
}

// Snapshot collects active outbound connections and persistence items on the current OS.
func Snapshot(resolveDNS bool) ([]Connection, []LaunchAgent, error) {
	var conns []Connection
	var agents []LaunchAgent
	var err error

	switch runtime.GOOS {
	case "darwin":
		conns, err = collectDarwin()
		agents = discoverLaunchAgents()
	case "linux":
		conns, err = collectLinux()
		agents = discoverSystemdUserUnits()
	default:
		return nil, nil, nil
	}
	if err != nil {
		return nil, agents, err
	}

	if resolveDNS {
		enrichDNS(conns)
	}
	for i := range conns {
		target := conns[i].Hostname
		if target == "" {
			target = conns[i].RemoteIP
		}
		info := intel.Classify(target)
		conns[i].Category = info.Category
		conns[i].Vendor = info.Vendor
		conns[i].Severity = info.Severity
	}
	return conns, agents, nil
}

type dnsCacheEntry struct {
	host string
	exp  time.Time
}

var (
	dnsMu    sync.Mutex
	dnsCache = make(map[string]dnsCacheEntry)
)

func enrichDNS(conns []Connection) {
	unique := make(map[string]bool)
	for _, c := range conns {
		if c.RemoteIP == "" || c.Hostname != "" {
			continue
		}
		ip := net.ParseIP(c.RemoteIP)
		if ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
			continue
		}
		unique[c.RemoteIP] = true
	}
	if len(unique) == 0 {
		return
	}

	resolved := make(map[string]string, len(unique))
	var resMu sync.Mutex
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	resolver := &net.Resolver{}

	now := time.Now()
	for ipStr := range unique {
		dnsMu.Lock()
		ent, ok := dnsCache[ipStr]
		dnsMu.Unlock()
		if ok && now.Before(ent.exp) {
			resolved[ipStr] = ent.host
			continue
		}

		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			names, err := resolver.LookupAddr(ctx, ip)
			host := ""
			if err == nil && len(names) > 0 {
				host = trimDot(names[0])
			}
			dnsMu.Lock()
			dnsCache[ip] = dnsCacheEntry{host: host, exp: time.Now().Add(5 * time.Minute)}
			dnsMu.Unlock()
			resMu.Lock()
			resolved[ip] = host
			resMu.Unlock()
		}(ipStr)
	}
	wg.Wait()

	for i := range conns {
		if h := resolved[conns[i].RemoteIP]; h != "" {
			conns[i].Hostname = h
		}
	}
}

func trimDot(s string) string {
	for len(s) > 0 && s[len(s)-1] == '.' {
		s = s[:len(s)-1]
	}
	return s
}

func isExternalIP(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified()
}
