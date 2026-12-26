package collect

import (
	"context"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

// Connection represents one active TCP or UDP socket owned by a local process.
type Connection struct {
	PID        int            `json:"pid"`
	PPID       int            `json:"ppid,omitempty"`
	Process    string         `json:"process"`
	BinaryPath string         `json:"binary_path,omitempty"`
	SignedBy   string         `json:"signed_by,omitempty"`
	TeamID     string         `json:"team_id,omitempty"`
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

// Listener represents a local TCP/UDP listening socket.
type Listener struct {
	PID        int    `json:"pid"`
	Process    string `json:"process"`
	Proto      string `json:"proto"`
	Addr       string `json:"addr"`
	Port       int    `json:"port"`
	ExposedLAN bool   `json:"exposed_lan"`
}

// LaunchAgent represents a background persistence item discovered locally.
type LaunchAgent struct {
	Label          string `json:"label"`
	Path           string `json:"path"`
	Program        string `json:"program,omitempty"`
	Scope          string `json:"scope"` // user, system, daemon
	RunAtLoad      bool   `json:"run_at_load,omitempty"`
	KeepAlive      bool   `json:"keep_alive,omitempty"`
	BinaryExists   bool   `json:"binary_exists"`
	TelemetryMatch string `json:"telemetry_match,omitempty"`
	SuspiciousPath bool   `json:"suspicious_path,omitempty"`
}

// Snapshot collects active outbound connections and persistence items on the current OS.
func Snapshot(resolveDNS bool) ([]Connection, []LaunchAgent, error) {
	conns, _, agents, err := SnapshotFull(resolveDNS)
	return conns, agents, err
}

// SnapshotFull collects active outbound connections, listening sockets, and persistence items.
func SnapshotFull(resolveDNS bool) ([]Connection, []Listener, []LaunchAgent, error) {
	var conns []Connection
	var listeners []Listener
	var agents []LaunchAgent
	var err error

	switch runtime.GOOS {
	case "darwin":
		conns, listeners, err = collectDarwinFull()
		agents = discoverLaunchAgents()
	case "linux":
		conns, listeners, err = collectLinuxFull()
		agents = discoverSystemdUserUnits()
	default:
		return nil, nil, nil, nil
	}
	if err != nil {
		return nil, listeners, agents, err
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
	enrichProcessProvenance(conns)
	enrichAgents(agents)
	return conns, listeners, agents, nil
}

func enrichAgents(agents []LaunchAgent) {
	telWords := []string{"telemetry", "updater", "analytics", "crash", "metrics", "feedback", "keystone", "adobe", "gcservice"}
	for i := range agents {
		prog := strings.TrimSpace(agents[i].Program)
		if prog != "" {
			if _, err := os.Stat(prog); err == nil {
				agents[i].BinaryExists = true
			}
			lp := strings.ToLower(prog)
			if strings.HasPrefix(lp, "/tmp/") || strings.HasPrefix(lp, "/var/tmp/") || strings.HasPrefix(lp, "/dev/shm/") || strings.Contains(lp, "/downloads/") {
				agents[i].SuspiciousPath = true
			}
		}
		low := strings.ToLower(agents[i].Label + " " + prog)
		for _, kw := range telWords {
			if strings.Contains(low, kw) {
				agents[i].TelemetryMatch = kw
				break
			}
		}
	}
}

func isExposedBind(addr string) bool {
	a := strings.Trim(strings.TrimSpace(addr), "[]")
	switch a {
	case "", "127.0.0.1", "::1", "localhost":
		return false
	case "*", "0.0.0.0", "::":
		return true
	}
	ip := net.ParseIP(a)
	if ip == nil {
		return false
	}
	return !ip.IsLoopback()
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
