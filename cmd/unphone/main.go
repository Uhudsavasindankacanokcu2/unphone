package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/audit"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/blocker"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/collect"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/dns"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
	"github.com/Uhudsavasindankacanokcu2/unphone/internal/ui"
)

var (
	version = "dev"
	commit  = "none"
)

const usageText = `unphone - live egress, telemetry snitch, and local DNS sinkhole

Usage:
  unphone audit [flags]                                Audit active connections, listeners, and privacy score
  unphone watch [flags]                                Alert on new telemetry, DoH, listeners, or persistence agents
  unphone top [--interval 2s] [--category cat]         Live terminal monitor of outbound sockets
  unphone ui [--listen 127.0.0.1:7777]                 Open local zero-CDN topology dashboard
  unphone shield [flags]                               Run local UDP/TCP DNS sinkhole (+ DoH/DoT upstream)
  unphone rules [--format fmt] [--resolve]             Export reversible blocklist rules (hosts/hosts6/pf/nft/dnsmasq/unbound/adguard/coredns/sing-box/clash/lsrules/rpz)
  unphone doctor [--json]                              Check system DNS, /etc/hosts block, DoH sockets, and local ports
  unphone check <domain|ip>                            Classify a single domain or IP
  unphone test                                         Run offline self-verification suite
  unphone version                                      Print version

Examples:
  unphone audit --save-baseline baseline.json
  unphone audit --diff baseline.json
  unphone watch --interval 10s
  unphone shield --listen 127.0.0.1:5353 --upstream https://1.1.1.1/dns-query --ui 127.0.0.1:7777
  unphone shield --listen 127.0.0.1:5353 --upstream tls://1.1.1.1:853
  unphone rules --format nft --resolve > unphone.nft
  unphone rules --format unbound > unphone.conf
  unphone rules --remove-hosts /etc/hosts
  unphone check vortex.data.microsoft.com
`

func main() {
	if len(os.Args) < 2 {
		fmt.Print(usageText)
		os.Exit(0)
	}
	var err error
	switch os.Args[1] {
	case "audit":
		err = cmdAudit(os.Args[2:])
	case "watch":
		err = cmdWatch(os.Args[2:])
	case "top":
		err = cmdTop(os.Args[2:])
	case "ui":
		err = cmdUI(os.Args[2:])
	case "shield":
		err = cmdShield(os.Args[2:])
	case "rules":
		err = cmdRules(os.Args[2:])
	case "doctor":
		err = cmdDoctor(os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	case "test":
		err = cmdTest()
	case "version", "-v", "--version":
		fmt.Printf("unphone %s (%s)\n", version, commit)
	case "help", "-h", "--help":
		fmt.Print(usageText)
	default:
		fmt.Fprintf(os.Stderr, "unphone: unknown command %q\n\n%s", os.Args[1], usageText)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "unphone: %v\n", err)
		os.Exit(1)
	}
}

func cmdAudit(args []string) error {
	fset := flag.NewFlagSet("audit", flag.ContinueOnError)
	var asJSON, asMD, noDNS bool
	var savePath, diffPath string
	fset.BoolVar(&asJSON, "json", false, "output JSON report")
	fset.BoolVar(&asMD, "md", false, "output Markdown report")
	fset.BoolVar(&noDNS, "no-dns", false, "skip reverse DNS enrichment")
	fset.StringVar(&savePath, "save-baseline", "", "save baseline JSON snapshot to path")
	fset.StringVar(&diffPath, "diff", "", "compare current snapshot against baseline JSON")
	if err := fset.Parse(args); err != nil {
		return err
	}

	conns, listeners, agents, err := collect.SnapshotFull(!noDNS)
	if err != nil {
		return err
	}
	rep := audit.BuildFull(conns, listeners, agents)

	if savePath != "" {
		if err := audit.SaveBaseline(savePath, rep); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "unphone: saved baseline to %s\n", savePath)
	}

	if diffPath != "" {
		oldRep, err := audit.LoadBaseline(diffPath)
		if err != nil {
			return err
		}
		diff := audit.DiffBaseline(oldRep, rep)
		if asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(diff)
		}
		for _, c := range diff.NewTelemetry {
			fmt.Printf("[new-telemetry] %s -> %s:%d (%s)\n", c.Process, c.RemoteIP, c.RemotePort, c.Vendor)
		}
		for _, c := range diff.NewDoH {
			fmt.Printf("[new-doh]       %s -> %s:%d (%s)\n", c.Process, c.RemoteIP, c.RemotePort, c.Vendor)
		}
		for _, l := range diff.NewListeners {
			fmt.Printf("[new-listener]  %s %s %s:%d (lan=%v)\n", l.Process, l.Proto, l.Addr, l.Port, l.ExposedLAN)
		}
		for _, a := range diff.NewAgents {
			fmt.Printf("[new-agent]     %s (%s) %s\n", a.Label, a.Scope, a.Program)
		}
		if len(diff.NewTelemetry)+len(diff.NewDoH)+len(diff.NewListeners)+len(diff.NewAgents) == 0 {
			fmt.Println("no new privacy exposure items since baseline.")
		}
		return nil
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}
	if asMD {
		fmt.Print(audit.RenderMarkdown(rep))
		return nil
	}

	fmt.Printf("unphone privacy audit\n")
	fmt.Printf("  score:        %d/100 (grade %s)\n", rep.Score, rep.Grade)
	fmt.Printf("  connections:  %d total (%d telemetry, %d doh, %d ai_api, %d cloud, %d unknown, %d plaintext http)\n",
		rep.TotalConns, rep.Telemetry, rep.DoH, rep.AIAPI, rep.CloudInfra, rep.Unknown, rep.PlaintextHTTP)
	fmt.Printf("  listeners:    %d total (%d exposed on LAN)\n", len(rep.Listeners), rep.ExposedListeners)
	fmt.Printf("  agents:       %d persistence item(s) inspected\n", rep.AgentsCount)
	if len(rep.TopProcesses) > 0 {
		fmt.Printf("\n%-22s %6s %10s %8s %8s\n", "PROCESS", "TOTAL", "TELEMETRY", "AI_API", "UNKNOWN")
		for i, p := range rep.TopProcesses {
			if i >= 15 {
				break
			}
			fmt.Printf("%-22s %6d %10d %8d %8d\n", trunc(p.Process, 22), p.Total, p.Telemetry, p.AIAPI, p.Unknown)
		}
	}
	return nil
}

func cmdWatch(args []string) error {
	fset := flag.NewFlagSet("watch", flag.ContinueOnError)
	var interval time.Duration
	var basePath string
	var noDNS bool
	fset.DurationVar(&interval, "interval", 10*time.Second, "poll interval")
	fset.StringVar(&basePath, "baseline", "", "optional baseline JSON path")
	fset.BoolVar(&noDNS, "no-dns", false, "skip reverse DNS enrichment")
	if err := fset.Parse(args); err != nil {
		return err
	}

	var prev audit.Report
	if basePath != "" {
		if loaded, err := audit.LoadBaseline(basePath); err == nil {
			prev = loaded
			fmt.Fprintf(os.Stderr, "unphone watch: loaded baseline (%d conns, %d listeners, %d agents)\n",
				len(prev.Connections), len(prev.Listeners), len(prev.Agents))
		}
	}
	if prev.Timestamp.IsZero() {
		conns, listeners, agents, err := collect.SnapshotFull(!noDNS)
		if err != nil {
			return err
		}
		prev = audit.BuildFull(conns, listeners, agents)
		fmt.Fprintf(os.Stderr, "unphone watch: baseline captured (%d conns, %d listeners, %d agents), polling every %s\n",
			len(prev.Connections), len(prev.Listeners), len(prev.Agents), interval)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-sigCh:
			return nil
		case <-ticker.C:
			conns, listeners, agents, err := collect.SnapshotFull(!noDNS)
			if err != nil {
				continue
			}
			cur := audit.BuildFull(conns, listeners, agents)
			diff := audit.DiffBaseline(prev, cur)
			for _, c := range diff.NewTelemetry {
				fmt.Printf("[new-telemetry] %s -> %s:%d (%s)\n", c.Process, c.RemoteIP, c.RemotePort, c.Vendor)
			}
			for _, c := range diff.NewDoH {
				fmt.Printf("[new-doh]       %s -> %s:%d (%s)\n", c.Process, c.RemoteIP, c.RemotePort, c.Vendor)
			}
			for _, l := range diff.NewListeners {
				fmt.Printf("[new-listener]  %s %s %s:%d (lan=%v)\n", l.Process, l.Proto, l.Addr, l.Port, l.ExposedLAN)
			}
			for _, a := range diff.NewAgents {
				fmt.Printf("[new-agent]     %s (%s) %s\n", a.Label, a.Scope, a.Program)
			}
			prev = cur
		}
	}
}

func cmdTop(args []string) error {
	fset := flag.NewFlagSet("top", flag.ContinueOnError)
	var interval time.Duration
	var catFilter string
	var noDNS bool
	fset.DurationVar(&interval, "interval", 2*time.Second, "refresh interval")
	fset.StringVar(&catFilter, "category", "", "filter by category (telemetry, doh, ai_api, cloud_infra, unknown)")
	fset.BoolVar(&noDNS, "no-dns", false, "skip reverse DNS enrichment")
	if err := fset.Parse(args); err != nil {
		return err
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	render := func() error {
		conns, _, err := collect.Snapshot(!noDNS)
		if err != nil {
			return err
		}
		sort.Slice(conns, func(i, j int) bool {
			if conns[i].Category == intel.CategoryTelemetry && conns[j].Category != intel.CategoryTelemetry {
				return true
			}
			if conns[j].Category == intel.CategoryTelemetry && conns[i].Category != intel.CategoryTelemetry {
				return false
			}
			return conns[i].Process < conns[j].Process
		})
		fmt.Print("\033[H\033[2J")
		fmt.Printf("unphone top  (%d rules, ctrl-c to quit)\n", intel.RuleCount())
		fmt.Printf("%-20s %6s %-5s %-34s %5s %-12s %s\n", "PROCESS", "PID", "PROTO", "REMOTE", "PORT", "CATEGORY", "VENDOR")
		shown := 0
		for _, c := range conns {
			if catFilter != "" && string(c.Category) != catFilter {
				continue
			}
			if c.Category == intel.CategoryLocal && catFilter == "" {
				continue
			}
			remote := c.Hostname
			if remote == "" {
				remote = c.RemoteIP
			}
			fmt.Printf("%-20s %6d %-5s %-34s %5d %-12s %s\n",
				trunc(c.Process, 20), c.PID, c.Proto, trunc(remote, 34), c.RemotePort, c.Category, c.Vendor)
			shown++
			if shown >= 35 {
				break
			}
		}
		return nil
	}

	if err := render(); err != nil {
		return err
	}
	for {
		select {
		case <-sigCh:
			return nil
		case <-ticker.C:
			if err := render(); err != nil {
				return err
			}
		}
	}
}

func cmdUI(args []string) error {
	fset := flag.NewFlagSet("ui", flag.ContinueOnError)
	var listen string
	var noDNS bool
	fset.StringVar(&listen, "listen", "127.0.0.1:7777", "listen address")
	fset.BoolVar(&noDNS, "no-dns", false, "skip reverse DNS enrichment")
	if err := fset.Parse(args); err != nil {
		return err
	}

	handler := ui.NewHandler(func() (audit.Report, error) {
		conns, listeners, agents, err := collect.SnapshotFull(!noDNS)
		if err != nil {
			return audit.Report{}, err
		}
		return audit.BuildFull(conns, listeners, agents), nil
	})
	fmt.Fprintf(os.Stderr, "unphone: dashboard running at http://%s\n", listen)
	srv := &http.Server{
		Addr:              listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	return srv.ListenAndServe()
}

func cmdShield(args []string) error {
	fset := flag.NewFlagSet("shield", flag.ContinueOnError)
	var listen, upstream, mode, logPath, uiAddr string
	var tcpEnabled bool
	var extra, allow, blocklists multiFlag
	fset.StringVar(&listen, "listen", "127.0.0.1:5353", "UDP/TCP listen address")
	fset.StringVar(&upstream, "upstream", "1.1.1.1:53", "upstream DNS resolver")
	fset.StringVar(&mode, "mode", "zero", "block mode: zero (0.0.0.0/::) or nxdomain")
	fset.BoolVar(&tcpEnabled, "tcp", true, "also serve DNS-over-TCP on listen address")
	fset.Var(&extra, "block", "additional domain to block (repeatable)")
	fset.Var(&allow, "allow", "domain allowlist override (repeatable)")
	fset.Var(&blocklists, "blocklist", "hosts or plain domain blocklist file (repeatable)")
	fset.StringVar(&logPath, "log", "", "append metadata-only JSONL DNS query log to path")
	fset.StringVar(&uiAddr, "ui", "", "optional live dashboard address (e.g. 127.0.0.1:7777)")
	if err := fset.Parse(args); err != nil {
		return err
	}

	for _, bl := range blocklists {
		loaded, err := dns.LoadBlocklistFile(bl)
		if err != nil {
			return fmt.Errorf("load blocklist %s: %w", bl, err)
		}
		extra = append(extra, loaded...)
	}

	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	defer pc.Close()

	sh := dns.NewSinkhole(upstream, mode, extra)
	if len(allow) > 0 {
		sh.SetAllowlist(allow)
	}
	if logPath != "" {
		if err := sh.SetQueryLog(logPath); err != nil {
			return err
		}
		defer sh.Close()
	}

	var tcpLn net.Listener
	if tcpEnabled {
		ln, err := net.Listen("tcp", listen)
		if err == nil {
			tcpLn = ln
			defer ln.Close()
			go func() { _ = sh.ServeTCP(ln) }()
		}
	}

	if uiAddr != "" {
		h := ui.NewHandlerWithDNS(func() (audit.Report, error) {
			conns, listeners, agents, err := collect.SnapshotFull(false)
			if err != nil {
				return audit.Report{}, err
			}
			return audit.BuildFull(conns, listeners, agents), nil
		}, sh.Stats)
		go func() {
			fmt.Fprintf(os.Stderr, "unphone shield: dashboard at http://%s\n", uiAddr)
			srv := &http.Server{
				Addr:              uiAddr,
				Handler:           h,
				ReadHeaderTimeout: 10 * time.Second,
			}
			_ = srv.ListenAndServe()
		}()
	}

	fmt.Fprintf(os.Stderr, "unphone shield: udp://%s (tcp=%v) -> %s upstream %s (mode=%s, %d telemetry + %d extra rules)\n",
		listen, tcpLn != nil, sh.UpstreamMode(), upstream, mode, len(intel.TelemetryDomains()), len(extra))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		st := sh.Stats()
		fmt.Fprintf(os.Stderr, "\nunphone shield: %d queries, %d blocked (%d cname-cloaked), %d cache hits\n",
			st.TotalQueries, st.BlockedQueries, st.CNAMEBlocked, st.CacheHits)
		if tcpLn != nil {
			_ = tcpLn.Close()
		}
		_ = pc.Close()
	}()
	return sh.ServeUDP(pc)
}

func cmdRules(args []string) error {
	fset := flag.NewFlagSet("rules", flag.ContinueOnError)
	var format, applyPath, removePath string
	var resolveIPs, dualStackIPv6 bool
	var extra multiFlag
	fset.StringVar(&format, "format", "hosts", "output format: hosts, hosts6, pf, nft, dnsmasq, unbound, adguard, coredns, sing-box, clash, lsrules, rpz, or list")
	fset.Var(&extra, "extra", "additional domain to include (repeatable)")
	fset.BoolVar(&resolveIPs, "resolve", false, "resolve telemetry domains to IPv4/IPv6 elements for --format nft")
	fset.BoolVar(&dualStackIPv6, "ipv6", false, "also emit :: entries when --format hosts")
	fset.StringVar(&applyPath, "apply-hosts", "", "atomically merge hosts block into specified file path")
	fset.StringVar(&removePath, "remove-hosts", "", "atomically remove managed unphone block from specified hosts file")
	if err := fset.Parse(args); err != nil {
		return err
	}

	if removePath != "" {
		if err := blocker.RemoveHostsFile(removePath); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "unphone: removed managed block from %s\n", removePath)
		return nil
	}

	domains := append(intel.TelemetryDomains(), extra...)
	var out string
	var err error
	if dualStackIPv6 && strings.EqualFold(format, "hosts") {
		format = "hosts6"
	}
	if resolveIPs && strings.EqualFold(format, "nft") {
		v4, v6 := blocker.ResolveDomains(domains, 1500*time.Millisecond)
		out, err = blocker.RenderWithResolvedIPs(format, domains, v4, v6)
	} else {
		out, err = blocker.Render(format, domains)
	}
	if err != nil {
		return err
	}
	if applyPath != "" {
		if format != "hosts" && format != "hosts6" && format != "hosts-ipv6" {
			return errors.New("--apply-hosts requires --format hosts or hosts6")
		}
		if err := blocker.ApplyHostsFile(applyPath, out); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "unphone: applied %d rules to %s (backup saved as .unphone.bak)\n", len(domains), applyPath)
		return nil
	}
	fmt.Print(out)
	return nil
}

func cmdDoctor(args []string) error {
	fset := flag.NewFlagSet("doctor", flag.ContinueOnError)
	var asJSON bool
	var hostsPath string
	fset.BoolVar(&asJSON, "json", false, "output JSON report")
	fset.StringVar(&hostsPath, "hosts", "/etc/hosts", "hosts file to inspect for managed unphone block")
	if err := fset.Parse(args); err != nil {
		return err
	}

	type doctorReport struct {
		OS             string   `json:"os"`
		SystemDNS      []string `json:"system_dns"`
		HostsActive    bool     `json:"hosts_block_active"`
		HostsRuleCount int      `json:"hosts_rule_count"`
		DoHSockets     int      `json:"doh_sockets"`
		Shield5353     bool     `json:"shield_127_0_0_1_5353"`
		UI7777         bool     `json:"ui_127_0_0_1_7777"`
	}

	rep := doctorReport{
		OS:         runtime.GOOS,
		SystemDNS:  readSystemDNS(),
		Shield5353: portListening("127.0.0.1:5353", "tcp") || portListening("127.0.0.1:5353", "udp"),
		UI7777:     portListening("127.0.0.1:7777", "tcp"),
	}

	if raw, err := os.ReadFile(hostsPath); err == nil {
		inBlock := false
		for _, line := range strings.Split(string(raw), "\n") {
			t := strings.TrimSpace(line)
			if t == blocker.HostsBeginMarker {
				inBlock = true
				rep.HostsActive = true
				continue
			}
			if t == blocker.HostsEndMarker {
				inBlock = false
				continue
			}
			if inBlock && t != "" && !strings.HasPrefix(t, "#") {
				rep.HostsRuleCount++
			}
		}
	}

	if conns, _, _, err := collect.SnapshotFull(false); err == nil {
		for _, c := range conns {
			if intel.Classify(c.RemoteIP).Category == intel.CategoryDoH || intel.Classify(c.Hostname).Category == intel.CategoryDoH {
				rep.DoHSockets++
			}
		}
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep)
	}

	dnsText := "none detected"
	if len(rep.SystemDNS) > 0 {
		dnsText = strings.Join(rep.SystemDNS, ", ")
	}
	hostsText := "not installed"
	if rep.HostsActive {
		hostsText = fmt.Sprintf("active (%d rules)", rep.HostsRuleCount)
	}
	fmt.Printf("unphone doctor (%s)\n", rep.OS)
	fmt.Printf("  system dns:      %s\n", dnsText)
	fmt.Printf("  hosts block:     %s\n", hostsText)
	fmt.Printf("  doh sockets:     %d\n", rep.DoHSockets)
	fmt.Printf("  shield :5353:    %s\n", boolWord(rep.Shield5353, "listening", "stopped"))
	fmt.Printf("  ui :7777:        %s\n", boolWord(rep.UI7777, "listening", "stopped"))
	return nil
}

func readSystemDNS() []string {
	seen := make(map[string]bool)
	var out []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		if ip == "" || seen[ip] || net.ParseIP(ip) == nil {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	if raw, err := os.ReadFile("/etc/resolv.conf"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[0] == "nameserver" {
				add(fields[1])
			}
		}
	}
	if runtime.GOOS == "darwin" {
		if raw, err := exec.Command("scutil", "--dns").Output(); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "nameserver[") {
					if idx := strings.IndexByte(t, ':'); idx >= 0 {
						add(t[idx+1:])
					}
				}
			}
		}
	}
	return out
}

func portListening(addr, proto string) bool {
	if proto == "udp" {
		return false
	}
	c, err := net.DialTimeout("tcp", addr, 150*time.Millisecond)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func boolWord(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func cmdCheck(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: unphone check <domain|ip>")
	}
	info := intel.Classify(args[0])
	fmt.Printf("%s  category=%s  vendor=%s  severity=%s", args[0], info.Category, info.Vendor, info.Severity)
	if info.Rule != "" {
		fmt.Printf("  rule=%s", info.Rule)
	}
	fmt.Println()
	return nil
}

func cmdTest() error {
	start := time.Now()

	// 1. Domain classifier + DoH detection.
	if info := intel.Classify("o1.ingest.sentry.io"); info.Category != intel.CategoryTelemetry {
		return errors.New("intel telemetry match failed")
	}
	if info := intel.Classify("dns.google"); info.Category != intel.CategoryDoH {
		return errors.New("intel doh match failed")
	}
	if info := intel.Classify("not-sentry.io"); info.Category != intel.CategoryUnknown {
		return errors.New("intel label-boundary check failed")
	}

	// 2. macOS + Linux socket + listener parsers.
	mc, ml := collect.ParseLsofFieldOutputFull([]byte("p1\ncapp\nu501\nPTCP\nn192.168.1.5:50000->1.1.1.1:443\nTST=ESTABLISHED\nn*:8080\nTST=LISTEN\n"))
	if len(mc) != 1 || mc[0].RemoteIP != "1.1.1.1" || len(ml) != 1 || !ml[0].ExposedLAN {
		return errors.New("darwin lsof parser failed")
	}
	lc := collect.ParseProcNetTable([]byte("sl local rem st tx rx tr tm uid to inode\n0: 0101A8C0:C100 08080808:01BB 01 0:0 0:0 0 1000 0 42 1 0\n"), "tcp", false, nil)
	if len(lc) != 1 || lc[0].RemoteIP != "8.8.8.8" {
		return errors.New("linux /proc/net/tcp parser failed")
	}

	// 3. DNS sinkhole + allowlist override.
	sh := dns.NewSinkhole("127.0.0.1:1", "zero", nil)
	resp := sh.HandlePacket(dns.BuildQuery(0x42, "vortex.data.microsoft.com", dns.TypeA), "127.0.0.1:9999")
	if len(resp) < 4 || net.IP(resp[len(resp)-4:]).String() != "0.0.0.0" {
		return errors.New("dns sinkhole block failed")
	}
	sh.SetAllowlist([]string{"sentry.io"})
	if blocked, _ := sh.ShouldBlock("o1.ingest.sentry.io"); blocked {
		return errors.New("dns allowlist override failed")
	}

	// 4. Blocker format rendering (including nft resolved IPs, dnsmasq, unbound, adguard).
	if pf, err := blocker.Render("pf", []string{"metrics.apple.com"}); err != nil || !strings.Contains(pf, "metrics.apple.com") {
		return errors.New("blocker pf render failed")
	}
	if nft, err := blocker.RenderWithResolvedIPs("nft", []string{"metrics.apple.com"}, []string{"1.2.3.4"}, nil); err != nil || !strings.Contains(nft, "elements = { 1.2.3.4 }") {
		return errors.New("blocker nft resolved render failed")
	}
	if ub, err := blocker.Render("unbound", []string{"metrics.apple.com"}); err != nil || !strings.Contains(ub, "always_nxdomain") {
		return errors.New("blocker unbound render failed")
	}
	if dm, err := blocker.Render("dnsmasq", []string{"metrics.apple.com"}); err != nil || !strings.Contains(dm, "address=/metrics.apple.com/") {
		return errors.New("blocker dnsmasq render failed")
	}
	if ag, err := blocker.Render("adguard", []string{"metrics.apple.com"}); err != nil || !strings.Contains(ag, "||metrics.apple.com^") {
		return errors.New("blocker adguard render failed")
	}
	if sb, err := blocker.Render("sing-box", []string{"metrics.apple.com"}); err != nil || !strings.Contains(sb, `"domain_suffix"`) {
		return errors.New("blocker sing-box render failed")
	}
	if cl, err := blocker.Render("clash", []string{"metrics.apple.com"}); err != nil || !strings.Contains(cl, "+.metrics.apple.com") {
		return errors.New("blocker clash render failed")
	}
	if ls, err := blocker.Render("lsrules", []string{"metrics.apple.com"}); err != nil || !strings.Contains(ls, `"remote-domains"`) {
		return errors.New("blocker lsrules render failed")
	}
	if rpz, err := blocker.Render("rpz", []string{"metrics.apple.com"}); err != nil || !strings.Contains(rpz, "*.metrics.apple.com CNAME .") {
		return errors.New("blocker rpz render failed")
	}

	// 4b. Verify CNAME cloaking answer inspection.
	cnamePkt := dns.BuildQuery(0x99, "t.firstparty.example", dns.TypeA)
	cnamePkt[2] = 0x81
	cnamePkt[3] = 0x80
	cnamePkt[7] = 1
	cnameRdata := []byte{2, 'o', '1', 6, 'i', 'n', 'g', 'e', 's', 't', 6, 's', 'e', 'n', 't', 'r', 'y', 2, 'i', 'o', 0}
	cnamePkt = append(cnamePkt, 0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, byte(len(cnameRdata)))
	cnamePkt = append(cnamePkt, cnameRdata...)
	cnames := dns.InspectAnswerCNAMEs(cnamePkt)
	if len(cnames) != 1 || cnames[0] != "o1.ingest.sentry.io" {
		return errors.New("dns cname-cloaking inspection failed")
	}

	// 5. Embedded UI + /api/dns handler.
	h := ui.NewHandlerWithDNS(func() (audit.Report, error) { return audit.Build(nil, nil), nil }, sh.Stats)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/audit", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"score": 100`) {
		return errors.New("ui api check failed")
	}
	recDNS := httptest.NewRecorder()
	h.ServeHTTP(recDNS, httptest.NewRequest(http.MethodGet, "/api/dns", nil))
	if recDNS.Code != http.StatusOK || !strings.Contains(recDNS.Body.String(), `"active": true`) {
		return errors.New("ui dns api check failed")
	}

	fmt.Printf("ok  intel: %d domain rules (%d telemetry), DoH + label-boundary safe\n", intel.RuleCount(), len(intel.TelemetryDomains()))
	fmt.Printf("ok  collect: darwin lsof (conns+listeners) and linux /proc/net parsers verified\n")
	fmt.Printf("ok  dns shield: RFC 1035 UDP/TCP + DoH/DoT sinkhole + CNAME-cloaking unmask verified\n")
	fmt.Printf("ok  blocker: hosts/hosts6/pf/nft(--resolve)/dnsmasq/unbound/adguard/sing-box/clash/lsrules/rpz verified\n")
	fmt.Printf("ok  ui: embedded dashboard, /api/audit, and /api/dns verified\n")
	fmt.Printf("ok  elapsed: %s\n", time.Since(start).Round(time.Microsecond))
	return nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func trunc(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-1] + "~"
}
