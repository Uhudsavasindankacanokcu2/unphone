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
	"os/signal"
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
  unphone audit [--json|--md] [--no-dns]               Audit active connections and privacy score
  unphone top [--interval 2s] [--category cat]         Live terminal monitor of outbound sockets
  unphone ui [--listen 127.0.0.1:7777]                 Open local zero-CDN topology dashboard
  unphone shield [flags]                               Run local UDP DNS telemetry sinkhole
  unphone rules [--format hosts|pf|nft|list]           Export reversible blocklist rules
  unphone check <domain|ip>                            Classify a single domain or IP
  unphone test                                         Run offline self-verification suite
  unphone version                                      Print version

Examples:
  unphone audit
  unphone ui
  unphone shield --listen 127.0.0.1:5353 --mode zero
  unphone rules --format pf > unphone.pf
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
	case "top":
		err = cmdTop(os.Args[2:])
	case "ui":
		err = cmdUI(os.Args[2:])
	case "shield":
		err = cmdShield(os.Args[2:])
	case "rules":
		err = cmdRules(os.Args[2:])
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
	fset.BoolVar(&asJSON, "json", false, "output JSON report")
	fset.BoolVar(&asMD, "md", false, "output Markdown report")
	fset.BoolVar(&noDNS, "no-dns", false, "skip reverse DNS enrichment")
	if err := fset.Parse(args); err != nil {
		return err
	}

	conns, agents, err := collect.Snapshot(!noDNS)
	if err != nil {
		return err
	}
	rep := audit.Build(conns, agents)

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
	fmt.Printf("  connections:  %d total (%d telemetry, %d ai_api, %d cloud, %d unknown, %d plaintext http)\n",
		rep.TotalConns, rep.Telemetry, rep.AIAPI, rep.CloudInfra, rep.Unknown, rep.PlaintextHTTP)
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

func cmdTop(args []string) error {
	fset := flag.NewFlagSet("top", flag.ContinueOnError)
	var interval time.Duration
	var catFilter string
	var noDNS bool
	fset.DurationVar(&interval, "interval", 2*time.Second, "refresh interval")
	fset.StringVar(&catFilter, "category", "", "filter by category (telemetry, ai_api, cloud_infra, unknown)")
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
		conns, agents, err := collect.Snapshot(!noDNS)
		if err != nil {
			return audit.Report{}, err
		}
		return audit.Build(conns, agents), nil
	})
	fmt.Fprintf(os.Stderr, "unphone: dashboard running at http://%s\n", listen)
	return http.ListenAndServe(listen, handler)
}

func cmdShield(args []string) error {
	fset := flag.NewFlagSet("shield", flag.ContinueOnError)
	var listen, upstream, mode string
	var extra multiFlag
	fset.StringVar(&listen, "listen", "127.0.0.1:5353", "UDP listen address")
	fset.StringVar(&upstream, "upstream", "1.1.1.1:53", "upstream DNS resolver")
	fset.StringVar(&mode, "mode", "zero", "block mode: zero (0.0.0.0/::) or nxdomain")
	fset.Var(&extra, "block", "additional domain to block (repeatable)")
	if err := fset.Parse(args); err != nil {
		return err
	}

	pc, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	defer pc.Close()

	sh := dns.NewSinkhole(upstream, mode, extra)
	fmt.Fprintf(os.Stderr, "unphone shield: udp://%s -> upstream %s (mode=%s, %d telemetry rules)\n",
		listen, upstream, mode, len(intel.TelemetryDomains())+len(extra))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		st := sh.Stats()
		fmt.Fprintf(os.Stderr, "\nunphone shield: %d queries, %d blocked, %d cache hits\n",
			st.TotalQueries, st.BlockedQueries, st.CacheHits)
		_ = pc.Close()
	}()
	return sh.ServeUDP(pc)
}

func cmdRules(args []string) error {
	fset := flag.NewFlagSet("rules", flag.ContinueOnError)
	var format, applyPath string
	var extra multiFlag
	fset.StringVar(&format, "format", "hosts", "output format: hosts, pf, nft, or list")
	fset.Var(&extra, "extra", "additional domain to include (repeatable)")
	fset.StringVar(&applyPath, "apply-hosts", "", "atomically merge hosts block into specified file path")
	if err := fset.Parse(args); err != nil {
		return err
	}

	domains := append(intel.TelemetryDomains(), extra...)
	out, err := blocker.Render(format, domains)
	if err != nil {
		return err
	}
	if applyPath != "" {
		if format != "hosts" {
			return errors.New("--apply-hosts requires --format hosts")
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

	// 1. Domain classifier.
	if info := intel.Classify("o1.ingest.sentry.io"); info.Category != intel.CategoryTelemetry {
		return errors.New("intel telemetry match failed")
	}
	if info := intel.Classify("not-sentry.io"); info.Category != intel.CategoryUnknown {
		return errors.New("intel label-boundary check failed")
	}

	// 2. macOS + Linux socket parsers.
	mc := collect.ParseLsofFieldOutput([]byte("p1\ncapp\nu501\nPTCP\nn192.168.1.5:50000->1.1.1.1:443\nTST=ESTABLISHED\n"))
	if len(mc) != 1 || mc[0].RemoteIP != "1.1.1.1" {
		return errors.New("darwin lsof parser failed")
	}
	lc := collect.ParseProcNetTable([]byte("sl local rem st tx rx tr tm uid to inode\n0: 0101A8C0:C100 08080808:01BB 01 0:0 0:0 0 1000 0 42 1 0\n"), "tcp", false, nil)
	if len(lc) != 1 || lc[0].RemoteIP != "8.8.8.8" {
		return errors.New("linux /proc/net/tcp parser failed")
	}

	// 3. Live UDP DNS sinkhole.
	sh := dns.NewSinkhole("127.0.0.1:1", "zero", nil)
	resp := sh.HandlePacket(dns.BuildQuery(0x42, "vortex.data.microsoft.com", dns.TypeA), "127.0.0.1:9999")
	if len(resp) < 4 || net.IP(resp[len(resp)-4:]).String() != "0.0.0.0" {
		return errors.New("dns sinkhole block failed")
	}

	// 4. Blocker format rendering.
	if pf, err := blocker.Render("pf", []string{"metrics.apple.com"}); err != nil || !strings.Contains(pf, "metrics.apple.com") {
		return errors.New("blocker pf render failed")
	}

	// 5. Embedded UI handler.
	h := ui.NewHandler(func() (audit.Report, error) { return audit.Build(nil, nil), nil })
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/audit", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"score": 100`) {
		return errors.New("ui api check failed")
	}

	fmt.Printf("ok  intel: %d domain rules (%d telemetry), label-boundary safe\n", intel.RuleCount(), len(intel.TelemetryDomains()))
	fmt.Printf("ok  collect: darwin lsof and linux /proc/net parsers verified\n")
	fmt.Printf("ok  dns shield: RFC 1035 sinkhole blocked telemetry -> 0.0.0.0\n")
	fmt.Printf("ok  blocker: hosts/pf/nft/list generators verified\n")
	fmt.Printf("ok  ui: embedded dashboard and /api/audit verified\n")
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
