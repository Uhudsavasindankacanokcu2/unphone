package blocker

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderFormats(t *testing.T) {
	domains := []string{"b.telemetry.test", "a.telemetry.test", "a.telemetry.test."}
	hosts, err := Render("hosts", domains)
	if err != nil || !strings.Contains(hosts, "0.0.0.0 a.telemetry.test\n0.0.0.0 b.telemetry.test\n") {
		t.Fatalf("unexpected hosts output: err=%v out=%s", err, hosts)
	}
	pf, err := Render("pf", domains)
	if err != nil || !strings.Contains(pf, "table <unphone_blocked>") {
		t.Fatalf("unexpected pf output: err=%v out=%s", err, pf)
	}
	nft, err := Render("nft", domains)
	if err != nil || !strings.Contains(nft, "table inet unphone") {
		t.Fatalf("unexpected nft output: err=%v out=%s", err, nft)
	}
	list, err := Render("list", domains)
	if err != nil || list != "a.telemetry.test\nb.telemetry.test\n" {
		t.Fatalf("unexpected list output: err=%v out=%q", err, list)
	}
	sb, err := Render("sing-box", domains)
	if err != nil {
		t.Fatalf("sing-box error: %v", err)
	}
	var parsed struct {
		Version int `json:"version"`
		Rules   []struct {
			DomainSuffix []string `json:"domain_suffix"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(sb), &parsed); err != nil {
		t.Fatalf("invalid sing-box JSON: %v\n%s", err, sb)
	}
	if parsed.Version != 1 || len(parsed.Rules) != 1 || len(parsed.Rules[0].DomainSuffix) != 2 {
		t.Fatalf("unexpected sing-box payload: %+v", parsed)
	}
	clash, err := Render("clash", domains)
	if err != nil || !strings.Contains(clash, "payload:\n  - '+.a.telemetry.test'\n  - '+.b.telemetry.test'\n") {
		t.Fatalf("unexpected clash output: err=%v out=%s", err, clash)
	}
	ls, err := Render("lsrules", domains)
	if err != nil {
		t.Fatalf("lsrules error: %v", err)
	}
	var lsParsed struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Rules       []struct {
			Action        string   `json:"action"`
			Process       string   `json:"process"`
			RemoteDomains []string `json:"remote-domains"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(ls), &lsParsed); err != nil {
		t.Fatalf("invalid lsrules JSON: %v\n%s", err, ls)
	}
	if lsParsed.Name == "" || len(lsParsed.Rules) != 1 || lsParsed.Rules[0].Action != "deny" || lsParsed.Rules[0].Process != "any" || len(lsParsed.Rules[0].RemoteDomains) != 2 {
		t.Fatalf("unexpected lsrules payload: %+v", lsParsed)
	}
	rpz, err := Render("rpz", domains)
	if err != nil || !strings.Contains(rpz, "@ IN SOA localhost.") || !strings.Contains(rpz, "a.telemetry.test CNAME .\n*.a.telemetry.test CNAME .\n") {
		t.Fatalf("unexpected rpz output: err=%v out=%s", err, rpz)
	}
	h6, err := Render("hosts6", domains)
	if err != nil || !strings.Contains(h6, "0.0.0.0 a.telemetry.test\n:: a.telemetry.test\n") {
		t.Fatalf("unexpected hosts6 output: err=%v out=%s", err, h6)
	}
	cdns, err := Render("coredns", domains)
	if err != nil {
		t.Fatalf("coredns error: %v", err)
	}
	if !strings.Contains(cdns, "# unphone CoreDNS hosts blocklist\n") ||
		!strings.Contains(cdns, "hosts {\n") ||
		!strings.Contains(cdns, "    0.0.0.0 a.telemetry.test\n") ||
		!strings.Contains(cdns, "    :: a.telemetry.test\n") ||
		!strings.Contains(cdns, "    0.0.0.0 b.telemetry.test\n") ||
		!strings.Contains(cdns, "    :: b.telemetry.test\n") ||
		!strings.Contains(cdns, "    fallthrough\n}\n") {
		t.Fatalf("unexpected coredns output: err=%v out=%s", err, cdns)
	}
}

func TestHostsMergeApplyRollback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	orig := "127.0.0.1 localhost\n"
	if err := os.WriteFile(path, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	sec, _ := Render("hosts", []string{"metrics.example.org"})
	if err := ApplyHostsFile(path, sec); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	if !strings.Contains(string(after), HostsBeginMarker) || !strings.Contains(string(after), "0.0.0.0 metrics.example.org") {
		t.Fatalf("hosts apply missing block: %s", after)
	}
	// Re-applying replaces without duplicating.
	sec2, _ := Render("hosts", []string{"new.example.org"})
	if err := ApplyHostsFile(path, sec2); err != nil {
		t.Fatal(err)
	}
	after2, _ := os.ReadFile(path)
	if strings.Count(string(after2), HostsBeginMarker) != 1 || strings.Contains(string(after2), "metrics.example.org") {
		t.Fatalf("hosts replace duplicated or kept stale entry: %s", after2)
	}
	rolled := RemoveHostsSection(string(after2))
	if rolled != orig {
		t.Fatalf("rollback mismatch: got %q want %q", rolled, orig)
	}
}
