package blocker

import (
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
