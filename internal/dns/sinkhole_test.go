package dns

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseQuestionAndCompression(t *testing.T) {
	q := BuildQuery(0x1234, "o1.ingest.sentry.io", TypeA)
	domain, qtype, qend, err := ParseQuestion(q)
	if err != nil {
		t.Fatal(err)
	}
	if domain != "o1.ingest.sentry.io" || qtype != TypeA || qend != len(q) {
		t.Fatalf("unexpected parse result: %q %d %d (len %d)", domain, qtype, qend, len(q))
	}

	// Compression pointer loop must fail cleanly without hanging.
	loop := []byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1}
	if _, _, _, err := ParseQuestion(loop); err == nil {
		t.Fatalf("expected error on compression pointer loop")
	}
}

func TestSinkholeLiveUDPRoundTrip(t *testing.T) {
	// Start mock upstream DNS responder returning 93.184.216.34 for allowed queries.
	upConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upConn.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := upConn.ReadFrom(buf)
			if err != nil {
				return
			}
			q := buf[:n]
			resp := make([]byte, n)
			copy(resp, q)
			resp[2] = 0x81
			resp[3] = 0x80
			binary.BigEndian.PutUint16(resp[6:8], 1)
			resp = append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34)
			_, _ = upConn.WriteTo(resp, addr)
		}
	}()

	shConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer shConn.Close()

	sh := NewSinkhole(upConn.LocalAddr().String(), "zero", []string{"custom-tracker.example"})
	go func() {
		_ = sh.ServeUDP(shConn)
	}()

	cli, err := net.Dial("udp", shConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	// 1. Telemetry domain -> 0.0.0.0.
	q1 := BuildQuery(0x0001, "vortex.data.microsoft.com", TypeA)
	_, _ = cli.Write(q1)
	buf := make([]byte, 1024)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := net.IP(buf[n-4 : n]).String(); got != "0.0.0.0" {
		t.Fatalf("expected telemetry sinkhole 0.0.0.0, got %s", got)
	}

	// 2. Allowed domain -> forwarded to mock upstream (93.184.216.34).
	q2 := BuildQuery(0x0002, "example.org", TypeA)
	_, _ = cli.Write(q2)
	n, err = cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if got := net.IP(buf[n-4 : n]).String(); got != "93.184.216.34" {
		t.Fatalf("expected upstream 93.184.216.34, got %s", got)
	}

	// 3. Second lookup hits cache.
	q3 := BuildQuery(0x0003, "example.org", TypeA)
	_, _ = cli.Write(q3)
	n, err = cli.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(buf[0:2]) != 0x0003 {
		t.Fatalf("cache hit did not rewrite transaction ID")
	}

	st := sh.Stats()
	if st.TotalQueries != 3 || st.BlockedQueries != 1 || st.CacheHits != 1 {
		t.Fatalf("unexpected sinkhole stats: %+v", st)
	}
}

func TestSinkholeTCPAllowlistAndBlocklistFile(t *testing.T) {
	dir := t.TempDir()
	blPath := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(blPath, []byte("# comment\n0.0.0.0 ads.custom.tld\nplain-tracker.tld # inline\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	extra, err := LoadBlocklistFile(blPath)
	if err != nil || len(extra) != 2 {
		t.Fatalf("LoadBlocklistFile failed: %v %+v", err, extra)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	sh := NewSinkhole("127.0.0.1:1", "zero", extra)
	sh.SetAllowlist([]string{"sentry.io"})
	go func() {
		_ = sh.ServeTCP(ln)
	}()

	if blocked, _ := sh.ShouldBlock("o1.ingest.sentry.io"); blocked {
		t.Fatalf("allowlist should override built-in telemetry rule")
	}
	if blocked, _ := sh.ShouldBlock("ads.custom.tld"); !blocked {
		t.Fatalf("custom blocklist domain should be blocked")
	}

	c, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	q := BuildQuery(0x0042, "plain-tracker.tld", TypeA)
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(q)))
	_, _ = c.Write(append(lb[:], q...))

	if _, err := io.ReadFull(c, lb[:]); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatal(err)
	}
	if got := net.IP(resp[len(resp)-4:]).String(); got != "0.0.0.0" {
		t.Fatalf("expected TCP sinkhole 0.0.0.0, got %s", got)
	}

	// Verify TTL extraction clamps properly.
	if ttl := extractMinTTL(resp); ttl != 60*time.Second {
		t.Fatalf("expected 60s TTL, got %s", ttl)
	}
}
