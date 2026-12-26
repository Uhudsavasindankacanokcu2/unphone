package dns

import (
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func TestSinkholeDoHAndDoT(t *testing.T) {
	makeReply := func(q []byte) []byte {
		resp := make([]byte, len(q))
		copy(resp, q)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 1)
		return append(resp, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 203, 0, 113, 10)
	}

	// 1. Mock DoH (RFC 8484) TLS server.
	dohSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/dns-message" {
			http.Error(w, "bad ct", http.StatusUnsupportedMediaType)
			return
		}
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(makeReply(q))
	}))
	defer dohSrv.Close()

	shDoH := NewSinkhole(dohSrv.URL, "zero", nil)
	shDoH.httpClient = dohSrv.Client()
	if shDoH.UpstreamMode() != "doh" {
		t.Fatalf("expected doh mode, got %s", shDoH.UpstreamMode())
	}
	resp := shDoH.HandlePacket(BuildQuery(0x11, "example.org", TypeA), "127.0.0.1:9000")
	if got := net.IP(resp[len(resp)-4:]).String(); got != "203.0.113.10" {
		t.Fatalf("expected DoH reply 203.0.113.10, got %s", got)
	}

	// 2. Mock DoT (RFC 7858) TLS server reusing httptest certificate.
	ln, err := tls.Listen("tcp", "127.0.0.1:0", dohSrv.TLS.Clone())
	if err != nil {
		// Fallback to TLS config extracted from server config.
		t.Skip("tls listener unavailable")
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(lb[:]))
		if _, err := io.ReadFull(conn, q); err != nil {
			return
		}
		r := makeReply(q)
		binary.BigEndian.PutUint16(lb[:], uint16(len(r)))
		_, _ = conn.Write(append(lb[:], r...))
	}()

	shDoT := NewSinkhole("tls://"+ln.Addr().String(), "zero", nil)
	shDoT.tlsConfig = &tls.Config{InsecureSkipVerify: true}
	if shDoT.UpstreamMode() != "dot" {
		t.Fatalf("expected dot mode, got %s", shDoT.UpstreamMode())
	}
	respT := shDoT.HandlePacket(BuildQuery(0x22, "example.org", TypeA), "127.0.0.1:9001")
	if got := net.IP(respT[len(respT)-4:]).String(); got != "203.0.113.10" {
		t.Fatalf("expected DoT reply 203.0.113.10, got %s", got)
	}
}

func encodeWireName(domain string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if label == "" {
			continue
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}

func TestSinkholeCNAMECloakingUnmask(t *testing.T) {
	// Mock upstream returning:
	//   metrics.firstparty.example IN CNAME o1.ingest.sentry.io
	//   o1.ingest.sentry.io        IN A     198.51.100.9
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
			binary.BigEndian.PutUint16(resp[6:8], 2) // ANCOUNT=2
			cnameRdata := encodeWireName("o1.ingest.sentry.io")
			// Answer 1: CNAME pointing to o1.ingest.sentry.io
			resp = append(resp, 0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 60)
			resp = append(resp, byte(len(cnameRdata)>>8), byte(len(cnameRdata)))
			cnameOffset := len(resp)
			resp = append(resp, cnameRdata...)
			// Answer 2: A record for the CNAME target using a compression pointer
			resp = append(resp, 0xC0|byte(cnameOffset>>8), byte(cnameOffset&0xFF))
			resp = append(resp, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 60, 0x00, 0x04, 198, 51, 100, 9)
			_, _ = upConn.WriteTo(resp, addr)
		}
	}()

	sh := NewSinkhole(upConn.LocalAddr().String(), "zero", nil)

	// 1. First-party CNAME cloaked to sentry.io must be sinkholed to 0.0.0.0 and not cached.
	q1 := BuildQuery(0x101, "cdn.firstparty.example", TypeA)
	resp1 := sh.HandlePacket(q1, "127.0.0.1:50000")
	if len(resp1) < 4 || net.IP(resp1[len(resp1)-4:]).String() != "0.0.0.0" {
		t.Fatalf("expected CNAME-cloaked domain sinkholed to 0.0.0.0, got %x", resp1)
	}
	st := sh.Stats()
	if st.CNAMEBlocked != 1 || st.BlockedQueries != 1 {
		t.Fatalf("expected CNAMEBlocked=1 BlockedQueries=1, got %+v", st)
	}
	if len(st.Recent) == 0 || !st.Recent[len(st.Recent)-1].Blocked || !strings.HasPrefix(st.Recent[len(st.Recent)-1].Rule, "cname-cloak:") {
		t.Fatalf("expected cname-cloak event rule, got %+v", st.Recent)
	}

	// 2. Explicitly allowlisting the queried first-party domain bypasses CNAME cloaking block.
	sh.SetAllowlist([]string{"cdn.firstparty.example"})
	q2 := BuildQuery(0x102, "cdn.firstparty.example", TypeA)
	resp2 := sh.HandlePacket(q2, "127.0.0.1:50001")
	if len(resp2) < 4 || net.IP(resp2[len(resp2)-4:]).String() != "198.51.100.9" {
		t.Fatalf("expected allowlisted domain to resolve upstream 198.51.100.9, got %s", net.IP(resp2[len(resp2)-4:]).String())
	}
}
