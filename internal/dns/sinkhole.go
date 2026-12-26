package dns

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unphone/internal/intel"
)

const (
	TypeA     uint16 = 1
	TypeCNAME uint16 = 5
	TypeAAAA  uint16 = 28
	TypeHTTPS uint16 = 65
)

// Event records a single DNS decision without storing client payload content.
type Event struct {
	Timestamp time.Time `json:"ts"`
	Domain    string    `json:"domain"`
	QType     uint16    `json:"qtype"`
	Blocked   bool      `json:"blocked"`
	Vendor    string    `json:"vendor,omitempty"`
	Rule      string    `json:"rule,omitempty"`
	Client    string    `json:"client,omitempty"`
}

// Stats summarizes live DNS sinkhole metrics.
type Stats struct {
	TotalQueries   int64         `json:"total_queries"`
	BlockedQueries int64         `json:"blocked_queries"`
	CNAMEBlocked   int64         `json:"cname_blocked"`
	CacheHits      int64         `json:"cache_hits"`
	UpstreamMode   string        `json:"upstream_mode,omitempty"`
	TopBlocked     []DomainCount `json:"top_blocked,omitempty"`
	Recent         []Event       `json:"recent,omitempty"`
}

// DomainCount pairs a blocked domain with its query count.
type DomainCount struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

type cacheItem struct {
	resp []byte
	exp  time.Time
}

// Sinkhole is a zero-dependency RFC 1035 UDP/TCP DNS forwarder and telemetry blocker.
type Sinkhole struct {
	upstream     string
	upstreamMode string // "udp", "doh", or "dot"
	mode         string // "zero" or "nxdomain"
	extraBlock   map[string]bool
	allowlist    map[string]bool
	httpClient   *http.Client
	tlsConfig    *tls.Config

	total        atomic.Int64
	blocked      atomic.Int64
	cnameBlocked atomic.Int64
	hits         atomic.Int64

	mu      sync.Mutex
	counts  map[string]int64
	cache   map[string]cacheItem
	events  []Event
	evNext  int
	evFull  bool
	evCap   int
	timeout time.Duration
	logFile *os.File
}

// NewSinkhole constructs a DNS sinkhole forwarding allowed queries to upstream.
// Supported upstreams: plain "host:port" (UDP with TC=1 TCP fallback),
// "https://..." (DNS-over-HTTPS RFC 8484), or "tls://host[:port]" (DNS-over-TLS RFC 7858).
// mode must be "zero" (0.0.0.0 / ::) or "nxdomain".
func NewSinkhole(upstream, mode string, extraDomains []string) *Sinkhole {
	if upstream == "" {
		upstream = "1.1.1.1:53"
	}
	upMode := "udp"
	lowUp := strings.ToLower(upstream)
	switch {
	case strings.HasPrefix(lowUp, "https://"):
		upMode = "doh"
	case strings.HasPrefix(lowUp, "tls://"):
		upMode = "dot"
	}
	if mode != "nxdomain" {
		mode = "zero"
	}
	extra := make(map[string]bool, len(extraDomains))
	for _, d := range extraDomains {
		clean := normalizeDomain(d)
		if clean != "" {
			extra[clean] = true
		}
	}
	return &Sinkhole{
		upstream:     upstream,
		upstreamMode: upMode,
		mode:         mode,
		extraBlock:   extra,
		allowlist:    make(map[string]bool),
		httpClient:   &http.Client{Timeout: 3 * time.Second},
		counts:       make(map[string]int64),
		cache:        make(map[string]cacheItem),
		events:       make([]Event, 128),
		evCap:        128,
		timeout:      2 * time.Second,
	}
}

// UpstreamMode returns the configured forwarding protocol ("udp", "doh", or "dot").
func (s *Sinkhole) UpstreamMode() string {
	return s.upstreamMode
}

// SetAllowlist configures domains (and their subdomains) that bypass blocking.
func (s *Sinkhole) SetAllowlist(domains []string) {
	m := make(map[string]bool, len(domains))
	for _, d := range domains {
		if clean := normalizeDomain(d); clean != "" {
			m[clean] = true
		}
	}
	s.mu.Lock()
	s.allowlist = m
	s.mu.Unlock()
}

// SetQueryLog enables appending metadata-only JSONL DNS events to path.
func (s *Sinkhole) SetQueryLog(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.logFile != nil {
		_ = s.logFile.Close()
	}
	s.logFile = f
	s.mu.Unlock()
	return nil
}

// Close closes any open query log file.
func (s *Sinkhole) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.logFile != nil {
		err := s.logFile.Close()
		s.logFile = nil
		return err
	}
	return nil
}

// LoadBlocklistFile parses hosts-format (0.0.0.0/127.0.0.1 domain) or plain domain list files.
func LoadBlocklistFile(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) >= 2 && (fields[0] == "0.0.0.0" || fields[0] == "127.0.0.1" || fields[0] == "::") {
			for _, d := range fields[1:] {
				if clean := normalizeDomain(d); clean != "" && clean != "localhost" {
					out = append(out, clean)
				}
			}
			continue
		}
		if clean := normalizeDomain(fields[0]); clean != "" && !strings.Contains(clean, ":") {
			out = append(out, clean)
		}
	}
	return out, sc.Err()
}

func (s *Sinkhole) isAllowlisted(domain string) bool {
	d := normalizeDomain(domain)
	if d == "" {
		return false
	}
	s.mu.Lock()
	allowed := matchDomainMap(d, s.allowlist)
	s.mu.Unlock()
	return allowed
}

// ShouldBlock checks allowlist first, then extraBlock and built-in telemetry rules.
func (s *Sinkhole) ShouldBlock(domain string) (bool, intel.Info) {
	d := normalizeDomain(domain)
	if d == "" {
		return false, intel.Info{}
	}

	s.mu.Lock()
	allowed := matchDomainMap(d, s.allowlist)
	s.mu.Unlock()
	if allowed {
		return false, intel.Info{Category: intel.CategoryUnknown, Vendor: "Allowlisted", Severity: "info"}
	}

	if matchDomainMap(d, s.extraBlock) {
		return true, intel.Info{Category: intel.CategoryTelemetry, Vendor: "Custom", Rule: d, Severity: "high"}
	}
	info := intel.Classify(d)
	return info.Category == intel.CategoryTelemetry, info
}

func matchDomainMap(d string, m map[string]bool) bool {
	if len(m) == 0 {
		return false
	}
	cur := d
	for {
		if m[cur] {
			return true
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			return false
		}
		cur = cur[dot+1:]
	}
}

func normalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// Stats returns a snapshot of query counters and top blocked domains.
func (s *Sinkhole) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()

	top := make([]DomainCount, 0, len(s.counts))
	for d, c := range s.counts {
		top = append(top, DomainCount{Domain: d, Count: c})
	}
	sort.Slice(top, func(i, j int) bool {
		if top[i].Count != top[j].Count {
			return top[i].Count > top[j].Count
		}
		return top[i].Domain < top[j].Domain
	})
	if len(top) > 15 {
		top = top[:15]
	}

	count := s.evNext
	if s.evFull {
		count = s.evCap
	}
	recent := make([]Event, count)
	start := (s.evNext - count + s.evCap) % s.evCap
	for i := 0; i < count; i++ {
		recent[i] = s.events[(start+i)%s.evCap]
	}

	return Stats{
		TotalQueries:   s.total.Load(),
		BlockedQueries: s.blocked.Load(),
		CNAMEBlocked:   s.cnameBlocked.Load(),
		CacheHits:      s.hits.Load(),
		UpstreamMode:   s.upstreamMode,
		TopBlocked:     top,
		Recent:         recent,
	}
}

// ServeUDP runs the sinkhole on pc until pc is closed.
func (s *Sinkhole) ServeUDP(pc net.PacketConn) error {
	buf := make([]byte, 4096)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(query []byte, client net.Addr) {
			resp := s.HandlePacket(query, client.String())
			if len(resp) > 0 {
				_, _ = pc.WriteTo(resp, client)
			}
		}(pkt, addr)
	}
}

// ServeTCP serves RFC 1035 2-byte length-prefixed DNS-over-TCP queries until ln is closed.
func (s *Sinkhole) ServeTCP(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var lenBuf [2]byte
			if _, err := io.ReadFull(c, lenBuf[:]); err != nil {
				return
			}
			qlen := int(binary.BigEndian.Uint16(lenBuf[:]))
			if qlen < 12 || qlen > 4096 {
				return
			}
			query := make([]byte, qlen)
			if _, err := io.ReadFull(c, query); err != nil {
				return
			}
			resp := s.HandlePacket(query, c.RemoteAddr().String())
			if len(resp) == 0 {
				return
			}
			var rlen [2]byte
			binary.BigEndian.PutUint16(rlen[:], uint16(len(resp)))
			_, _ = c.Write(append(rlen[:], resp...))
		}(conn)
	}
}

// HandlePacket parses a raw DNS query, blocks telemetry domains locally,
// forwards allowed queries upstream (with TCP fallback on TC=1), unmasks
// first-party CNAME cloaking in upstream answers, and caches clean replies by TTL.
func (s *Sinkhole) HandlePacket(query []byte, client string) []byte {
	domain, qtype, qend, err := ParseQuestion(query)
	if err != nil {
		return nil
	}

	s.total.Add(1)
	block, info := s.ShouldBlock(domain)
	if block {
		s.recordEvent(Event{
			Timestamp: time.Now().UTC(),
			Domain:    domain,
			QType:     qtype,
			Blocked:   true,
			Vendor:    info.Vendor,
			Rule:      info.Rule,
			Client:    client,
		})
		s.blocked.Add(1)
		s.mu.Lock()
		s.counts[domain]++
		s.mu.Unlock()
		return BuildSinkholeResponse(query, qtype, qend, s.mode)
	}

	cacheKey := fmt.Sprintf("%s:%d", strings.ToLower(domain), qtype)
	now := time.Now()
	s.mu.Lock()
	if item, ok := s.cache[cacheKey]; ok && now.Before(item.exp) && len(item.resp) >= 12 {
		cached := make([]byte, len(item.resp))
		copy(cached, item.resp)
		cached[0] = query[0]
		cached[1] = query[1]
		s.mu.Unlock()
		s.hits.Add(1)
		s.recordEvent(Event{
			Timestamp: time.Now().UTC(),
			Domain:    domain,
			QType:     qtype,
			Blocked:   false,
			Vendor:    info.Vendor,
			Rule:      info.Rule,
			Client:    client,
		})
		return cached
	}
	s.mu.Unlock()

	var resp []byte
	var fwdErr error
	switch s.upstreamMode {
	case "doh":
		resp, fwdErr = s.forwardDoH(query)
	case "dot":
		resp, fwdErr = s.forwardDoT(query)
	default:
		resp, fwdErr = s.forwardUDP(query)
		if fwdErr == nil && len(resp) >= 12 && (resp[2]&0x02) != 0 {
			if tcpResp, terr := s.forwardTCP(query); terr == nil && len(tcpResp) >= 12 {
				resp = tcpResp
			}
		}
	}
	if fwdErr != nil {
		s.recordEvent(Event{
			Timestamp: time.Now().UTC(),
			Domain:    domain,
			QType:     qtype,
			Blocked:   false,
			Vendor:    info.Vendor,
			Rule:      info.Rule,
			Client:    client,
		})
		return buildServFail(query, qend)
	}

	// Unmask first-party CNAME cloaking (e.g. metrics.site.com -> tracker.vendor.io)
	// unless the queried domain itself is explicitly allowlisted.
	if len(resp) >= 12 && !s.isAllowlisted(domain) {
		for _, target := range InspectAnswerCNAMEs(resp) {
			if cblock, cinfo := s.ShouldBlock(target); cblock {
				rule := cinfo.Rule
				if rule == "" {
					rule = target
				}
				s.blocked.Add(1)
				s.cnameBlocked.Add(1)
				s.mu.Lock()
				s.counts[domain]++
				s.mu.Unlock()
				s.recordEvent(Event{
					Timestamp: time.Now().UTC(),
					Domain:    domain,
					QType:     qtype,
					Blocked:   true,
					Vendor:    cinfo.Vendor,
					Rule:      "cname-cloak:" + rule,
					Client:    client,
				})
				return BuildSinkholeResponse(query, qtype, qend, s.mode)
			}
		}
	}

	s.recordEvent(Event{
		Timestamp: time.Now().UTC(),
		Domain:    domain,
		QType:     qtype,
		Blocked:   false,
		Vendor:    info.Vendor,
		Rule:      info.Rule,
		Client:    client,
	})

	if len(resp) >= 12 {
		ttl := extractMinTTL(resp)
		s.mu.Lock()
		if len(s.cache) > 4096 {
			s.cache = make(map[string]cacheItem)
		}
		store := make([]byte, len(resp))
		copy(store, resp)
		s.cache[cacheKey] = cacheItem{resp: store, exp: now.Add(ttl)}
		s.mu.Unlock()
	}
	return resp
}

func (s *Sinkhole) forwardUDP(query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("udp", s.upstream, s.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (s *Sinkhole) forwardTCP(query []byte) ([]byte, error) {
	conn, err := net.DialTimeout("tcp", s.upstream, s.timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(append(lenBuf[:], query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rlen < 12 || rlen > 65535 {
		return nil, errors.New("invalid upstream tcp dns length")
	}
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func (s *Sinkhole) forwardDoH(query []byte) ([]byte, error) {
	req, err := http.NewRequest(http.MethodPost, s.upstream, bytes.NewReader(query))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	client := s.httpClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh upstream returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return nil, err
	}
	if len(body) < 12 {
		return nil, errors.New("doh response too short")
	}
	return body, nil
}

func (s *Sinkhole) forwardDoT(query []byte) ([]byte, error) {
	target := strings.TrimPrefix(strings.TrimPrefix(s.upstream, "tls://"), "TLS://")
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		port = "853"
	}
	serverName := dotServerName(host)
	var cfg *tls.Config
	if s.tlsConfig != nil {
		cfg = s.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = serverName
		}
	} else {
		cfg = &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	}
	dialer := &net.Dialer{Timeout: s.timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, port), cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(s.timeout + time.Second))
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(query)))
	if _, err := conn.Write(append(lenBuf[:], query...)); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, err
	}
	rlen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if rlen < 12 || rlen > 65535 {
		return nil, errors.New("invalid upstream dot dns length")
	}
	resp := make([]byte, rlen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, err
	}
	return resp, nil
}

func dotServerName(host string) string {
	switch host {
	case "1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001":
		return "cloudflare-dns.com"
	case "9.9.9.9", "149.112.112.112":
		return "dns.quad9.net"
	case "8.8.8.8", "8.8.4.4":
		return "dns.google"
	default:
		return host
	}
}

// InspectAnswerCNAMEs extracts all CNAME target domain names from the Answer
// section of an RFC 1035 DNS response packet (bounded to 32 records).
func InspectAnswerCNAMEs(pkt []byte) []string {
	if len(pkt) < 12 {
		return nil
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	pos := 12
	for i := 0; i < qd; i++ {
		_, next, err := DecodeName(pkt, pos)
		if err != nil || next+4 > len(pkt) {
			return nil
		}
		pos = next + 4
	}
	var targets []string
	for i := 0; i < an && i < 32; i++ {
		_, next, err := DecodeName(pkt, pos)
		if err != nil || next+10 > len(pkt) {
			break
		}
		rtype := binary.BigEndian.Uint16(pkt[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		rdataStart := next + 10
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(pkt) {
			break
		}
		if rtype == TypeCNAME {
			if target, _, derr := DecodeName(pkt, rdataStart); derr == nil {
				if clean := normalizeDomain(target); clean != "" {
					targets = append(targets, clean)
				}
			}
		}
		pos = rdataEnd
	}
	return targets
}

func extractMinTTL(pkt []byte) time.Duration {
	if len(pkt) < 12 {
		return 30 * time.Second
	}
	qd := int(binary.BigEndian.Uint16(pkt[4:6]))
	an := int(binary.BigEndian.Uint16(pkt[6:8]))
	pos := 12
	for i := 0; i < qd; i++ {
		_, next, err := DecodeName(pkt, pos)
		if err != nil || next+4 > len(pkt) {
			return 30 * time.Second
		}
		pos = next + 4
	}
	minTTL := uint32(0)
	for i := 0; i < an && i < 32; i++ {
		_, next, err := DecodeName(pkt, pos)
		if err != nil || next+10 > len(pkt) {
			break
		}
		ttl := binary.BigEndian.Uint32(pkt[next+4 : next+8])
		rdlen := int(binary.BigEndian.Uint16(pkt[next+8 : next+10]))
		if i == 0 || ttl < minTTL {
			minTTL = ttl
		}
		pos = next + 10 + rdlen
		if pos > len(pkt) {
			break
		}
	}
	if minTTL == 0 {
		return 30 * time.Second
	}
	if minTTL < 15 {
		return 15 * time.Second
	}
	if minTTL > 300 {
		return 300 * time.Second
	}
	return time.Duration(minTTL) * time.Second
}

func (s *Sinkhole) recordEvent(e Event) {
	s.mu.Lock()
	s.events[s.evNext] = e
	s.evNext++
	if s.evNext >= s.evCap {
		s.evNext = 0
		s.evFull = true
	}
	lf := s.logFile
	if lf != nil {
		if b, err := json.Marshal(e); err == nil {
			_, _ = lf.Write(append(b, '\n'))
		}
	}
	s.mu.Unlock()
}

// ParseQuestion extracts the first QNAME, QTYPE, and byte offset immediately
// following the question section from a raw RFC 1035 DNS message.
func ParseQuestion(pkt []byte) (domain string, qtype uint16, qend int, err error) {
	if len(pkt) < 12 {
		return "", 0, 0, errors.New("dns packet too short")
	}
	qdcount := binary.BigEndian.Uint16(pkt[4:6])
	if qdcount == 0 {
		return "", 0, 0, errors.New("no dns questions")
	}
	name, next, err := DecodeName(pkt, 12)
	if err != nil {
		return "", 0, 0, err
	}
	if next+4 > len(pkt) {
		return "", 0, 0, errors.New("truncated dns question")
	}
	qtype = binary.BigEndian.Uint16(pkt[next : next+2])
	return name, qtype, next + 4, nil
}

// DecodeName parses a DNS domain name with RFC 1035 compression pointer support
// and bounded jump depth to prevent pointer loops.
func DecodeName(pkt []byte, offset int) (string, int, error) {
	var labels []string
	pos := offset
	nextOffset := 0
	jumped := false
	jumps := 0

	for {
		if pos >= len(pkt) {
			return "", 0, errors.New("dns name out of bounds")
		}
		l := int(pkt[pos])
		if l == 0 {
			if !jumped {
				nextOffset = pos + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if pos+1 >= len(pkt) {
				return "", 0, errors.New("truncated dns compression pointer")
			}
			ptr := ((l & 0x3F) << 8) | int(pkt[pos+1])
			if ptr >= len(pkt) {
				return "", 0, errors.New("dns pointer out of bounds")
			}
			if !jumped {
				nextOffset = pos + 2
				jumped = true
			}
			pos = ptr
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("dns compression pointer loop")
			}
			continue
		}
		if l > 63 || pos+1+l > len(pkt) {
			return "", 0, errors.New("invalid dns label length")
		}
		labels = append(labels, string(pkt[pos+1:pos+1+l]))
		pos += 1 + l
	}
	return strings.Join(labels, "."), nextOffset, nil
}

// BuildQuery constructs a minimal RFC 1035 UDP query packet for tests and checks.
func BuildQuery(id uint16, domain string, qtype uint16) []byte {
	pkt := make([]byte, 12)
	binary.BigEndian.PutUint16(pkt[0:2], id)
	binary.BigEndian.PutUint16(pkt[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(pkt[4:6], 1)      // QDCOUNT=1
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if label == "" {
			continue
		}
		pkt = append(pkt, byte(len(label)))
		pkt = append(pkt, label...)
	}
	pkt = append(pkt, 0)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	pkt = append(pkt, tail[:]...)
	return pkt
}

// BuildSinkholeResponse crafts an immediate blocked DNS reply for query.
func BuildSinkholeResponse(query []byte, qtype uint16, qend int, mode string) []byte {
	resp := make([]byte, qend)
	copy(resp, query[:qend])
	rd := query[2] & 0x01
	resp[2] = 0x80 | rd
	if mode == "nxdomain" {
		resp[3] = 0x83
		binary.BigEndian.PutUint16(resp[6:8], 0)
		return resp
	}

	resp[3] = 0x80
	switch qtype {
	case TypeA:
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xC0, 0x0C)
		resp = append(resp, 0x00, 0x01)
		resp = append(resp, 0x00, 0x01)
		resp = append(resp, 0x00, 0x00, 0x00, 60)
		resp = append(resp, 0x00, 0x04)
		resp = append(resp, 0, 0, 0, 0)
	case TypeAAAA:
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xC0, 0x0C)
		resp = append(resp, 0x00, 28)
		resp = append(resp, 0x00, 0x01)
		resp = append(resp, 0x00, 0x00, 0x00, 60)
		resp = append(resp, 0x00, 16)
		resp = append(resp, make([]byte, 16)...)
	default:
		resp[3] = 0x83
		binary.BigEndian.PutUint16(resp[6:8], 0)
	}
	return resp
}

func buildServFail(query []byte, qend int) []byte {
	resp := make([]byte, qend)
	copy(resp, query[:qend])
	resp[2] = 0x80 | (query[2] & 0x01)
	resp[3] = 0x82
	return resp
}
