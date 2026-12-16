package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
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
	CacheHits      int64         `json:"cache_hits"`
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

// Sinkhole is a zero-dependency RFC 1035 UDP DNS forwarder and telemetry blocker.
type Sinkhole struct {
	upstream   string
	mode       string // "zero" or "nxdomain"
	extraBlock map[string]bool

	total   atomic.Int64
	blocked atomic.Int64
	hits    atomic.Int64

	mu      sync.Mutex
	counts  map[string]int64
	cache   map[string]cacheItem
	events  []Event
	evNext  int
	evFull  bool
	evCap   int
	timeout time.Duration
}

// NewSinkhole constructs a DNS sinkhole forwarding allowed queries to upstream.
// mode must be "zero" (0.0.0.0 / ::) or "nxdomain".
func NewSinkhole(upstream, mode string, extraDomains []string) *Sinkhole {
	if upstream == "" {
		upstream = "1.1.1.1:53"
	}
	if mode != "nxdomain" {
		mode = "zero"
	}
	extra := make(map[string]bool, len(extraDomains))
	for _, d := range extraDomains {
		clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if clean != "" {
			extra[clean] = true
		}
	}
	return &Sinkhole{
		upstream:   upstream,
		mode:       mode,
		extraBlock: extra,
		counts:     make(map[string]int64),
		cache:      make(map[string]cacheItem),
		events:     make([]Event, 128),
		evCap:      128,
		timeout:    2 * time.Second,
	}
}

// ShouldBlock checks whether domain matches built-in telemetry rules or extraBlock.
func (s *Sinkhole) ShouldBlock(domain string) (bool, intel.Info) {
	d := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if d == "" {
		return false, intel.Info{}
	}
	cur := d
	for {
		if s.extraBlock[cur] {
			return true, intel.Info{Category: intel.CategoryTelemetry, Vendor: "Custom", Rule: cur, Severity: "high"}
		}
		dot := strings.IndexByte(cur, '.')
		if dot < 0 || dot+1 >= len(cur) {
			break
		}
		cur = cur[dot+1:]
	}
	info := intel.Classify(d)
	return info.Category == intel.CategoryTelemetry, info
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
		CacheHits:      s.hits.Load(),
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

// HandlePacket parses a raw DNS query, blocks telemetry domains locally, or
// forwards allowed queries upstream with a bounded TTL cache.
func (s *Sinkhole) HandlePacket(query []byte, client string) []byte {
	domain, qtype, qend, err := ParseQuestion(query)
	if err != nil {
		return nil
	}

	s.total.Add(1)
	block, info := s.ShouldBlock(domain)
	s.recordEvent(Event{
		Timestamp: time.Now().UTC(),
		Domain:    domain,
		QType:     qtype,
		Blocked:   block,
		Vendor:    info.Vendor,
		Rule:      info.Rule,
		Client:    client,
	})

	if block {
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
		return cached
	}
	s.mu.Unlock()

	resp, err := s.forwardUDP(query)
	if err != nil {
		return buildServFail(query, qend)
	}

	if len(resp) >= 12 {
		s.mu.Lock()
		if len(s.cache) > 4096 {
			s.cache = make(map[string]cacheItem)
		}
		store := make([]byte, len(resp))
		copy(store, resp)
		s.cache[cacheKey] = cacheItem{resp: store, exp: now.Add(30 * time.Second)}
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

func (s *Sinkhole) recordEvent(e Event) {
	s.mu.Lock()
	s.events[s.evNext] = e
	s.evNext++
	if s.evNext >= s.evCap {
		s.evNext = 0
		s.evFull = true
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
	// QR=1, AA=0, TC=0, RD=1, RA=1
	rd := query[2] & 0x01
	resp[2] = 0x80 | rd
	if mode == "nxdomain" {
		resp[3] = 0x83 // RA=1, RCODE=3 (NXDOMAIN)
		binary.BigEndian.PutUint16(resp[6:8], 0)
		return resp
	}

	resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
	switch qtype {
	case TypeA:
		binary.BigEndian.PutUint16(resp[6:8], 1) // ANCOUNT=1
		resp = append(resp, 0xC0, 0x0C)          // pointer to QNAME
		resp = append(resp, 0x00, 0x01)          // TYPE A
		resp = append(resp, 0x00, 0x01)          // CLASS IN
		resp = append(resp, 0x00, 0x00, 0x00, 60)
		resp = append(resp, 0x00, 0x04) // RDLENGTH 4
		resp = append(resp, 0, 0, 0, 0) // 0.0.0.0
	case TypeAAAA:
		binary.BigEndian.PutUint16(resp[6:8], 1)
		resp = append(resp, 0xC0, 0x0C)
		resp = append(resp, 0x00, 28) // TYPE AAAA
		resp = append(resp, 0x00, 0x01)
		resp = append(resp, 0x00, 0x00, 0x00, 60)
		resp = append(resp, 0x00, 16)
		resp = append(resp, make([]byte, 16)...) // ::
	default:
		// Return NXDOMAIN for HTTPS/SVCB/other types so clients fail fast.
		resp[3] = 0x83
		binary.BigEndian.PutUint16(resp[6:8], 0)
	}
	return resp
}

func buildServFail(query []byte, qend int) []byte {
	resp := make([]byte, qend)
	copy(resp, query[:qend])
	resp[2] = 0x80 | (query[2] & 0x01)
	resp[3] = 0x82 // SERVFAIL
	return resp
}
