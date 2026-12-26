package dns

import (
	"testing"
)

func FuzzParseQuestion(f *testing.F) {
	f.Add(BuildQuery(1, "example.com", TypeA))
	f.Add(BuildQuery(2, "vortex.data.microsoft.com", TypeAAAA))
	f.Add([]byte{0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		_, _, _, _ = ParseQuestion(pkt)
	})
}

func FuzzDecodeName(f *testing.F) {
	f.Add(BuildQuery(1, "a.b.c.d.example.org", TypeA), 12)
	f.Add([]byte{0xC0, 0x00}, 0)
	f.Fuzz(func(t *testing.T, pkt []byte, off int) {
		if off < 0 || off > len(pkt) {
			return
		}
		_, _, _ = DecodeName(pkt, off)
	})
}

func FuzzSinkholeHandlePacket(f *testing.F) {
	f.Add(BuildQuery(7, "vortex.data.microsoft.com", TypeA))
	f.Add(BuildQuery(8, "telemetry.mozilla.org", TypeAAAA))
	f.Add([]byte{0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, pkt []byte) {
		sh := NewSinkhole("127.0.0.1:1", "zero", nil)
		_ = sh.HandlePacket(pkt, "127.0.0.1:5000")
	})
}
