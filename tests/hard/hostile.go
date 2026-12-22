//go:build hard

package hard

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// HostileCase names one malformed-response behaviour.
type HostileCase struct {
	Name string
	// Build returns the UDP reply bytes for a parsed query and the packed
	// valid reply; nil means "send nothing".
	Build func(q *dns.Msg, valid []byte) [][]byte
	// TCP selects the TCP behaviour: "" (no TCP listener), "closed" (accept
	// and close), "shortbody" (announce 65535 bytes, send 10, close).
	TCP string
}

func hdr(b []byte, mut func(h []byte)) []byte {
	c := append([]byte(nil), b...)
	mut(c)
	return c
}

// rawAnswer builds a reply for q with one hand-made answer record section.
func rawReply(q *dns.Msg, ancount uint16, answer []byte) []byte {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = nil
	b, _ := m.Pack()
	binary.BigEndian.PutUint16(b[6:8], ancount)
	return append(b, answer...)
}

// HostileCases is the list of malformed replies H5 requires.
var HostileCases = []HostileCase{
	{Name: "empty-packet", Build: func(q *dns.Msg, v []byte) [][]byte { return [][]byte{{}} }},
	{Name: "two-byte-packet", Build: func(q *dns.Msg, v []byte) [][]byte { return [][]byte{v[:2]} }},
	{Name: "header-only", Build: func(q *dns.Msg, v []byte) [][]byte { return [][]byte{v[:12]} }},
	{Name: "wrong-message-id", Build: func(q *dns.Msg, v []byte) [][]byte {
		return [][]byte{hdr(v, func(h []byte) { h[0] ^= 0xFF; h[1] ^= 0xFF })}
	}},
	{Name: "qr-is-0", Build: func(q *dns.Msg, v []byte) [][]byte {
		return [][]byte{hdr(v, func(h []byte) { h[2] &^= 0x80 })}
	}},
	{Name: "wrong-question-name", Build: func(q *dns.Msg, v []byte) [][]byte {
		m := new(dns.Msg)
		m.SetQuestion("other.example.", dns.TypeA)
		m.Id = q.Id
		m.Response = true
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "other.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("10.9.9.9")}}
		b, _ := m.Pack()
		return [][]byte{b}
	}},
	{Name: "compression-pointer-loop", Build: func(q *dns.Msg, v []byte) [][]byte {
		m := new(dns.Msg)
		m.SetReply(q)
		b, _ := m.Pack()
		off := len(b) // answer name starts here: pointer to itself
		ans := []byte{0xC0, byte(off), 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 1}
		return [][]byte{rawReply(q, 1, ans)}
	}},
	{Name: "compression-pointer-past-end", Build: func(q *dns.Msg, v []byte) [][]byte {
		ans := []byte{0xC0, 0xFF, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 1}
		return [][]byte{rawReply(q, 1, ans)}
	}},
	{Name: "rdlength-past-end", Build: func(q *dns.Msg, v []byte) [][]byte {
		ans := []byte{0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 100, 10, 0, 0, 1}
		return [][]byte{rawReply(q, 1, ans)}
	}},
	{Name: "answer-count-larger-than-present", Build: func(q *dns.Msg, v []byte) [][]byte {
		ans := []byte{0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 10, 0, 0, 1}
		return [][]byte{rawReply(q, 5, ans)}
	}},
	{Name: "a-record-3-byte-rdata", Build: func(q *dns.Msg, v []byte) [][]byte {
		ans := []byte{0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 3, 10, 0, 0}
		return [][]byte{rawReply(q, 1, ans)}
	}},
	{Name: "garbage-after-message", Build: func(q *dns.Msg, v []byte) [][]byte {
		m := new(dns.Msg)
		m.SetReply(q)
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("10.0.0.1")}}
		b, _ := m.Pack()
		return [][]byte{append(b, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4)}
	}},
	{Name: "tc-then-tcp-65535-short-body", TCP: "shortbody", Build: func(q *dns.Msg, v []byte) [][]byte {
		return [][]byte{hdr(v, func(h []byte) { h[2] |= 0x02 })}
	}},
	{Name: "tc-with-tcp-closed", TCP: "closed", Build: func(q *dns.Msg, v []byte) [][]byte {
		return [][]byte{hdr(v, func(h []byte) { h[2] |= 0x02 })}
	}},
}

// StartHostile runs the hostile server for one case on addr (UDP, and TCP
// when the case needs it) and stops it when the test ends.
func StartHostile(t *testing.T, addr string, hc HostileCase) {
	t.Helper()
	u, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { u.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, c, err := u.ReadFrom(buf)
			if err != nil {
				return
			}
			var q dns.Msg
			if q.Unpack(buf[:n]) != nil || len(q.Question) == 0 {
				continue
			}
			vm := new(dns.Msg)
			vm.SetReply(&q)
			vm.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("10.0.0.1")}}
			valid, _ := vm.Pack()
			for _, pkt := range hc.Build(&q, valid) {
				u.WriteTo(pkt, c)
			}
		}
	}()
	if hc.TCP == "" {
		return
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if hc.TCP == "shortbody" {
					c.SetReadDeadline(time.Now().Add(time.Second))
					lenb := make([]byte, 2)
					c.Read(lenb)
					c.Write([]byte{0xFF, 0xFF, 1, 2, 3, 4, 5, 6, 7, 8})
					time.Sleep(100 * time.Millisecond)
				}
			}()
		}
	}()
}
