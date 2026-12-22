package probe

import (
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Strict reply checks (hard-test BUG-2..BUG-4): only a complete response to
// the question that was asked is believed.
func TestCheckReply(t *testing.T) {
	q := new(dns.Msg)
	q.SetQuestion("victim.corp.example.", dns.TypeA)
	good := new(dns.Msg)
	good.SetReply(q)
	good.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "victim.corp.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.0.0.1")}}
	pack := func(m *dns.Msg) []byte {
		b, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cases := []struct {
		name string
		raw  func() []byte
		want string // "" = accepted
	}{
		{"valid", func() []byte { return pack(good) }, ""},
		{"garbage after", func() []byte { return append(pack(good), 1, 2, 3) }, "3 unexpected bytes"},
		{"more answers announced", func() []byte { b := pack(good); binary.BigEndian.PutUint16(b[6:], 5); return b }, "announces 5 answers but only 1"},
		{"query not response", func() []byte { m := good.Copy(); m.Response = false; return pack(m) }, "QR bit is 0"},
		{"other question", func() []byte { m := good.Copy(); m.Question[0].Name = "other.example."; return pack(m) }, "different question"},
		{"refused without question", func() []byte { m := new(dns.Msg); m.SetRcode(q, dns.RcodeRefused); m.Question = nil; return pack(m) }, ""},
		{"no question", func() []byte { m := good.Copy(); m.Question = nil; return pack(m) }, "0 questions"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := c.raw()
			in := new(dns.Msg)
			err := in.Unpack(raw)
			if err == nil {
				err = checkReply(q, in, raw)
			}
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("valid reply rejected: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("got %v, want error containing %q", err, c.want)
			}
		})
	}
}
