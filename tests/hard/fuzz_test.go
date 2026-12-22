//go:build hard

package hard

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"

	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
)

func FuzzFromMsg(f *testing.F) {
	for _, hc := range HostileCases {
		q := new(dns.Msg)
		q.SetQuestion("victim.corp.example.", dns.TypeA)
		vm := new(dns.Msg)
		vm.SetReply(q)
		valid, _ := vm.Pack()
		for _, p := range hc.Build(q, valid) {
			f.Add(p)
		}
	}
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 5}, Target: "b.example."},
		&dns.MX{Hdr: dns.RR_Header{Name: "b.example.", Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 5}, Preference: 1, Mx: "m.example."}}
	m.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 5}, Ns: "n.", Mbox: "m.", Serial: 1}}
	m.SetEdns0(1232, true)
	if b, err := m.Pack(); err == nil {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var in dns.Msg
		if in.Unpack(raw) != nil {
			return
		}
		res := probe.FromMsg(probe.Result{QName: "a.example.", QType: "A", Answers: []probe.Record{}}, &in)
		if res.Outcome == "" {
			t.Fatalf("empty outcome for %x", raw)
		}
		if res.Outcome == probe.OutcomeAnswer && len(res.Answers) == 0 {
			t.Fatalf("answer outcome without answers for %x", raw)
		}
		probe.NormalizeAnswers(res.Answers)
		probe.Explain(res)
	})
}

func FuzzReadJSONL(f *testing.F) {
	f.Add([]byte(`{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"a","resolver":"127.0.0.1:53","qname":"x.example.","qtype":"A","outcome":"answer","answers":[{"name":"x.example.","type":"A","ttl":30,"data":"10.0.0.1"}],"latency_ms":1}` + "\n"))
	f.Add([]byte("# comment\n\n{}\n"))
	f.Add([]byte(`{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"a","qname":"x.","qtype":"A","outcome":"timeout","tries":2,"timeout_ms":500,"answers":[]}` + "\n"))
	f.Add([]byte(`{"outcome":"answer","answers":[]}`))
	f.Add([]byte("\x00\xff{{{"))
	f.Fuzz(func(t *testing.T, b []byte) {
		rs, err := probe.ReadJSONL(bytes.NewReader(b))
		if err != nil {
			return
		}
		for _, r := range rs {
			if r.Validate() != nil {
				t.Fatalf("ReadJSONL returned an invalid result: %+v", r)
			}
		}
	})
}

func FuzzPolicyParse(f *testing.F) {
	f.Add([]byte(splitPolicy))
	f.Add([]byte("ttl_tolerance_seconds: 5\nstale_reply_ttls: [0, 30, 1]\ncdn:\n  - {name: '*.cdn.example', type: A, reason: x}\n"))
	f.Add([]byte("vantages:\n  a: {edns_udp_size: 4096}\n"))
	f.Add([]byte("split_horizon:\n  - name: x\n    expected: {a: ['10.0.0.0/33'], b: ['x']}\n"))
	f.Add([]byte(": : :\n\t- ["))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := policy.Parse(b)
		if err != nil {
			return
		}
		p.Find("x.example.", "A")
		p.FindCDN("x.example.", "A")
		for i := range p.SplitHorizon {
			p.SplitHorizon[i].Check("a", []string{"10.0.0.1", "bad"})
		}
	})
}
