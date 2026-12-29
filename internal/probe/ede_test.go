package probe

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestEDE(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("a.example.", dns.TypeA)
	m.Response, m.Rcode = true, dns.RcodeNameError
	if r := FromMsg(Result{QType: "A"}, m); r.EDE != nil || r.Filtered() || r.EDEText() != "" {
		t.Errorf("no EDE: %+v", r.EDE)
	}
	m.SetEdns0(1232, false)
	m.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{}}
	if r := FromMsg(Result{QType: "A"}, m); r.EDE != nil {
		t.Errorf("an empty \"other error\" is not a reason: %+v", r.EDE)
	}
	m.IsEdns0().Option = nil
	add := func(code uint16, text string) {
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_EDE{InfoCode: code, ExtraText: text})
	}
	add(6, "bad\x1b[31m sig\u202e"+strings.Repeat("é", 500))
	r := FromMsg(Result{QType: "A"}, m)
	if r.Filtered() || len(r.EDE) != 1 || strings.ContainsAny(r.EDE[0].Text, "\x1b\u202e") || len([]rune(r.EDE[0].Text)) != 200 {
		t.Errorf("%+v", r.EDE)
	}
	add(17, "")
	if r = FromMsg(Result{QType: "A"}, m); !r.Filtered() || !strings.Contains(r.EDEText(), "Filtered (EDE 17)") {
		t.Errorf("%+v %s", r.EDE, r.EDEText())
	}
	for code, want := range map[uint16]bool{14: false, 15: true, 16: true, 17: true, 18: false, 999: false} {
		if got := (Result{EDE: []EDE{{Code: code}}}).Filtered(); got != want {
			t.Errorf("code %d: filtered %v", code, got)
		}
	}
	for range 10 {
		add(1, "")
	}
	if r = FromMsg(Result{QType: "A"}, m); len(r.EDE) != 4 {
		t.Errorf("%d reasons kept", len(r.EDE))
	}
}
