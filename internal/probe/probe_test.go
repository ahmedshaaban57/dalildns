package probe

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func reply(rcode int, answers ...string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion("x.corp.example.", dns.TypeA)
	m := new(dns.Msg)
	m.SetReply(q)
	m.Rcode = rcode
	for _, a := range answers {
		rr, err := dns.NewRR(a)
		if err != nil {
			panic(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func base(qtype string) Result {
	return Result{Schema: 1, ObservedAt: time.Unix(0, 0), Vantage: "v", Resolver: "r", QName: "x.corp.example.", QType: qtype, Answers: []Record{}}
}

func TestOutcomeClassification(t *testing.T) {
	cases := []struct {
		name string
		msg  *dns.Msg
		want Outcome
	}{
		{"answer", reply(dns.RcodeSuccess, "x.corp.example. 60 IN A 10.0.0.1"), OutcomeAnswer},
		{"NOERROR empty is NODATA, not NXDOMAIN", reply(dns.RcodeSuccess), OutcomeNoData},
		{"NXDOMAIN", reply(dns.RcodeNameError), OutcomeNXDomain},
		{"CNAME without target data is NODATA", reply(dns.RcodeSuccess, "x.corp.example. 60 IN CNAME y.corp.example."), OutcomeNoData},
		{"CNAME chain with data is an answer", reply(dns.RcodeSuccess, "x.corp.example. 60 IN CNAME y.corp.example.", "y.corp.example. 60 IN A 10.0.0.2"), OutcomeAnswer},
		{"SERVFAIL", reply(dns.RcodeServerFailure), OutcomeServFail},
		{"REFUSED", reply(dns.RcodeRefused), OutcomeRefused},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := FromMsg(base("A"), c.msg)
			if got.Outcome != c.want {
				t.Fatalf("outcome = %s, want %s", got.Outcome, c.want)
			}
		})
	}
}

func TestNoDataAndNXDomainKeepRCode(t *testing.T) {
	nd := FromMsg(base("A"), reply(dns.RcodeSuccess))
	nx := FromMsg(base("A"), reply(dns.RcodeNameError))
	if nd.RCode != "NOERROR" || nx.RCode != "NXDOMAIN" {
		t.Fatalf("rcodes = %q, %q", nd.RCode, nx.RCode)
	}
}

func TestTimeoutIsDistinctFromNegativeAnswers(t *testing.T) {
	// A UDP socket that never replies.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	p := Prober{Vantage: "v", Resolver: pc.LocalAddr().String(), Timeout: 100 * time.Millisecond}
	r := p.Query(context.Background(), "x.corp.example", "A")
	if r.Outcome != OutcomeTimeout {
		t.Fatalf("outcome = %s (%s), want timeout", r.Outcome, r.Error)
	}
	if r.RCode != "" {
		t.Fatalf("a timeout has no rcode, got %q", r.RCode)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("timeout observation should be valid: %v", err)
	}
}

func TestNormalizeIgnoresOrderCaseTTLAndSpelling(t *testing.T) {
	a := []Record{
		{Name: "API.corp.example", Type: "A", TTL: 10, Data: "10.0.0.2"},
		{Name: "api.corp.example.", Type: "A", TTL: 300, Data: "10.0.0.1"},
		{Name: "api.corp.example.", Type: "AAAA", TTL: 300, Data: "2001:DB8:0:0::1"},
	}
	b := []Record{
		{Name: "api.corp.example.", Type: "AAAA", TTL: 5, Data: "2001:db8::1"},
		{Name: "api.corp.example.", Type: "A", TTL: 5, Data: "10.0.0.1"},
		{Name: "api.corp.example.", Type: "A", TTL: 5, Data: "10.0.0.2"},
		{Name: "api.corp.example.", Type: "A", TTL: 5, Data: "10.0.0.2"}, // duplicate
	}
	na, nb := NormalizeAnswers(a), NormalizeAnswers(b)
	if len(na) != 3 || len(nb) != 3 {
		t.Fatalf("lengths %d %d: %v %v", len(na), len(nb), na, nb)
	}
	for i := range na {
		if na[i] != nb[i] {
			t.Fatalf("normalised answers differ: %v vs %v", na, nb)
		}
	}
	ra, rb := RawOrder(a), RawOrder(b)
	if ra[0] == rb[0] {
		t.Fatalf("raw order should be preserved and differ")
	}
}

func TestJSONLRoundTripAndValidation(t *testing.T) {
	r := FromMsg(base("A"), reply(dns.RcodeSuccess, "x.corp.example. 60 IN A 10.0.0.1"))
	var buf bytes.Buffer
	if err := WriteJSONL(&buf, []Result{r}); err != nil {
		t.Fatal(err)
	}
	got, err := ReadJSONL(&buf)
	if err != nil || len(got) != 1 || got[0].Answers[0].Data != "10.0.0.1" || got[0].Answers[0].TTL != 60 {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	bad := `{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"v","qname":"x.","qtype":"A","outcome":"answer","answers":[]}`
	if _, err := ReadJSONL(bytes.NewBufferString(bad)); err == nil {
		t.Fatal("answer outcome with no records should be rejected")
	}
	if _, err := ReadJSONL(bytes.NewBufferString(`{"vantage":"v"}`)); err == nil {
		t.Fatal("incomplete observation should be rejected")
	}
}
