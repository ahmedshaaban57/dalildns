package probe

import (
	"context"
	"net"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Behaviour that scripts/mutate.py showed no test was watching.

// A reply that is cut short over UDP is fetched again, whole, over TCP.
func TestCutShortReplyIsAskedOverTCP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp", l.Addr().String())
	if err != nil {
		t.Skip("the UDP port is taken")
	}
	var mu sync.Mutex
	var over []string
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		mu.Lock()
		over = append(over, w.LocalAddr().Network())
		mu.Unlock()
		m := answerA(q, "10.0.0.1")
		if w.LocalAddr().Network() == "udp" {
			m.Truncated = true
		} else {
			rr, _ := dns.NewRR("big.example. 60 IN A 10.0.0.2")
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	for _, s := range []*dns.Server{{Listener: l, Handler: h}, {PacketConn: pc, Handler: h}} {
		go s.ActivateAndServe()
		t.Cleanup(func() { s.Shutdown() })
	}
	r := Prober{Vantage: "v", Resolver: l.Addr().String(), Timeout: time.Second}.Query(context.Background(), "big.example", "A")
	mu.Lock()
	defer mu.Unlock()
	if r.Outcome != OutcomeAnswer || len(r.Answers) != 2 || !r.UDPTruncated || *r.UDPAnswerCount != 1 || r.Transport != "tcp" || !reflect.DeepEqual(over, []string{"udp", "tcp"}) {
		t.Errorf("%v %+v", over, r)
	}
}

func TestReadJSONLSkipsCommentsAndNamesTheBadLine(t *testing.T) {
	const ok = `{"schema":1,"observed_at":"2026-12-12T09:00:00Z","vantage":"a","resolver":"127.0.0.1:53","qname":"x.","qtype":"A","outcome":"nxdomain","answers":[]}`
	rs, err := ReadJSONL(strings.NewReader("# saved\n\n" + ok + "\n\n# more\n" + ok + "\n"))
	if err != nil || len(rs) != 2 {
		t.Errorf("%d results, %v", len(rs), err)
	}
	if _, err = ReadJSONL(strings.NewReader("# saved\n" + ok + "\n{oops\n")); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("error %v, want it to name line 3", err)
	}
}

// Records of another name or type are kept in the comparison, not dropped.
func TestStrayRecordsStayVisible(t *testing.T) {
	rec := func(n, typ, d string) Record { return Record{Name: n, Type: typ, Data: d} }
	r := Result{QName: "a.example.", QType: "A", Outcome: OutcomeAnswer, Answers: []Record{rec("a.example.", "CNAME", "b.example."), rec("b.example.", "A", "10.0.0.1")}}
	if got := EffectiveAnswers(r); len(got) != 1 || got[0] != "A a.example. 10.0.0.1" {
		t.Errorf("alias: %+v", got)
	}
	r.Answers = append(r.Answers, rec("evil.example.", "A", "6.6.6.6"))
	if got := EffectiveAnswers(r); len(got) != 3 {
		t.Errorf("stray: %+v", got)
	}
}

func TestHostsEntriesReadsTheRealFile(t *testing.T) {
	b, err := os.ReadFile(HostsPath())
	if err != nil {
		t.Skip("no readable hosts file here")
	}
	want, _ := ParseHosts(strings.NewReader(string(b)), []string{"localhost"})
	if got, err := HostsEntries([]string{"localhost"}); err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("%v, %v; want %v", got, err, want)
	}
}
