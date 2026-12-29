package probe

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestQueryPatiently(t *testing.T) {
	const try = 100 * time.Millisecond
	for name, c := range map[string]struct {
		wait  time.Duration
		lose  int32 // the first questions get no reply
		rcode int
		want  Outcome
	}{
		"quick":            {0, 0, dns.RcodeNameError, OutcomeNXDomain},
		"slower than once": {2 * try, 0, dns.RcodeNameError, OutcomeNXDomain},
		"two lost":         {2 * try, 2, dns.RcodeNameError, OutcomeNXDomain},
		"a late error":     {2 * try, 0, dns.RcodeServerFailure, OutcomeServFail},
		"never":            {0, 99, 0, OutcomeTimeout},
		"drops EDNS":       {0, -1, dns.RcodeNameError, OutcomeNXDomain},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			var asked atomic.Int32
			s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
				if asked.Add(1) <= c.lose || c.lose < 0 && q.IsEdns0() != nil {
					return
				}
				time.Sleep(c.wait)
				w.WriteMsg(new(dns.Msg).SetRcode(q, c.rcode))
			})}
			go s.ActivateAndServe()
			t.Cleanup(func() { s.Shutdown() })
			began := time.Now()
			r := Prober{Vantage: "r", Resolver: pc.LocalAddr().String(), Timeout: try, Tries: 2}.QueryPatiently(context.Background(), "x.example", "A")
			if r.Outcome != c.want {
				t.Errorf("outcome %s, want %s", r.Outcome, c.want)
			}
			if took := time.Since(began); took > 12*try {
				t.Errorf("took %s", took)
			}
			if c.want == OutcomeTimeout && asked.Load() != patientAsks+1 {
				t.Errorf("asked %d times, want %d", asked.Load(), patientAsks+1)
			}
		})
	}
}
