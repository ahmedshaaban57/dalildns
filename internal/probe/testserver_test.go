package probe

import (
	"net"
	"sync"
	"testing"

	"github.com/miekg/dns"
)

// testServer is a tiny UDP DNS server whose behaviour per query is chosen by
// the test. handler returns nil to stay silent.
type testServer struct {
	Addr string
	mu   sync.Mutex
	log  []*dns.Msg // every query received, in order
}

func startTestServer(t *testing.T, handler func(n int, req *dns.Msg) *dns.Msg) *testServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{Addr: pc.LocalAddr().String()}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			ts.mu.Lock()
			ts.log = append(ts.log, req.Copy())
			n := len(ts.log)
			ts.mu.Unlock()
			if resp := handler(n, req); resp != nil {
				w.WriteMsg(resp)
			}
		})}
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	return ts
}

// Queries returns a copy of the queries received so far.
func (ts *testServer) Queries() []*dns.Msg {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return append([]*dns.Msg(nil), ts.log...)
}

func answerA(req *dns.Msg, addr string) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	rr, _ := dns.NewRR(req.Question[0].Name + " 60 IN A " + addr)
	m.Answer = append(m.Answer, rr)
	return m
}

func rcodeReply(req *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.Rcode = rcode
	return m
}
