//go:build hard

package hard

import (
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// FaultProxy is a UDP+TCP proxy in front of a real resolver. It can drop a
// fraction of UDP packets (each direction independently, seeded so a run is
// repeatable), delay replies, drop all UDP, or drop NXDOMAIN replies only.
// TCP is relayed untouched unless DropTCP is set.
type FaultProxy struct {
	Listen, Upstream string
	Loss             float64       // probability each UDP packet (query or reply) is dropped
	Delay            time.Duration // added before each UDP reply is sent back
	DropAllUDP       bool
	DropNXDOMAIN     bool // drop replies whose rcode is NXDOMAIN
	DropTCP          bool
	Seed             int64

	mu                   sync.Mutex
	rng                  *rand.Rand
	udp                  net.PacketConn
	tcp                  net.Listener
	QueriesIn, Forwarded atomic.Int64
	Dropped              atomic.Int64
}

func (p *FaultProxy) drop() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rng.Float64() < p.Loss
}

// StartFaultProxy starts the proxy and stops it when the test ends.
func StartFaultProxy(t *testing.T, p *FaultProxy) *FaultProxy {
	t.Helper()
	if p.Seed == 0 {
		p.Seed = 1
	}
	p.rng = rand.New(rand.NewSource(p.Seed))
	var err error
	if p.udp, err = net.ListenPacket("udp", p.Listen); err != nil {
		t.Fatal(err)
	}
	if p.tcp, err = net.Listen("tcp", p.Listen); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.udp.Close(); p.tcp.Close() })
	go p.serveUDP()
	go p.serveTCP()
	return p
}

func (p *FaultProxy) serveUDP() {
	buf := make([]byte, 65535)
	for {
		n, client, err := p.udp.ReadFrom(buf)
		if err != nil {
			return
		}
		p.QueriesIn.Add(1)
		pkt := append([]byte(nil), buf[:n]...)
		if p.DropAllUDP || p.drop() {
			p.Dropped.Add(1)
			continue
		}
		go p.relay(pkt, client)
	}
}

func (p *FaultProxy) relay(pkt []byte, client net.Addr) {
	c, err := net.Dial("udp", p.Upstream)
	if err != nil {
		return
	}
	defer c.Close()
	c.Write(pkt)
	c.SetReadDeadline(time.Now().Add(3 * time.Second))
	reply := make([]byte, 65535)
	n, err := c.Read(reply)
	if err != nil {
		return
	}
	reply = reply[:n]
	p.Forwarded.Add(1)
	if p.DropNXDOMAIN {
		var m dns.Msg
		if m.Unpack(reply) == nil && m.Rcode == dns.RcodeNameError {
			p.Dropped.Add(1)
			return
		}
	}
	if p.drop() {
		p.Dropped.Add(1)
		return
	}
	if p.Delay > 0 {
		time.Sleep(p.Delay)
	}
	p.udp.WriteTo(reply, client)
}

func (p *FaultProxy) serveTCP() {
	for {
		c, err := p.tcp.Accept()
		if err != nil {
			return
		}
		if p.DropTCP {
			c.Close()
			continue
		}
		go func() {
			defer c.Close()
			u, err := net.Dial("tcp", p.Upstream)
			if err != nil {
				return
			}
			defer u.Close()
			go io.Copy(u, c)
			io.Copy(c, u)
		}()
	}
}
