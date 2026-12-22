package sim

import (
	"bytes"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"dnsrel/internal/probe"
)

func bytesReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

// FakeClock is a manually advanced clock shared by simulators and probes.
type FakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func NewFakeClock(t time.Time) *FakeClock { return &FakeClock{t: t.UTC()} }

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	c.t = t.UTC()
	c.mu.Unlock()
}

type cacheEntry struct {
	rrs      []dns.RR // TTLs hold the original TTL
	cachedAt time.Time
	ttl      uint32
}

// Resolver is a simulated caching recursive resolver: on a cache miss it
// "fetches" from its configured view, caches the RRset for its TTL, and
// reports the remaining TTL on cache hits, like a real recursive resolver.
type Resolver struct {
	Def   ResolverDef
	Zone  string
	Clock probe.Clock

	mu     sync.Mutex
	cache  map[string]cacheEntry
	drop   map[string]bool
	fail   map[string]bool
	badsig map[string]bool
	seq    map[string]int // next index per sequence key

	srv    *dns.Server
	tcpSrv *dns.Server
	addr   string
}

// NewResolver builds a simulator from its definition.
func NewResolver(def ResolverDef, zone string, clock probe.Clock) (*Resolver, error) {
	r := &Resolver{Def: def, Zone: probe.CanonicalName(zone), Clock: clock,
		cache: map[string]cacheEntry{}, drop: map[string]bool{},
		fail: map[string]bool{}, badsig: map[string]bool{}}
	for _, d := range def.ServFail {
		r.fail[probe.CanonicalName(d)] = true
	}
	for _, d := range def.DNSSECBroken {
		r.badsig[probe.CanonicalName(d)] = true
	}
	for _, d := range def.Drop {
		r.drop[probe.CanonicalName(d)] = true
	}
	for _, s := range def.CacheSeed {
		var rrs []dns.RR
		for _, d := range s.Data {
			rr, err := makeRR(s.Name, s.Type, s.TTL, d)
			if err != nil {
				return nil, err
			}
			rrs = append(rrs, rr)
		}
		r.cache[key(s.Name, s.Type)] = cacheEntry{rrs: rrs, cachedAt: s.CachedAt, ttl: s.TTL}
	}
	return r, nil
}

func key(name, typ string) string { return probe.CanonicalName(name) + "|" + strings.ToUpper(typ) }

func makeRR(name, typ string, ttl uint32, data string) (dns.RR, error) {
	return dns.NewRR(probe.CanonicalName(name) + " " + strconv.FormatUint(uint64(ttl), 10) + " IN " + strings.ToUpper(typ) + " " + data)
}

// Start listens on 127.0.0.1 on an ephemeral port, UDP and TCP (same port
// number), so truncated UDP answers can be retried over TCP like with a
// real resolver.
func (r *Resolver) Start() error {
	var pc net.PacketConn
	var ln net.Listener
	var err error
	listen := r.Def.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	// Windows reserves TCP port ranges (Hyper-V, WinNAT) that UDP's
	// ephemeral ports fall into, so alternate: UDP first, then TCP first.
	for attempt := 0; attempt < 40; attempt++ {
		if attempt%2 == 0 || r.Def.Listen != "" {
			pc, err = net.ListenPacket("udp", listen)
			if err != nil {
				return err
			}
			ln, err = net.Listen("tcp", pc.LocalAddr().String())
			if err == nil {
				break
			}
			pc.Close()
			continue
		}
		ln, err = net.Listen("tcp", listen)
		if err != nil {
			return err
		}
		pc, err = net.ListenPacket("udp", ln.Addr().String())
		if err == nil {
			break
		}
		ln.Close()
	}
	if err != nil {
		return err
	}
	r.addr = pc.LocalAddr().String()
	started := make(chan struct{}, 2)
	notify := func() { started <- struct{}{} }
	r.srv = &dns.Server{PacketConn: pc, Handler: r, NotifyStartedFunc: notify}
	r.tcpSrv = &dns.Server{Listener: ln, Handler: r, NotifyStartedFunc: notify}
	go r.srv.ActivateAndServe()
	go r.tcpSrv.ActivateAndServe()
	<-started
	<-started
	return nil
}

// Addr is the host:port the simulator listens on.
func (r *Resolver) Addr() string { return r.addr }

// Stop shuts the simulator down.
func (r *Resolver) Stop() {
	if r.srv != nil {
		r.srv.Shutdown()
	}
	if r.tcpSrv != nil {
		r.tcpSrv.Shutdown()
	}
}

// ServeDNS implements dns.Handler.
func (r *Resolver) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	if len(req.Question) != 1 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		w.WriteMsg(m)
		return
	}
	resp := r.Resolve(req)
	if resp == nil {
		return // simulate a resolver that never answers
	}
	if w.RemoteAddr().Network() == "udp" {
		size := dns.MinMsgSize
		if opt := req.IsEdns0(); opt != nil {
			size = int(opt.UDPSize())
		}
		resp.Truncate(size) // sets TC when the answer does not fit
	}
	w.WriteMsg(resp)
}

// Resolve answers a query, or returns nil to simulate no response.
func (r *Resolver) Resolve(req *dns.Msg) *dns.Msg {
	q := req.Question[0]
	name := probe.CanonicalName(q.Name)
	typ := dns.TypeToString[q.Qtype]
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true

	if r.drop[name] || (r.Def.DropEDNS && req.IsEdns0() != nil) {
		return nil
	}
	if r.fail[name] || (r.badsig[name] && !req.CheckingDisabled) {
		m.Rcode = dns.RcodeServerFailure
		return m
	}
	if !dns.IsSubDomain(r.Zone, name) {
		m.Rcode = dns.RcodeRefused
		return m
	}
	now := r.Clock.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	k := key(name, typ)
	for _, sq := range r.Def.Sequences {
		if key(sq.Name, sq.Type) != k || len(sq.Data) == 0 {
			continue
		}
		if r.seq == nil {
			r.seq = map[string]int{}
		}
		i := r.seq[k]
		r.seq[k] = i + 1
		if sq.Cycle {
			i %= len(sq.Data)
		} else if i >= len(sq.Data) {
			i = len(sq.Data) - 1
		}
		rr, err := makeRR(sq.Name, sq.Type, sq.TTL, sq.Data[i])
		if err != nil {
			m.Rcode = dns.RcodeServerFailure
			return m
		}
		m.Answer = append(m.Answer, rr)
		return m
	}
	if e, ok := r.cache[k]; ok {
		age := uint32(now.Sub(e.cachedAt) / time.Second)
		if now.Sub(e.cachedAt) >= 0 && age < e.ttl {
			for _, rr := range e.rrs {
				c := dns.Copy(rr)
				c.Header().Ttl = e.ttl - age
				m.Answer = append(m.Answer, c)
			}
			return m
		}
		delete(r.cache, k)
	}

	// Cache miss: fetch from the view as it is at "now", following CNAMEs.
	var chain, rrs []dns.RR
	nameExists := false
	minTTL := uint32(0)
	cur := name
	for depth := 0; depth < 8; depth++ {
		found, exists, cname, err := r.lookup(cur, typ, now)
		if err != nil {
			m.Rcode = dns.RcodeServerFailure
			return m
		}
		if depth == 0 {
			nameExists = exists
		}
		if len(found) > 0 {
			rrs = found
			break
		}
		if cname == nil || typ == "CNAME" {
			break
		}
		chain = append(chain, cname)
		cur = probe.CanonicalName(cname.(*dns.CNAME).Target)
		if !dns.IsSubDomain(r.Zone, cur) {
			break
		}
	}
	for _, rr := range append(append([]dns.RR(nil), chain...), rrs...) {
		if minTTL == 0 || rr.Header().Ttl < minTTL {
			minTTL = rr.Header().Ttl
		}
	}
	var answer []dns.RR
	if strings.EqualFold(r.Def.CNAMEOrder, "last") {
		answer = append(append(answer, rrs...), chain...)
	} else {
		answer = append(append(answer, chain...), rrs...)
	}
	switch {
	case len(answer) > 0:
		for _, rr := range answer {
			rr.Header().Ttl = minTTL
		}
		r.cache[k] = cacheEntry{rrs: answer, cachedAt: now, ttl: minTTL}
		m.Answer = append(m.Answer, answer...)
		if len(rrs) == 0 {
			m.Ns = append(m.Ns, r.soa()) // chain ends in NODATA
		}
	case nameExists:
		m.Ns = append(m.Ns, r.soa()) // NOERROR / NODATA
	case r.Def.DropMissing:
		return nil
	case r.Def.NXRewrite != "" && typ == "A":
		rr, err := makeRR(name, "A", 60, r.Def.NXRewrite)
		if err != nil {
			m.Rcode = dns.RcodeServerFailure
			return m
		}
		m.Answer = append(m.Answer, rr)
	default:
		m.Rcode = dns.RcodeNameError
		m.Ns = append(m.Ns, r.soa())
	}
	return m
}

// lookup returns the records of typ at name in the current view, whether
// the name exists at all, and its CNAME if it has one.
func (r *Resolver) lookup(name, typ string, now time.Time) (rrs []dns.RR, exists bool, cname dns.RR, err error) {
	for _, rd := range r.Def.Records {
		if probe.CanonicalName(rd.Name) != name || !active(rd, now) {
			continue
		}
		exists = true
		rr, e := makeRR(rd.Name, rd.Type, rd.TTL, rd.Data)
		if e != nil {
			return nil, true, nil, e
		}
		if strings.EqualFold(rd.Type, typ) {
			rrs = append(rrs, rr)
		} else if strings.EqualFold(rd.Type, "CNAME") {
			cname = rr
		}
	}
	return rrs, exists, cname, nil
}

func (r *Resolver) soa() dns.RR {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: r.Zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:      "ns1." + r.Zone,
		Mbox:    "hostmaster." + r.Zone,
		Serial:  r.Def.Serial,
		Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
	}
}

func active(rd RecordDef, now time.Time) bool {
	if rd.From != nil && now.Before(*rd.From) {
		return false
	}
	if rd.Until != nil && !now.Before(*rd.Until) {
		return false
	}
	return true
}
