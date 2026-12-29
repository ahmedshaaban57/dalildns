package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Clock supplies observation timestamps. Real probes use the wall clock; the
// demo uses a simulated clock so that a sequence spanning several minutes runs
// instantly and reproducibly.
type Clock interface{ Now() time.Time }

// WallClock is the real clock, in UTC.
type WallClock struct{}

func (WallClock) Now() time.Time { return time.Now().UTC() }

// Prober sends queries to one resolver on behalf of one vantage point.
type Prober struct {
	Vantage  string
	Resolver string // host:port
	Timeout  time.Duration
	Clock    Clock
	// Source optionally pins the local address queries are sent from, e.g.
	// the VPN interface's address on a multi-homed host. Empty lets the OS
	// choose.
	Source string
	// UDPSize is the EDNS0 UDP payload size advertised. 0 means 1232 (the
	// DNS Flag Day 2020 value); -1 sends no EDNS (classic 512-byte limit).
	UDPSize int
	// NoRecurse sends queries with RD=0 ("cache snooping"): a resolver
	// answers only from what it already holds and does not fetch. How each
	// product answers a miss differs (see docs/rea-findings.md, F5).
	NoRecurse bool
	// Tries is how many UDP queries are sent, one after another, each
	// waiting Timeout, before giving up (like dig +tries). 0 means 2; 1 is
	// a single attempt. It stops at the first reply of any kind. The TCP
	// retry after a truncated answer is separate and unchanged.
	Tries int
	// CDRetry re-sends a query that got SERVFAIL once with the CD bit set,
	// to tell a DNSSEC validation failure (answers with CD=1) from a broken
	// upstream (still SERVFAIL). The command-line tools turn it on.
	CDRetry bool
	// OnResult, when set, is called with every finished observation, from the
	// goroutine that made it. The browser page uses it to show live progress.
	OnResult func(Result)
	// HTTP is used for DNS over HTTPS resolvers; nil means a shared client.
	HTTP *http.Client
	// TLS is used for DNS over TLS resolvers; nil means the computer's own list
	// of trusted authorities.
	TLS *tls.Config
	// NoPlainRetry turns off the extra plain-DNS query after a timeout.
	NoPlainRetry bool
	// SkipNX leaves this prober out of the missing-name check.
	SkipNX bool
}

// Query sends one recursive query and returns an observation. It never
// returns an error: transport failures become OutcomeTimeout or OutcomeError
// observations, because "we could not get an answer" is itself evidence.
func (p Prober) Query(ctx context.Context, qname, qtype string) Result {
	r := p.query(ctx, qname, qtype)
	if p.OnResult != nil {
		p.OnResult(r)
	}
	return r
}

func (p Prober) query(ctx context.Context, qname, qtype string) Result {
	clock := p.Clock
	if clock == nil {
		clock = WallClock{}
	}
	timeout := p.Timeout
	if timeout == 0 {
		timeout = 2 * time.Second
	}
	res := Result{
		Schema:   SchemaVersion,
		Vantage:  p.Vantage,
		Resolver: p.Resolver,
		Source:   p.Source,
		QName:    CanonicalName(qname),
		QType:    strings.ToUpper(qtype),
		Answers:  []Record{},
	}
	t, ok := dns.StringToType[res.QType]
	if !ok {
		res.ObservedAt = clock.Now()
		res.Outcome = OutcomeError
		res.Error = "unknown query type " + qtype
		return res
	}
	m := new(dns.Msg)
	m.SetQuestion(res.QName, t)
	m.RecursionDesired = !p.NoRecurse
	switch {
	case p.UDPSize == 0:
		m.SetEdns0(1232, false)
	case p.UDPSize > 0:
		m.SetEdns0(uint16(p.UDPSize), false)
	}
	if p.NoRecurse {
		res.Mode = ModeSnoop
	}

	encrypted := IsEncrypted(p.Resolver)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	ask := func(m *dns.Msg) (*dns.Msg, error) {
		if IsDoH(p.Resolver) {
			return exchangeHTTPS(ctx, p.HTTP, timeout, m, p.Resolver)
		}
		if encrypted {
			return exchangeTLS(ctx, p.TLS, timeout, m, p.Resolver)
		}
		return exchange(ctx, c, m, p.Resolver)
	}
	if encrypted && p.Source != "" {
		res.ObservedAt = clock.Now()
		res.Outcome = OutcomeError
		res.Error = "a source address cannot be used with encrypted DNS"
		return res
	}
	if p.Source != "" {
		ip := net.ParseIP(p.Source)
		if ip == nil {
			res.ObservedAt = clock.Now()
			res.Outcome = OutcomeError
			res.Error = "invalid source address " + p.Source
			return res
		}
		c.Dialer = &net.Dialer{Timeout: timeout, LocalAddr: &net.UDPAddr{IP: ip}}
	}
	res.ObservedAt = clock.Now()
	res.Transport = "udp"
	if IsDoH(p.Resolver) {
		res.Transport = "https"
	} else if encrypted {
		res.Transport = "tls"
	}
	res.TimeoutMS = int(timeout / time.Millisecond)
	tries := p.Tries
	if tries <= 0 {
		tries = 2
	}
	start := time.Now()
	var in *dns.Msg
	var err error
	for try := 1; try <= tries; try++ {
		in, err = ask(m)
		if try > 1 {
			res.Tries = try
		}
		if err == nil || !isTimeout(err) || ctx.Err() != nil {
			break
		}
	}
	if err != nil && isTimeout(err) && ctx.Err() == nil && p.UDPSize >= 0 && !encrypted && !p.NoPlainRetry {
		// Every EDNS try timed out. Some old routers and firewalls drop
		// queries that carry an OPT record: ask once more in plain DNS.
		plain := m.Copy()
		plain.Id = dns.Id()
		plain.Extra = nil
		if in2, err2 := exchange(ctx, c, plain, p.Resolver); err2 == nil && in2 != nil {
			in, err, m = in2, nil, plain
			res.EDNSFallback = true
		}
	}
	if err == nil && in != nil && in.Truncated && !encrypted {
		// Retry over TCP so large answers are not silently cut short.
		res.UDPTruncated = true
		n := len(in.Answer)
		res.UDPAnswerCount = &n
		c.Net = "tcp"
		res.Transport = "tcp"
		if p.Source != "" {
			c.Dialer = &net.Dialer{Timeout: timeout, LocalAddr: &net.TCPAddr{IP: net.ParseIP(p.Source)}}
		}
		in, err = exchange(ctx, c, m, p.Resolver)
		if err != nil {
			// Say that UDP did answer (hard-test BUG-5: a bare "EOF").
			err = fmt.Errorf("the UDP reply was cut short (TC bit) and the retry over TCP failed: %w", err)
		}
	}
	res.LatencyMS = float64(time.Since(start).Microseconds()) / 1000.0
	if res.EDNSFallback && err == nil && ctx.Err() == nil {
		// Lost packets look the same as dropped EDNS. Ask the EDNS question
		// again: any reply proves that nothing drops such questions.
		again := new(dns.Msg)
		again.SetQuestion(res.QName, t)
		again.RecursionDesired = !p.NoRecurse
		size := uint16(1232)
		if p.UDPSize > 0 {
			size = uint16(p.UDPSize)
		}
		again.SetEdns0(size, false)
		cu := &dns.Client{Net: "udp", Timeout: timeout}
		if p.Source != "" {
			cu.Dialer = &net.Dialer{Timeout: timeout, LocalAddr: &net.UDPAddr{IP: net.ParseIP(p.Source)}}
		}
		in2, err2 := exchange(ctx, cu, again, p.Resolver)
		res.EDNSAnswered = err2 == nil && in2 != nil
	}
	if err != nil {
		if isTimeout(err) {
			res.Outcome = OutcomeTimeout
		} else {
			res.Outcome = OutcomeError
		}
		res.Error = err.Error()
		return res
	}
	res = FromMsg(res, in)
	if p.CDRetry && res.Outcome == OutcomeServFail && !m.CheckingDisabled {
		res.CDRetryOutcome = cdRetry(ask, m, res.QType)
	}
	return res
}

// cdRetry sends m again with CD=1 and reports the outcome.
func cdRetry(ask func(*dns.Msg) (*dns.Msg, error), m *dns.Msg, qtype string) Outcome {
	m2 := m.Copy()
	m2.Id = dns.Id()
	m2.CheckingDisabled = true
	in, err := ask(m2)
	if err != nil || in == nil {
		if isTimeout(err) {
			return OutcomeTimeout
		}
		return OutcomeError
	}
	return FromMsg(Result{QType: qtype, Answers: []Record{}}, in).Outcome
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded)
}

// FromMsg fills the response fields of base from a DNS message.
func FromMsg(base Result, in *dns.Msg) Result {
	base.RCode = dns.RcodeToString[in.Rcode]
	ra := in.RecursionAvailable
	base.RA = &ra
	base.EDE = edeFrom(in)
	for _, f := range []struct {
		on   bool
		name string
	}{{in.Response, "qr"}, {in.Authoritative, "aa"}, {in.Truncated, "tc"}, {in.RecursionDesired, "rd"},
		{in.RecursionAvailable, "ra"}, {in.AuthenticatedData, "ad"}, {in.CheckingDisabled, "cd"}} {
		if f.on {
			base.Flags = append(base.Flags, f.name)
		}
	}
	for _, rr := range in.Answer {
		base.Answers = append(base.Answers, recordFromRR(rr))
	}
	for _, rr := range in.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			base.Authority = &SOA{Zone: CanonicalName(soa.Hdr.Name), Serial: soa.Serial, TTL: soa.Hdr.Ttl, Minimum: soa.Minttl}
		}
	}
	switch in.Rcode {
	case dns.RcodeSuccess:
		// A CNAME whose target has no record of the queried type is also
		// NODATA: the chain resolved, but ended in nothing of this type.
		if hasType(base.Answers, base.QType) {
			base.Outcome = OutcomeAnswer
		} else {
			base.Outcome = OutcomeNoData
		}
	case dns.RcodeNameError:
		base.Outcome = OutcomeNXDomain
	case dns.RcodeServerFailure:
		base.Outcome = OutcomeServFail
	case dns.RcodeRefused:
		base.Outcome = OutcomeRefused
	default:
		base.Outcome = OutcomeError
	}
	return base
}

func hasType(rs []Record, t string) bool {
	for _, r := range rs {
		if strings.EqualFold(r.Type, t) {
			return true
		}
	}
	return false
}

func recordFromRR(rr dns.RR) Record {
	h := rr.Header()
	rec := Record{Name: CanonicalName(h.Name), Type: dns.TypeToString[h.Rrtype], TTL: h.Ttl}
	switch v := rr.(type) {
	case *dns.A:
		a, _ := netip.AddrFromSlice(v.A.To4())
		rec.Data = a.String()
	case *dns.AAAA:
		a, _ := netip.AddrFromSlice(v.AAAA)
		rec.Data = a.String()
	case *dns.CNAME:
		rec.Data = CanonicalName(v.Target)
	default:
		// Strip the header from the presentation format, keep the rdata.
		full := rr.String()
		hdr := h.String()
		rec.Data = strings.TrimSpace(strings.TrimPrefix(full, hdr))
	}
	return rec
}
