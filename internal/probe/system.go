package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

// AdapterDNS is one network adapter's DNS servers, as Windows reports them.
type AdapterDNS struct {
	Name        string // friendly name, e.g. "Wi-Fi"
	Description string // driver description, e.g. "VMware Virtual Ethernet Adapter for VMnet8"
	Up          bool
	Metric      uint32 // IPv4 interface metric; Windows prefers the lowest
	// Index is the adapter's IPv6 interface index. A link-local IPv6 DNS
	// server (fe80::/10) is only reachable through the adapter that
	// listed it, so it is dialled as fe80::1%Index.
	Index uint32
	// IfIndex is the adapter's IPv4 interface index; on Windows it is the
	// same number, used when Index is 0.
	IfIndex uint32
	Servers []net.IP
	// ServerZones, when set, holds the scope id Windows reported with each
	// server (same order as Servers). It wins over Index for link-local
	// servers.
	ServerZones []uint32
	// Gateways are the adapter's default gateways (its router), as
	// "ipconfig" shows them under "Default Gateway".
	Gateways []net.IP
}

// zoneFor returns the interface index a link-local server of adapter a is
// reached through: the scope id Windows reported with it, else the
// adapter's IPv6 index, else its IPv4 index.
func (a AdapterDNS) zoneFor(i int) uint32 {
	if i >= 0 && i < len(a.ServerZones) && a.ServerZones[i] != 0 {
		return a.ServerZones[i]
	}
	if a.Index != 0 {
		return a.Index
	}
	return a.IfIndex
}

// Candidate is one DNS server this computer is configured to use, in the
// order dnsrel tries them.
type Candidate struct {
	Addr    string // host:port; link-local IPv6 carries its zone, e.g. [fe80::1%12]:53
	Adapter string // adapter (Windows) or source file (Unix) that lists it
	Note    string // why it is ranked where it is, for the plain-language output
}

func (c Candidate) String() string {
	s := c.Addr
	if c.Adapter != "" {
		s += " (" + c.Adapter
		if c.Note != "" {
			s += ", " + c.Note
		}
		s += ")"
	} else if c.Note != "" {
		s += " (" + c.Note + ")"
	}
	return s
}

// virtualHints mark adapters made by virtual machine, container and capture
// software. They often list no route to the real network, and a query sent
// through one (as in a Windows report where an unscoped fe80::1 left through
// "VMware Network Adapter VMnet8") never arrives. VPN adapters (TAP,
// WireGuard, AnyConnect, ...) are deliberately not listed: on a VPN its
// resolver is the one that matters.
var virtualHints = []string{"vmware", "vmnet", "virtualbox", "host-only", "hyper-v", "vethernet",
	"wsl", "docker", "npcap", "loopback", "virtual ethernet adapter for vmnet"}

// IsVirtualAdapter reports whether an adapter looks like a virtual machine,
// container or capture adapter rather than a real network connection.
func IsVirtualAdapter(name, description string) bool {
	s := strings.ToLower(name + " " + description)
	for _, h := range virtualHints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// RankAdapterResolvers lists every usable DNS server of the connected
// adapters, in the order dnsrel tries them:
//  1. real adapters before virtual-machine and container adapters;
//  2. lower interface metric first (Windows' own preference; a VPN usually
//     has the lowest);
//  3. within an adapter, IPv4 servers first, then global IPv6, then
//     link-local IPv6 (which needs the adapter's interface index as zone).
//
// It skips disconnected adapters and the fec0:0:0:ffff::1-3 placeholders
// Windows lists when no IPv6 DNS server is configured.
func RankAdapterResolvers(adapters []AdapterDNS) []Candidate {
	type ranked struct {
		c                     Candidate
		virtual, metric, fam  uint32
		adapterPos, serverPos int
	}
	_, siteLocal, _ := net.ParseCIDR("fec0::/10")
	var rs []ranked
	seen := map[string]bool{}
	for ai, a := range adapters {
		if !a.Up {
			continue
		}
		virtual := IsVirtualAdapter(a.Name, a.Description)
		for si, ip := range a.Servers {
			if ip == nil || ip.IsUnspecified() || siteLocal.Contains(ip) {
				continue
			}
			r := ranked{metric: a.Metric, adapterPos: ai, serverPos: si}
			r.c.Adapter = a.Name
			host := ip.String()
			var notes []string
			switch {
			case ip.To4() != nil:
				r.fam = 0
			case ip.IsLinkLocalUnicast():
				r.fam = 2
				if z := a.zoneFor(si); z != 0 {
					host += "%" + strconv.FormatUint(uint64(z), 10)
					notes = append(notes, "link-local IPv6, sent through this adapter")
				} else {
					// Never dial a link-local address without an interface:
					// Windows then picks one itself, possibly a VMware
					// adapter where nothing answers. Try it through each
					// real connected adapter instead.
					for _, o := range adapters {
						z := o.zoneFor(-1)
						if !o.Up || z == 0 || IsVirtualAdapter(o.Name, o.Description) {
							continue
						}
						c := ranked{metric: a.Metric, adapterPos: ai, serverPos: si, fam: 2}
						if virtual {
							c.virtual = 1
						}
						c.c = Candidate{Addr: net.JoinHostPort(host+"%"+strconv.FormatUint(uint64(z), 10), "53"), Adapter: a.Name,
							Note: "link-local IPv6, tried through " + o.Name}
						if !seen[c.c.Addr] {
							seen[c.c.Addr] = true
							rs = append(rs, c)
						}
					}
					r.fam = 3 // the unscoped address only as a last resort
					notes = append(notes, "link-local IPv6, adapter unknown, tried last")
				}
			default:
				r.fam = 1
			}
			if virtual {
				r.virtual = 1
				notes = append(notes, "virtual adapter, tried last")
			}
			r.c.Addr = net.JoinHostPort(host, "53")
			r.c.Note = strings.Join(notes, "; ")
			if seen[r.c.Addr] {
				continue
			}
			seen[r.c.Addr] = true
			rs = append(rs, r)
		}
	}
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.virtual != b.virtual {
			return a.virtual < b.virtual
		}
		if a.metric != b.metric {
			return a.metric < b.metric
		}
		if a.adapterPos != b.adapterPos {
			return a.adapterPos < b.adapterPos
		}
		if a.fam != b.fam {
			return a.fam < b.fam
		}
		return a.serverPos < b.serverPos
	})
	out := make([]Candidate, len(rs))
	for i, r := range rs {
		out[i] = r.c
	}
	return out
}

// errNoResolver is returned when the computer lists no usable DNS server.
var errNoResolver = errors.New("no connected network adapter has a DNS server; give -resolver HOST:PORT")

// PickAdapterResolver returns the first server RankAdapterResolvers would
// try, and its adapter.
func PickAdapterResolver(adapters []AdapterDNS) (string, string, error) {
	cs := RankAdapterResolvers(adapters)
	if len(cs) == 0 {
		return "", "", errNoResolver
	}
	return cs[0].Addr, cs[0].Adapter, nil
}

// RankServers orders resolv.conf-style servers: IPv4 first, then global
// IPv6, then link-local IPv6, keeping the file's order within each group.
func RankServers(servers []string, port, source string) []Candidate {
	type ranked struct {
		c   Candidate
		fam int
	}
	var rs []ranked
	seen := map[string]bool{}
	for _, s := range servers {
		host, zone, _ := strings.Cut(s, "%")
		ip := net.ParseIP(host)
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		r := ranked{c: Candidate{Addr: net.JoinHostPort(s, port), Adapter: source}}
		switch {
		case ip.To4() != nil:
		case ip.IsLinkLocalUnicast():
			r.fam = 2
			if zone == "" {
				r.c.Note = "link-local IPv6 without an interface; may not be reachable"
			}
		default:
			r.fam = 1
		}
		if seen[r.c.Addr] {
			continue
		}
		seen[r.c.Addr] = true
		rs = append(rs, r)
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].fam < rs[j].fam })
	out := make([]Candidate, len(rs))
	for i, r := range rs {
		out[i] = r.c
	}
	return out
}

// SystemResolver returns the first DNS server SystemResolvers lists.
func SystemResolver() (string, error) {
	cs, err := SystemResolvers()
	if err != nil {
		return "", err
	}
	if len(cs) == 0 {
		return "", errNoResolver
	}
	return cs[0].Addr, nil
}

// Attempt is one try of one candidate while looking for a DNS server that
// answers.
type Attempt struct {
	Candidate Candidate
	Result    Result
}

// Responded reports whether a DNS server sent any reply at all. A timeout
// or a network error means the server could not be reached; any DNS
// response code (even SERVFAIL or REFUSED) means it could.
func Responded(r Result) bool {
	switch r.Outcome {
	case OutcomeTimeout:
		return false
	case OutcomeError:
		return r.RCode != ""
	}
	return true
}

// FirstResponding asks each candidate in turn for qname/qtype with the
// settings of base (timeout, EDNS, RD bit, source) and stops at the first
// that replies. It returns every attempt made; the last one is the
// responding server, unless ok is false.
func FirstResponding(ctx context.Context, base Prober, cands []Candidate, qname, qtype string) (attempts []Attempt, ok bool) {
	for _, c := range cands {
		p := base
		p.Resolver = c.Addr
		r := p.Query(ctx, qname, qtype)
		attempts = append(attempts, Attempt{Candidate: c, Result: r})
		if Responded(r) {
			return attempts, true
		}
		if ctx.Err() != nil {
			break
		}
	}
	return attempts, false
}

// Explain describes one observation in one plain-English line, for people
// who do not read DNS: what was asked, of whom, and what came back.
func Explain(r Result) string {
	who := r.Resolver
	q := strings.TrimSuffix(r.QName, ".") + " (" + r.QType + ")"
	ms := fmt.Sprintf("%.0f ms", r.LatencyMS)
	switch r.Outcome {
	case OutcomeAnswer:
		var vals []string
		for _, a := range r.Answers {
			v := a.Data
			if a.Type == "CNAME" {
				v = "alias " + strings.TrimSuffix(v, ".")
			}
			vals = append(vals, v)
		}
		return fmt.Sprintf("OK: %s answered %s in %s: %s", who, q, ms, strings.Join(vals, ", "))
	case OutcomeNoData:
		return fmt.Sprintf("OK: %s answered in %s: %s exists but has no %s record", who, ms, strings.TrimSuffix(r.QName, "."), r.QType)
	case OutcomeNXDomain:
		return fmt.Sprintf("OK: %s answered in %s: %s does not exist (NXDOMAIN)", who, ms, strings.TrimSuffix(r.QName, "."))
	case OutcomeServFail:
		return fmt.Sprintf("PROBLEM: %s replied SERVFAIL for %s: it is reachable but could not look the name up", who, q)
	case OutcomeRefused:
		return fmt.Sprintf("PROBLEM: %s replied REFUSED for %s: it is reachable but will not answer this computer", who, q)
	case OutcomeTimeout:
		return fmt.Sprintf("NO REPLY: %s did not answer %s within the time limit", who, q)
	}
	if r.RCode != "" {
		return fmt.Sprintf("PROBLEM: %s replied %s for %s", who, r.RCode, q)
	}
	return fmt.Sprintf("NO REPLY: could not reach %s for %s: %s", who, q, r.Error)
}

// NoServerMessage is the plain-language explanation printed when none of
// this computer's DNS servers replied.
func NoServerMessage(attempts []Attempt, qname string, timeout time.Duration) string {
	var b strings.Builder
	fmt.Fprintf(&b, "None of this computer's DNS servers replied.\n")
	fmt.Fprintf(&b, "dnsrel asked each one for %s and waited %s:\n", strings.TrimSuffix(qname, "."), timeout)
	for i, a := range attempts {
		why := "no reply (timeout)"
		if a.Result.Outcome != OutcomeTimeout {
			why = "could not send: " + a.Result.Error
		}
		fmt.Fprintf(&b, "  %d. %s: %s\n", i+1, a.Candidate, why)
	}
	b.WriteString(`What this usually means:
  - the computer is offline, or the Wi-Fi / cable has no internet right now;
  - a VPN, antivirus or firewall blocks DNS to these servers;
  - the router's DNS service is not working.
What to try:
  - open a web page; if it does not load either, fix the connection first;
  - try again with a longer wait:     dnsrel probe -vantage this-pc -timeout 5s example.com
  - ask one server directly:          dnsrel probe -vantage this-pc -resolver 1.1.1.1:53 example.com
  - see the DNS servers Windows uses: ipconfig /all   (lines "DNS Servers")
`)
	return b.String()
}

// Gateway is the IPv4 default gateway (home or office router) of one adapter.
type Gateway struct {
	IP      string
	Adapter string
	Note    string
}

// RankGateways lists the IPv4 default gateways of the connected adapters,
// best first: real adapters before virtual-machine and container adapters
// (VMware's VMnet8 lists a NAT gateway such as 192.168.x.2 that is not the
// router), then lower interface metric, then the order Windows lists them.
// IPv6 gateways are left out on purpose: a link-local fe80:: router address
// only works with the right interface, which is what broke the laptop probe.
func RankGateways(adapters []AdapterDNS) []Gateway {
	type ranked struct {
		g               Gateway
		virtual, metric uint32
		pos             int
	}
	var rs []ranked
	seen := map[string]bool{}
	for ai, a := range adapters {
		if !a.Up {
			continue
		}
		virtual := IsVirtualAdapter(a.Name, a.Description)
		for _, ip := range a.Gateways {
			v4 := ip.To4()
			if v4 == nil || v4.IsUnspecified() || seen[v4.String()] {
				continue
			}
			seen[v4.String()] = true
			r := ranked{g: Gateway{IP: v4.String(), Adapter: a.Name}, metric: a.Metric, pos: ai}
			if virtual {
				r.virtual = 1
				r.g.Note = "virtual adapter, probably not your router"
			}
			rs = append(rs, r)
		}
	}
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.virtual != b.virtual {
			return a.virtual < b.virtual
		}
		if a.metric != b.metric {
			return a.metric < b.metric
		}
		return a.pos < b.pos
	})
	out := make([]Gateway, len(rs))
	for i, r := range rs {
		out[i] = r.g
	}
	return out
}

// errNoGateway is returned when no connected adapter has an IPv4 gateway.
var errNoGateway = errors.New("no connected network adapter has an IPv4 default gateway")

// ParseProcNetRoute reads Linux /proc/net/route and returns the gateways of
// the default routes (destination 0.0.0.0/0), lowest metric first.
func ParseProcNetRoute(table string) []Gateway {
	type ranked struct {
		g      Gateway
		metric uint64
	}
	var rs []ranked
	seen := map[string]bool{}
	for i, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue // header, short line or not a default route
		}
		gw, err := strconv.ParseUint(f[2], 16, 32)
		if err != nil || gw == 0 {
			continue
		}
		metric, _ := strconv.ParseUint(f[6], 10, 32)
		// The file stores addresses in host (little-endian) byte order.
		ip := net.IPv4(byte(gw), byte(gw>>8), byte(gw>>16), byte(gw>>24)).String()
		if seen[ip] {
			continue
		}
		seen[ip] = true
		rs = append(rs, ranked{Gateway{IP: ip, Adapter: f[0]}, metric})
	}
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].metric < rs[j].metric })
	out := make([]Gateway, len(rs))
	for i, r := range rs {
		out[i] = r.g
	}
	return out
}
