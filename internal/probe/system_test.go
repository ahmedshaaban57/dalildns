package probe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// On Windows "-resolver system" must pick the adapter Windows prefers:
// connected, lowest metric, real server (not the fec0:: placeholders).
func TestPickAdapterResolver(t *testing.T) {
	ips := func(s ...string) []net.IP {
		var out []net.IP
		for _, x := range s {
			out = append(out, net.ParseIP(x))
		}
		return out
	}
	adapters := []AdapterDNS{
		{Name: "Wi-Fi", Up: true, Metric: 35, Servers: ips("192.168.1.1")},
		{Name: "Bluetooth", Up: false, Metric: 5, Servers: ips("10.0.0.1")},
		{Name: "Corp VPN", Up: true, Metric: 1, Servers: ips("fec0:0:0:ffff::1", "172.16.0.53")},
	}
	addr, name, err := PickAdapterResolver(adapters)
	if err != nil || addr != "172.16.0.53:53" || name != "Corp VPN" {
		t.Fatalf("got %s %s %v, want 172.16.0.53:53 from Corp VPN", addr, name, err)
	}
	addr, _, _ = PickAdapterResolver(adapters[:2])
	if addr != "192.168.1.1:53" {
		t.Fatalf("without VPN got %s, want the Wi-Fi resolver", addr)
	}
	if _, _, err := PickAdapterResolver(adapters[1:2]); err == nil {
		t.Fatal("a disconnected adapter was used")
	}
	addr, _, _ = PickAdapterResolver([]AdapterDNS{{Name: "Ethernet", Up: true, Servers: ips("2001:db8::53")}})
	if addr != "[2001:db8::53]:53" {
		t.Fatalf("IPv6 server: %s", addr)
	}
}

// The laptop report of 2026-12-15: Wi-Fi listed the router's link-local
// fe80::1 before its IPv4 server, and VMware's VMnet8 adapter was up too.
// "dnsrel probe" sent to the unscoped fe80::1, Windows sent it out through
// VMnet8, and it timed out. The ranking must try IPv4 first, scope the
// link-local server to the adapter that listed it, and put virtual
// adapters last even when their metric is lower.
func TestRankAdapterResolversLaptop(t *testing.T) {
	adapters := []AdapterDNS{
		{Name: "VMware Network Adapter VMnet8", Description: "VMware Virtual Ethernet Adapter for VMnet8", Up: true, Metric: 10, Index: 19,
			Servers: []net.IP{net.ParseIP("192.168.80.2")}},
		{Name: "Wi-Fi", Description: "Intel(R) Wi-Fi 6 AX201 160MHz", Up: true, Metric: 35, Index: 12,
			Servers: []net.IP{net.ParseIP("fe80::1"), net.ParseIP("2001:db8::53"), net.ParseIP("192.168.1.1"), net.ParseIP("fec0:0:0:ffff::1")}},
		{Name: "Ethernet", Up: false, Metric: 5, Servers: []net.IP{net.ParseIP("10.0.0.1")}},
	}
	var got []string
	for _, c := range RankAdapterResolvers(adapters) {
		got = append(got, c.Addr+" "+c.Adapter)
	}
	want := []string{
		"192.168.1.1:53 Wi-Fi",
		"[2001:db8::53]:53 Wi-Fi",
		"[fe80::1%12]:53 Wi-Fi",
		"192.168.80.2:53 VMware Network Adapter VMnet8",
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("order:\n got %q\nwant %q", got, want)
	}
	// The scoped address must be dialable as written.
	if a, err := net.ResolveUDPAddr("udp", "[fe80::1%12]:53"); err != nil || a.Zone != "12" {
		t.Fatalf("scoped link-local address does not parse: %v %v", a, err)
	}
	// A link-local server whose adapter index is unknown is kept, last in
	// its adapter, and flagged.
	cs := RankAdapterResolvers([]AdapterDNS{{Name: "Wi-Fi", Up: true, Servers: []net.IP{net.ParseIP("fe80::1")}}})
	if len(cs) != 1 || cs[0].Addr != "[fe80::1]:53" || !strings.Contains(cs[0].Note, "adapter unknown") {
		t.Fatalf("unscoped link-local: %+v", cs)
	}
	// The same server listed by two adapters is tried once.
	dup := RankAdapterResolvers([]AdapterDNS{
		{Name: "A", Up: true, Metric: 1, Servers: []net.IP{net.ParseIP("1.1.1.1")}},
		{Name: "B", Up: true, Metric: 2, Servers: []net.IP{net.ParseIP("1.1.1.1")}},
	})
	if len(dup) != 1 || dup[0].Adapter != "A" {
		t.Fatalf("duplicate: %+v", dup)
	}
}

func TestIsVirtualAdapter(t *testing.T) {
	for _, c := range []struct {
		name, desc string
		want       bool
	}{
		{"VMware Network Adapter VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", true},
		{"VirtualBox Host-Only Network", "VirtualBox Host-Only Ethernet Adapter", true},
		{"vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter", true},
		{"Wi-Fi", "Intel(R) Wi-Fi 6 AX201 160MHz", false},
		{"Ethernet", "Realtek PCIe GbE Family Controller", false},
		{"OpenVPN TAP-Windows6", "TAP-Windows Adapter V9", false},
		{"Corp", "WireGuard Tunnel", false},
	} {
		if got := IsVirtualAdapter(c.name, c.desc); got != c.want {
			t.Errorf("%s / %s: %v, want %v", c.name, c.desc, got, c.want)
		}
	}
}

func TestRankServersIPv4First(t *testing.T) {
	cs := RankServers([]string{"fe80::1%eth0", "2001:db8::53", "192.168.1.1", "0.0.0.0"}, "53", "/etc/resolv.conf")
	var got []string
	for _, c := range cs {
		got = append(got, c.Addr)
	}
	want := "192.168.1.1:53|[2001:db8::53]:53|[fe80::1%eth0]:53"
	if strings.Join(got, "|") != want {
		t.Fatalf("got %q, want %s", got, want)
	}
}

// FirstResponding must move past a server that never replies to the next
// one, and report every attempt; with no replying server it says so.
func TestFirstRespondingFallsBack(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close() // receives and never answers
	srv, addr := startResponder(t)
	defer srv.Shutdown()

	cands := []Candidate{{Addr: silent.LocalAddr().String(), Adapter: "VMnet8"}, {Addr: addr, Adapter: "Wi-Fi"}}
	base := Prober{Vantage: "this-pc", Timeout: 300 * time.Millisecond}
	attempts, ok := FirstResponding(context.Background(), base, cands, "example.com", "A")
	if !ok || len(attempts) != 2 || attempts[0].Result.Outcome != OutcomeTimeout || attempts[1].Result.Outcome != OutcomeAnswer {
		t.Fatalf("ok=%v attempts=%+v", ok, attempts)
	}
	if attempts[1].Result.Resolver != addr {
		t.Fatalf("answer attributed to %s, want %s", attempts[1].Result.Resolver, addr)
	}
	if line := Explain(attempts[1].Result); !strings.HasPrefix(line, "OK: "+addr) || !strings.Contains(line, "93.184.215.14") {
		t.Fatalf("explain: %s", line)
	}

	attempts, ok = FirstResponding(context.Background(), base, cands[:1], "example.com", "A")
	if ok || len(attempts) != 1 {
		t.Fatalf("silent-only: ok=%v %+v", ok, attempts)
	}
	msg := NoServerMessage(attempts, "example.com.", base.Timeout)
	for _, s := range []string{"None of this computer's DNS servers replied", "1. " + cands[0].Addr + " (VMnet8): no reply (timeout)", "ipconfig /all", "-timeout 5s"} {
		if !strings.Contains(msg, s) {
			t.Errorf("message lacks %q:\n%s", s, msg)
		}
	}
	if !strings.HasPrefix(Explain(attempts[0].Result), "NO REPLY") {
		t.Fatalf("explain timeout: %s", Explain(attempts[0].Result))
	}
}

func TestRespondedCountsAnyDNSReply(t *testing.T) {
	for _, c := range []struct {
		r    Result
		want bool
	}{
		{Result{Outcome: OutcomeAnswer}, true},
		{Result{Outcome: OutcomeServFail, RCode: "SERVFAIL"}, true},
		{Result{Outcome: OutcomeError, RCode: "FORMERR"}, true},
		{Result{Outcome: OutcomeError, Error: "connection refused"}, false},
		{Result{Outcome: OutcomeTimeout}, false},
	} {
		if Responded(c.r) != c.want {
			t.Errorf("%+v: want %v", c.r, c.want)
		}
	}
}

func startResponder(t *testing.T) (*dns.Server, string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 300 IN A 93.184.215.14")
		m.Answer = append(m.Answer, rr)
		w.WriteMsg(m)
	})
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { close(started) }}
	go srv.ActivateAndServe()
	<-started
	return srv, pc.LocalAddr().String()
}

// A link-local DNS server is never dialled without an interface. The zone
// comes from the scope id Windows stored with the server, else the
// adapter's IPv6 index, else its IPv4 index; if none is known, the server
// is tried through each real connected adapter, never a virtual one.
func TestLinkLocalAlwaysScoped(t *testing.T) {
	ll := []net.IP{net.ParseIP("fe80::1")}
	addrs := func(cs []Candidate) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Addr)
		}
		return strings.Join(out, "|")
	}
	if got := addrs(RankAdapterResolvers([]AdapterDNS{{Name: "Wi-Fi", Up: true, Index: 12, Servers: ll, ServerZones: []uint32{9}}})); got != "[fe80::1%9]:53" {
		t.Errorf("scope id from Windows: %s", got)
	}
	if got := addrs(RankAdapterResolvers([]AdapterDNS{{Name: "Wi-Fi", Up: true, IfIndex: 7, Servers: ll}})); got != "[fe80::1%7]:53" {
		t.Errorf("IPv4 index fallback: %s", got)
	}
	got := addrs(RankAdapterResolvers([]AdapterDNS{
		{Name: "Wi-Fi", Up: true, Metric: 35, Servers: ll},
		{Name: "VMware Network Adapter VMnet8", Up: true, Metric: 10, Index: 19},
		{Name: "Ethernet", Up: true, Metric: 25, Index: 4},
		{Name: "Bluetooth", Up: false, Index: 6},
	}))
	if got != "[fe80::1%4]:53|[fe80::1]:53" {
		t.Errorf("unknown zone: %s, want Ethernet's zone, then the unscoped address as a last resort, never VMnet8's", got)
	}
}
