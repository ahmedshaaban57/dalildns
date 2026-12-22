//go:build hard

package hard

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const zoneHead = `$ORIGIN corp.example.
$TTL 30
@ IN SOA ns1 hostmaster 2026120801 3600 600 86400 10
@ IN NS ns1
ns1 IN A 10.10.0.2
`

// startSplitAuth starts CoreDNS serving corp.example with a VPN view for
// clients from vpnSrc and an office view for everyone else.
func startSplitAuth(t *testing.T, b block, vpnSrc string) string {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "office.zone"), zoneHead+"intranet IN A 10.10.0.20\nmail IN A 10.10.0.80\n")
	write(t, filepath.Join(dir, "vpn.zone"), zoneHead+"intranet IN A 172.16.0.20\nmail IN A 10.10.0.80\n")
	cf := fmt.Sprintf(`corp.example.:%d {
    bind %s
    view vpn {
        expr incidr(client_ip(), '%s/32')
    }
    file %s/vpn.zone corp.example
}
corp.example.:%d {
    bind %s
    file %s/office.zone corp.example
}
`, labPort, b.IP(1), vpnSrc, dir, labPort, b.IP(1), dir)
	write(t, filepath.Join(dir, "Corefile"), cf)
	start(t, tool(t, "coredns"), "-conf", filepath.Join(dir, "Corefile"), "-dns.port", fmt.Sprint(labPort))
	waitDNS(t, b.Addr(1), "mail.corp.example")
	return dir
}

const splitPolicy = `vantages:
  office: {description: office view}
  vpn: {description: vpn view}
split_horizon:
  - name: intranet.corp.example
    type: A
    reason: VPN users reach the intranet through the VPN reverse proxy.
    owner: network-team
    expected:
      office: [10.10.0.0/24]
      vpn: [172.16.0.20]
`

func TestH1_SplitHorizonDeclared(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	startSplitAuth(t, b, b.IP(3))
	pol := write(t, filepath.Join(t.TempDir(), "p.yaml"), splitPolicy)
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"office=" + b.Addr(1) + "@" + b.IP(2), "vpn=" + b.Addr(1) + "@" + b.IP(3)},
		Policy:   pol, Names: []string{"intranet.corp.example", "mail.corp.example"}, NXZone: "corp.example",
	})
	wantClass(t, rep, "intranet.corp.example", "DECLARED_SPLIT_HORIZON", "")
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	oracle(t, obs, nil)
}

func TestH1_SplitHorizonUndeclared(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	startSplitAuth(t, b, b.IP(3))
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"office=" + b.Addr(1) + "@" + b.IP(2), "vpn=" + b.Addr(1) + "@" + b.IP(3)},
		Names:    []string{"intranet.corp.example", "mail.corp.example"}, NXZone: "corp.example",
	})
	wantClass(t, rep, "intranet.corp.example", "UNEXPECTED_DIFFERENCE", "HIGH")
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	oracle(t, obs, nil)
}

var _ = os.Getenv
var _ = strings.TrimSpace
var _ = time.Second

const basicRecords = "wiki 6 IN A 10.10.0.50\nmail 30 IN A 10.10.0.80\n"

func TestH1_StaleCache(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	startUnbound(t, b, 2, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	// Unbound .2 caches wiki=10.10.0.50 (TTL 6); the record then changes.
	dir := t.TempDir()
	obs := filepath.Join(dir, "obs.jsonl")
	if _, _, code := run(t, 20*time.Second, "probe", "-vantage", "stale", "-resolver", b.Addr(2), "-out", filepath.Join(dir, "pre.jsonl"), "wiki.corp.example"); code != 0 {
		t.Fatal("prewarm failed")
	}
	auth.Set(t, 2026120802, "wiki 6 IN A 10.10.0.51\nmail 30 IN A 10.10.0.80\n")
	time.Sleep(2200 * time.Millisecond)
	rep, _ := check(t, CheckOpts{
		Vantages: []string{"stale=" + b.Addr(2), "fresh=" + b.Addr(3)},
		Names:    []string{"wiki.corp.example", "mail.corp.example"}, NXZone: "corp.example",
		Count: 9, Interval: "1s", Out: obs,
	})
	f := wantClass(t, rep, "wiki.corp.example", "RESOLVED_STALE_CACHE_LIKELY", "LOW")
	if f != nil {
		t.Logf("summary: %s", f.Summary)
	}
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	oracle(t, obs, dynamicSkip{"wiki.corp.example": true})
}

// A TTL of 30 after a TTL-3 name expired is Unbound's stale signature. With a
// pause long enough after the last fresh answer the product recognises it.
func TestH1_ServeStale(t *testing.T) { serveStale(t, 6*time.Second) }

// Same, but the first stale answer comes only 1.5 s after the copy expired,
// inside the 2 s TTL tolerance. TTL 30 can never be a fresh copy of a TTL-3
// record, so the label must be the same. (BUG-1 if it is not.)
func TestH1_ServeStaleJustAfterExpiry(t *testing.T) { serveStale(t, 3500*time.Millisecond) }

func serveStale(t *testing.T, pause time.Duration) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, "stale 3 IN A 10.10.0.60\n")
	su := "    serve-expired: yes\n    serve-expired-ttl: 3600\n    serve-expired-client-timeout: 0\n"
	for h := 2; h <= 3; h++ {
		startUnbound(t, b, h, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}, Extra: su})
	}
	dir := t.TempDir()
	obs := filepath.Join(dir, "obs.jsonl")
	vs := []string{"a=" + b.Addr(2), "b=" + b.Addr(3)}
	// Round 1 with the upstream up: a fresh answer and a countdown.
	check(t, CheckOpts{Vantages: vs, Names: []string{"stale.corp.example"}, Count: 2, Interval: "1s", Out: obs})
	auth.Proc.Stop()
	time.Sleep(pause) // TTL 3 has expired, upstream is gone
	check(t, CheckOpts{Vantages: vs, Names: []string{"stale.corp.example"}, Count: 4, Interval: "1s", Out: obs})
	rep := compareFile(t, "", obs)
	logTimeline(t, obs, "stale.corp.example")
	f := wantClass(t, rep, "stale.corp.example", "SERVING_STALE", "LOW")
	if f != nil {
		t.Logf("summary: %s", f.Summary)
	}
}

func TestH1_NXDOMAINRewriting(t *testing.T) {
	need(t, "coredns", "pdns_recursor", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	lua := "function nxdomain(dq)\n  dq.rcode = 0\n  dq:addAnswer(pdns.A, \"192.0.2.1\")\n  return true\nend\n"
	startPdns(t, b, 2, auth.Addr, lua)
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"rewriter=" + b.Addr(2), "good=" + b.Addr(3)},
		Names:    []string{"mail.corp.example"}, NXZone: "corp.example",
	})
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	found := false
	for _, f := range rep.Findings {
		if f.Class == "NXDOMAIN_REWRITING" {
			found = true
			if f.VantageA != "rewriter" || f.Severity != "HIGH" {
				t.Errorf("NXDOMAIN_REWRITING on %s/%s severity %s, want rewriter HIGH", f.VantageA, f.VantageB, f.Severity)
			}
		}
		if f.Class == "NXDOMAIN_REWRITING" && f.VantageA == "good" {
			t.Errorf("healthy resolver flagged: %+v", f)
		}
	}
	if !found {
		t.Errorf("no NXDOMAIN_REWRITING; findings: %s", rep.classes())
	}
	oracle(t, obs, nil)
}

func TestH1_MissingNamesDropped(t *testing.T) {
	need(t, "coredns", "pdns_recursor", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	lua := "function postresolve(dq)\n  if dq.rcode == pdns.NXDOMAIN then\n    dq.rcode = pdns.DROP\n    return true\n  end\n  return false\nend\n"
	startPdns(t, b, 2, auth.Addr, lua)
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"dropper=" + b.Addr(2), "good=" + b.Addr(3)},
		Names:    []string{"mail.corp.example"}, NXZone: "corp.example", Count: 3, Timeout: "700ms",
	})
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	found := false
	for _, f := range rep.Findings {
		if f.Class == "MISSING_NAME_NO_ANSWER" {
			found = true
			if f.VantageA != "dropper" || f.Severity != "MEDIUM" {
				t.Errorf("MISSING_NAME_NO_ANSWER on %s severity %s, want dropper MEDIUM", f.VantageA, f.Severity)
			}
		}
	}
	if !found {
		t.Errorf("no MISSING_NAME_NO_ANSWER; findings: %s", rep.classes())
	}
	oracle(t, obs, nil)
}

func TestH1_ServFailUpstreamDead(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	startUnbound(t, b, 2, UnboundOpts{Forward: map[string]string{"corp.example.": b.Addr(9)}}) // nothing listens on .9
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"broken=" + b.Addr(2), "good=" + b.Addr(3)},
		Names:    []string{"mail.corp.example"}, Timeout: "3s",
	})
	f := wantClass(t, rep, "mail.corp.example", "OUTCOME_DIFFERENCE", "MEDIUM")
	if f != nil && !strings.Contains(strings.ToLower(f.Summary), "servfail") {
		t.Errorf("summary does not mention SERVFAIL: %s", f.Summary)
	}
	oracle(t, obs, nil)
}

func TestH1_DnsmasqForwarderControl(t *testing.T) {
	need(t, "coredns", "dnsmasq")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords+"api 30 IN A 10.10.0.41\napi 30 IN A 10.10.0.42\n")
	startDnsmasq(t, b, 2, auth.Addr)
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"auth=" + auth.Addr, "dnsmasq=" + b.Addr(2)},
		Names:    []string{"mail.corp.example", "api.corp.example"}, NXZone: "corp.example",
	})
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	if f := rep.find("api.corp.example"); f == nil || (f.Class != "MATCH" && f.Class != "ORDER_ONLY") {
		t.Errorf("api: %v; %s", f, rep.classes())
	}
	for _, f := range rep.Findings {
		if f.Class == "NXDOMAIN_REWRITING" || f.Class == "MISSING_NAME_NO_ANSWER" {
			t.Errorf("control flagged: %s %s", f.Class, f.Summary)
		}
	}
	oracle(t, obs, nil)
}

// silentUDP binds a UDP socket on addr that reads and never answers.
func silentUDP(t *testing.T, addr string) {
	t.Helper()
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			if _, _, err := c.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
}

func TestH1_TimeoutSilentVantage(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	silentUDP(t, b.Addr(5))
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"good=" + auth.Addr, "silent=" + b.Addr(5)},
		Names:    []string{"mail.corp.example"}, Timeout: "500ms", Extra: []string{"-tries", "2"},
	})
	f := wantClass(t, rep, "mail.corp.example", "INCONCLUSIVE", "MEDIUM")
	if f != nil {
		all := f.Summary + " " + strings.Join(f.Interp, " ")
		if !strings.Contains(all, "2 tries") || !strings.Contains(all, "500ms") {
			t.Errorf("text does not say tries and timeout (want '2 tries' and '500ms'): %s", all)
		}
	}
	oracle(t, obs, nil)
}

// The plan's literal wording: an address with nothing listening. On loopback
// the kernel answers with ICMP port unreachable, so the client sees
// "connection refused" at once, not silence.
func TestH1_TimeoutNothingListening(t *testing.T) {
	need(t, "coredns")
	b := newBlock()
	auth := startAuth(t, b, 1, basicRecords)
	rep, _ := check(t, CheckOpts{
		Vantages: []string{"good=" + auth.Addr, "dead=" + b.Addr(6)},
		Names:    []string{"mail.corp.example"}, Timeout: "500ms", Extra: []string{"-tries", "2"},
	})
	f := wantClass(t, rep, "mail.corp.example", "INCONCLUSIVE", "MEDIUM")
	if f != nil {
		t.Logf("summary: %s", f.Summary)
	}
}

const cnameFixture = `zone: corp.example.
start: 2026-12-12T09:00:00Z
queries:
  - {name: app.corp.example, type: A}
resolvers:
  - vantage: reordering
    listen: %s
    cname_order: last
    serial: 2026121201
    records:
      - {name: app.corp.example, type: CNAME, ttl: 300, data: app-lb.corp.example.}
      - {name: app-lb.corp.example, type: A, ttl: 300, data: 10.10.0.80}
      - {name: app-lb.corp.example, type: A, ttl: 300, data: 10.10.0.81}
      - {name: direct.corp.example, type: A, ttl: 300, data: 10.10.0.90}
`

func TestH1_CNAMEOrder(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	startSim(t, fmt.Sprintf(cnameFixture, b.Addr(1)), b.Addr(1))
	cf := filepath.Join(t.TempDir(), "Corefile")
	write(t, cf, fmt.Sprintf("corp.example.:%d {\n    bind %s\n    forward . %s\n    cache 300\n}\n", labPort, b.IP(2), b.Addr(1)))
	start(t, tool(t, "coredns"), "-conf", cf, "-dns.port", fmt.Sprint(labPort))
	waitDNS(t, b.Addr(2), "direct.corp.example")
	startUnbound(t, b, 3, UnboundOpts{Forward: map[string]string{"corp.example.": b.Addr(1)}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"coredns=" + b.Addr(2), "unbound=" + b.Addr(3)},
		Names:    []string{"app.corp.example", "direct.corp.example"},
	})
	f := wantClass(t, rep, "app.corp.example", "CNAME_ORDER_RISK", "HIGH")
	if f != nil && !strings.Contains(f.Summary+strings.Join(f.Interp, " "), "coredns") {
		t.Errorf("finding does not name coredns as the vantage that sends the CNAME last: %s", f.Summary)
	}
	wantClass(t, rep, "direct.corp.example", "MATCH", "OK")
	oracle(t, obs, nil)
}

func bigRecords(n int) string {
	var sb strings.Builder
	for i := 1; i <= n; i++ {
		fmt.Fprintf(&sb, "huge 30 IN A 10.21.%d.%d\n", i/250, i%250+1)
	}
	return sb.String() + "mail 30 IN A 10.10.0.80\n"
}

func TestH1_TruncationAndTCP(t *testing.T) {
	need(t, "coredns", "unbound")
	b := newBlock()
	auth := startAuth(t, b, 1, bigRecords(120))
	startUnbound(t, b, 2, UnboundOpts{Forward: map[string]string{"corp.example.": auth.Addr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"auth=" + auth.Addr, "unbound=" + b.Addr(2)},
		Names:    []string{"huge.corp.example", "mail.corp.example"}, Count: 2,
	})
	f := rep.find("huge.corp.example")
	if f == nil || (f.Class != "MATCH" && f.Class != "ORDER_ONLY") {
		t.Errorf("huge: %v; %s", f, rep.classes())
	}
	wantClass(t, rep, "mail.corp.example", "MATCH", "OK")
	nTrunc := 0
	for _, o := range readObs(t, obs) {
		if o.QName != "huge.corp.example." || o.Mode != "" {
			continue
		}
		if o.Outcome != "answer" || len(o.Answers) != 120 {
			t.Errorf("%s: outcome %s with %d answers, want 120", o.Vantage, o.Outcome, len(o.Answers))
		}
		if !o.UDPTruncated || o.Transport != "tcp" {
			t.Errorf("%s: udp_truncated=%v transport=%s, want truncated and tcp", o.Vantage, o.UDPTruncated, o.Transport)
		} else {
			nTrunc++
		}
	}
	if nTrunc == 0 {
		t.Errorf("no observation showed a truncated UDP answer")
	}
	oracle(t, obs, nil)
}
