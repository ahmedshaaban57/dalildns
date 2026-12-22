//go:build hard

package hard

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Auth is a CoreDNS authoritative server for corp.example whose zone file
// can be rewritten while it runs (reload 1s).
type Auth struct {
	Proc *Proc
	Addr string
	file string
}

// startAuth serves corp.example from records (zone body without the head).
func startAuth(t *testing.T, b block, host int, records string) *Auth {
	t.Helper()
	dir := t.TempDir()
	zf := filepath.Join(dir, "corp.zone")
	write(t, zf, zoneHead+records)
	cf := fmt.Sprintf("corp.example.:%d {\n    bind %s\n    file %s corp.example {\n        reload 1s\n    }\n}\n", labPort, b.IP(host), zf)
	write(t, filepath.Join(dir, "Corefile"), cf)
	p := start(t, tool(t, "coredns"), "-conf", filepath.Join(dir, "Corefile"), "-dns.port", fmt.Sprint(labPort))
	waitDNS(t, b.Addr(host), "ns1.corp.example")
	return &Auth{Proc: p, Addr: b.Addr(host), file: zf}
}

// Set replaces the zone's records and bumps the serial.
func (a *Auth) Set(t *testing.T, serial int, records string) {
	t.Helper()
	body := strings.Replace(zoneHead, "2026120801", fmt.Sprint(serial), 1) + records
	if err := os.WriteFile(a.file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// Wait until CoreDNS has reloaded the zone (reload 1s), so a scenario's
	// clock starts when the new data is really served (TestH1_StaleCache was
	// flaky on CI when the reload came late).
	q := new(dns.Msg)
	q.SetQuestion("corp.example.", dns.TypeSOA)
	c := &dns.Client{Timeout: 500 * time.Millisecond}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if in, _, err := c.Exchange(q, a.Addr); err == nil && len(in.Answer) > 0 {
			if soa, ok := in.Answer[0].(*dns.SOA); ok && int(soa.Serial) == serial {
				return
			}
		}
	}
	t.Fatalf("authoritative %s did not load serial %d within 10s", a.Addr, serial)
}

// UnboundOpts configures startUnbound.
type UnboundOpts struct {
	Forward map[string]string // zone -> host:port
	Extra   string            // extra lines inside server:
	Tail    string            // extra top-level clauses
	Source  string            // outgoing-interface
}

// startUnbound runs Unbound as a caching forwarder on b.IP(host):labPort.
func startUnbound(t *testing.T, b block, host int, o UnboundOpts) *Proc {
	t.Helper()
	dir := t.TempDir()
	var sb strings.Builder
	fmt.Fprintf(&sb, "server:\n    interface: %s@%d\n    port: %d\n    access-control: 127.0.0.0/8 allow\n    do-not-query-localhost: no\n    username: \"\"\n    chroot: \"\"\n    directory: \"%s\"\n    pidfile: \"%s/u.pid\"\n    use-syslog: no\n    verbosity: 1\n    do-ip6: no\n    num-threads: 1\n    outgoing-range: 64\n    harden-dnssec-stripped: no\n    outbound-msg-retry: 1\n",
		b.IP(host), labPort, labPort, dir, dir)
	if !strings.Contains(o.Extra, "module-config") {
		sb.WriteString("    module-config: \"iterator\"\n")
	}
	if o.Source != "" {
		fmt.Fprintf(&sb, "    outgoing-interface: %s\n", o.Source)
	}
	sb.WriteString(o.Extra + "\nremote-control:\n    control-enable: no\n")
	for z, a := range o.Forward {
		h, p := splitHostPort(a)
		fmt.Fprintf(&sb, "forward-zone:\n    name: \"%s\"\n    forward-addr: %s@%s\n", z, h, p)
	}
	sb.WriteString(o.Tail)
	cf := write(t, filepath.Join(dir, "unbound.conf"), sb.String())
	p := start(t, tool(t, "unbound"), "-d", "-c", cf)
	waitDNS(t, b.Addr(host), "x.invalid")
	return p
}

// startSim runs `dnsrel simulate` on a fixture file written to a temp dir.
func startSim(t *testing.T, fixture string, waitAddr string) *Proc {
	t.Helper()
	f := write(t, filepath.Join(t.TempDir(), "sim.yaml"), fixture)
	p := start(t, dnsrelBin, "simulate", "-fixture", f)
	waitDNS(t, waitAddr, "x.corp.example")
	return p
}

// startPdns runs PowerDNS Recursor forwarding corp.example to upstream with
// the given Lua script ("" = none).
func startPdns(t *testing.T, b block, host int, upstream, lua string) *Proc {
	t.Helper()
	dir := t.TempDir()
	conf := fmt.Sprintf("local-address=%s\nlocal-port=%d\nallow-from=127.0.0.0/8\nsocket-dir=%s\ndnssec=off\nquiet=yes\ndont-query=\nforward-zones=corp.example=%s\nexport-etc-hosts=off\nsecurity-poll-suffix=\nthreads=1\nserve-rfc1918=no\n",
		b.IP(host), labPort, dir, upstream)
	if lua != "" {
		write(t, filepath.Join(dir, "hook.lua"), lua)
		conf += "lua-dns-script=" + filepath.Join(dir, "hook.lua") + "\n"
	}
	write(t, filepath.Join(dir, "recursor.conf"), conf)
	p := start(t, tool(t, "pdns_recursor"), "--config-dir="+dir, "--daemon=no")
	waitDNS(t, b.Addr(host), "x.invalid")
	return p
}

// startDnsmasq runs dnsmasq forwarding corp.example to upstream.
func startDnsmasq(t *testing.T, b block, host int, upstream string) *Proc {
	t.Helper()
	h, p := splitHostPort(upstream)
	pr := start(t, tool(t, "dnsmasq"), "--keep-in-foreground", "--no-resolv", "--no-hosts", "--no-poll",
		"--port="+fmt.Sprint(labPort), "--listen-address="+b.IP(host), "--bind-interfaces",
		"--server=/corp.example/"+h+"#"+p, "--cache-size=100", "--pid-file=")
	waitDNS(t, b.Addr(host), "x.invalid")
	return pr
}
