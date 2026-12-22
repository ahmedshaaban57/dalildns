//go:build hard

package hard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// signZone makes a zone file for name with one KSK and signs it. stale
// signatures are valid only in 2020 (long expired).
func signZone(t *testing.T, dir, zone, body string, expired bool) (signed string, dnskey string) {
	t.Helper()
	keygen, err := exec.LookPath("dnssec-keygen")
	if err != nil {
		t.Skip("WAITING: dnssec-keygen is not installed")
	}
	signzone, _ := exec.LookPath("dnssec-signzone")
	zf := filepath.Join(dir, zone+".zone")
	write(t, zf, fmt.Sprintf("$ORIGIN %s.\n$TTL 30\n@ IN SOA ns1 hostmaster 1 3600 600 86400 10\n@ IN NS ns1\nns1 IN A 10.10.0.2\n%s", zone, body))
	out, err := exec.Command(keygen, "-K", dir, "-a", "ECDSAP256SHA256", "-f", "KSK", "-n", "ZONE", zone).CombinedOutput()
	if err != nil {
		t.Fatalf("dnssec-keygen: %v %s", err, out)
	}
	keyBase := strings.TrimSpace(string(out))
	keyBase = keyBase[strings.LastIndex(keyBase, "\n")+1:]
	sign := func(out string, expired bool) {
		args := []string{"-z", "-P", "-O", "full", "-K", dir, "-S", "-o", zone, "-f", out, "-d", dir}
		if expired {
			args = append(args, "-s", "20200101000000", "-e", "20200201000000")
		}
		args = append(args, zf)
		if o, err := exec.Command(signzone, args...).CombinedOutput(); err != nil {
			t.Fatalf("dnssec-signzone: %v %s", err, o)
		}
	}
	if !expired {
		sign(zf+".signed", false)
	} else {
		// Every signature is expired except the one over the DNSKEY set, so
		// the validator can prime its trust anchor and then finds the data
		// bogus: that is the SERVFAIL (CD=1 answers) case. With the DNSKEY
		// signature expired too, Unbound treats the zone as insecure instead.
		sign(zf+".fresh", false)
		sign(zf+".old", true)
		isKeySig := func(l string) bool {
			f := strings.Fields(l)
			return len(f) > 4 && f[3] == "RRSIG" && f[4] == "DNSKEY"
		}
		fresh, _ := os.ReadFile(zf + ".fresh")
		old, _ := os.ReadFile(zf + ".old")
		var outLines []string
		for _, l := range strings.Split(string(old), "\n") {
			if !isKeySig(l) {
				outLines = append(outLines, l)
			}
		}
		n := 0
		for _, l := range strings.Split(string(fresh), "\n") {
			if isKeySig(l) {
				outLines = append(outLines, l)
				n++
			}
		}
		if n == 0 {
			t.Fatalf("no DNSKEY RRSIG found in signed zone:\n%s", fresh)
		}
		write(t, zf+".signed", strings.Join(outLines, "\n")+"\n")
	}
	kb, err := os.ReadFile(filepath.Join(dir, keyBase+".key"))
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(kb), "\n") {
		if strings.Contains(l, "DNSKEY") && !strings.HasPrefix(l, ";") {
			dnskey = l
		}
	}
	return zf + ".signed", dnskey
}

func TestH1_DNSSECFailure(t *testing.T) {
	need(t, "named", "unbound", "dnssec-keygen")
	b := newBlock()
	dir := t.TempDir()
	badZ, badKey := signZone(t, dir, "bad.example", "www IN A 10.30.0.1\n", true)
	goodZ, goodKey := signZone(t, dir, "good.example", "www IN A 10.30.0.2\n", false)
	named := tool(t, "named")
	// BIND only listens on addresses that exist on an interface; 127.0.0.1
	// does, so use a per-test port there.
	bindAddr := fmt.Sprintf("127.0.0.1:%d", 5400+b.n)
	nc := fmt.Sprintf(`options {
  directory "%s"; listen-on port %d { 127.0.0.1; }; listen-on-v6 { none; };
  recursion no; dnssec-validation no; pid-file "%s/named.pid"; session-keyfile "%s/session.key";
  allow-query { any; };
};
zone "bad.example" { type primary; file "%s"; };
zone "good.example" { type primary; file "%s"; };
`, dir, 5400+b.n, dir, dir, badZ, goodZ)
	write(t, filepath.Join(dir, "named.conf"), nc)
	start(t, named, "-g", "-c", filepath.Join(dir, "named.conf"))
	waitDNS(t, bindAddr, "www.good.example")
	ta := fmt.Sprintf("    trust-anchor: \"%s\"\n    trust-anchor: \"%s\"\n    module-config: \"validator iterator\"\n",
		strings.ReplaceAll(strings.TrimSpace(badKey), "\"", ""), strings.ReplaceAll(strings.TrimSpace(goodKey), "\"", ""))
	startUnbound(t, b, 2, UnboundOpts{Extra: ta, Forward: map[string]string{"bad.example.": bindAddr, "good.example.": bindAddr}})
	rep, obs := check(t, CheckOpts{
		Vantages: []string{"validating=" + b.Addr(2), "auth=" + bindAddr},
		Names:    []string{"www.bad.example", "www.good.example"}, Timeout: "3s",
	})
	f := wantClass(t, rep, "www.bad.example", "DNSSEC_FAILURE_LIKELY", "HIGH")
	if f != nil {
		for _, o := range f.Evidence {
			if o.Vantage == "validating" && (o.Outcome != "servfail" || o.CDRetry != "answer") {
				t.Errorf("evidence: validating outcome %s cd_retry %q, want servfail/answer", o.Outcome, o.CDRetry)
			}
		}
	}
	wantClass(t, rep, "www.good.example", "MATCH", "OK")
	oracle(t, obs, nil)

	// Second, independent DNSSEC oracle: DNSViz checks the signatures
	// itself. It must find the bad zone's answer signature expired and the
	// good one valid, which is what dnsrel's label claims.
	bad := dnsvizRRSIGStatus(t, bindAddr, "bad.example", "www.bad.example")
	good := dnsvizRRSIGStatus(t, bindAddr, "good.example", "www.good.example")
	t.Logf("DNSVIZ_ORACLE www.bad.example rrsig=%v www.good.example rrsig=%v", bad, good)
	if !strings.Contains(strings.Join(bad, ","), "EXPIRED") {
		t.Errorf("dnsviz does not see an expired signature on www.bad.example: %v", bad)
	}
	for _, s := range good {
		if s != "VALID" {
			t.Errorf("dnsviz: www.good.example signature %s, want VALID", s)
		}
	}
}
