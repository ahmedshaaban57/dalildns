//go:build hard

package hard

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func realAnswer(server, name string) (rcode int, nA int, err error) {
	c := &dns.Client{Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true
	in, _, err := c.Exchange(m, server)
	if err != nil {
		return -1, 0, err
	}
	for _, rr := range in.Answer {
		if _, ok := rr.(*dns.A); ok {
			nA++
		}
	}
	return in.Rcode, nA, nil
}

// tranco returns the top n names from $DNSREL_TRANCO or tranco-list.eu.
func tranco(t *testing.T, n int) []string {
	t.Helper()
	var data []byte
	if p := os.Getenv("DNSREL_TRANCO"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		data = b
	} else {
		c := &http.Client{Timeout: 30 * time.Second}
		resp, err := c.Get("https://tranco-list.eu/top-1m.csv.zip")
		if err != nil {
			t.Skipf("WAITING FOR DOWNLOAD: Tranco list not reachable (%v); set DNSREL_TRANCO=/path/to/top-1m.csv", err)
		}
		defer resp.Body.Close()
		zb, _ := io.ReadAll(resp.Body)
		zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
		if err != nil || len(zr.File) == 0 {
			t.Skipf("WAITING FOR DOWNLOAD: Tranco download is not a zip (%v)", err)
		}
		rc, _ := zr.File[0].Open()
		data, _ = io.ReadAll(rc)
		rc.Close()
	}
	var names []string
	for _, l := range strings.Split(string(data), "\n") {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) == 2 && f[1] != "" {
			names = append(names, f[1])
		}
		if len(names) == n {
			break
		}
	}
	if len(names) < n {
		t.Fatalf("Tranco list has only %d names", len(names))
	}
	return names
}

func TestH3_PublicResolversTranco100(t *testing.T) {
	servers := []string{"1.1.1.1:53", "8.8.8.8:53", "9.9.9.9:53"}
	// Is the network real? A known-bad name must be NXDOMAIN and example.com
	// must have an address from all three.
	real := true
	for _, s := range servers {
		rc, _, err := realAnswer(s, "dnsrel-nx-check-0a1b2c3d.example.com")
		if err != nil || rc != dns.RcodeNameError {
			real = false
		}
		rc, na, err := realAnswer(s, "example.com")
		if err != nil || rc != dns.RcodeSuccess || na == 0 {
			real = false
		}
	}
	if !real {
		t.Skip("WAITING: public DNS is intercepted in this machine; runs in CI on a schedule")
	}
	names := tranco(t, 100)
	nf := filepath.Join(t.TempDir(), "names.txt")
	write(t, nf, strings.Join(names, "\n")+"\n")
	args := []string{"check", "-format", "json", "-count", "2", "-interval", "2s", "-timeout", "2s", "-nx-zone", "com", "-names", nf}
	for i, s := range servers {
		args = append(args, "-vantage", fmt.Sprintf("%s=%s", []string{"cloudflare", "google", "quad9"}[i], s))
	}
	so, se, code := run(t, 10*time.Minute, args...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, se)
	}
	first := parseReport(t, so)
	bad := map[string]Finding{}
	for _, f := range first.Findings {
		if f.Severity == "HIGH" || f.Severity == "MEDIUM" {
			bad[f.QName+"|"+f.Class] = f
		}
	}
	if len(bad) == 0 {
		return
	}
	// A second run must confirm each finding, else it was transient.
	so2, _, _ := run(t, 10*time.Minute, args...)
	second := parseReport(t, so2)
	confirmed := map[string]bool{}
	for _, f := range second.Findings {
		confirmed[f.QName+"|"+f.Class] = true
	}
	for k, f := range bad {
		if confirmed[k] {
			t.Errorf("confirmed %s finding %s on %s: %s", f.Severity, f.Class, f.QName, f.Summary)
		} else {
			t.Logf("not confirmed by a second run (transient): %s %s", f.Class, f.QName)
		}
	}
}
