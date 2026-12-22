//go:build hard

package hard

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// DNSViz (https://github.com/dnsviz/dnsviz, GPL-2.0+) is a second,
// independent DNSSEC oracle: it checks each RRSIG itself (dates, key,
// signature) without a validating resolver. It is installed for tests only,
// in tools/dnsviz-venv (see tools/fetch_dnsviz.sh). Only `probe` and `grok`
// are used; they do not need pygraphviz when no trust anchor is given.

func dnsvizBin(t *testing.T) string {
	t.Helper()
	for _, p := range []string{os.Getenv("DNSREL_DNSVIZ"), filepath.Join(repoRoot, "tools", "dnsviz-venv", "bin", "dnsviz")} {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	if p, err := exec.LookPath("dnsviz"); err == nil {
		return p
	}
	t.Skip("WAITING: DNSViz is not installed (run tools/fetch_dnsviz.sh)")
	return ""
}

// dnsvizRRSIGStatus asks server (host:port, answering zone with RD unset
// tolerated) for qname/A through `dnsviz probe`, has `dnsviz grok` judge it,
// and returns the status of every RRSIG over the answer (VALID, EXPIRED,
// PREMATURE, INVALID_SIG, ...).
func dnsvizRRSIGStatus(t *testing.T, server, zone, qname string) []string {
	t.Helper()
	bin := dnsvizBin(t)
	dir := t.TempDir()
	probe := filepath.Join(dir, "probe.json")
	grok := filepath.Join(dir, "grok.json")
	run := func(args ...string) {
		c := exec.Command(bin, args...)
		c.Env = append(os.Environ(), "PYTHONWARNINGS=ignore")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("dnsviz %s: %v\n%s", args[0], err, out)
		}
	}
	run("probe", "-4", "-a", zone+".", "-s", server, "-R", "A", "-o", probe, qname)
	run("grok", "-l", "info", "-r", probe, "-o", grok)
	b, err := os.ReadFile(grok)
	if err != nil {
		t.Fatal(err)
	}
	type rrsig struct {
		Status string `json:"status"`
	}
	var g map[string]struct {
		Queries map[string]struct {
			Answer []struct {
				RRSIG []rrsig `json:"rrsig"`
			} `json:"answer"`
		} `json:"queries"`
	}
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatalf("dnsviz grok output: %v\n%s", err, b)
	}
	fq := strings.TrimSuffix(qname, ".") + "."
	var st []string
	for _, a := range g[fq].Queries[fq+"/IN/A"].Answer {
		for _, s := range a.RRSIG {
			st = append(st, s.Status)
		}
	}
	if len(st) == 0 {
		t.Errorf("dnsviz: no RRSIG seen for %s/A on %s:\n%s", qname, server, b)
	}
	return st
}
