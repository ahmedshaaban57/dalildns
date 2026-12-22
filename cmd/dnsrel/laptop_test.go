package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// VPN off and VPN on runs from a real laptop, 8 minutes apart (21 Dec 2026).
func TestCompareVPNOffOn(t *testing.T) {
	files := []string{"testdata/laptop-novpn.jsonl", "testdata/laptop-vpn.jsonl"}
	var out bytes.Buffer
	if err := cmdCompare(files, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"one after the other", "ORDER_ONLY", "MATCH", "Nothing needs attention"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("lacks %q:\n%s", want, out.String())
		}
	}

	// A window in the policy file is a strict limit: nothing is compared, and
	// the report must not call that healthy.
	pol := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(pol, []byte("pair_window_seconds: 60\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := cmdCompare(append([]string{"-policy", pol}, files...), &out); err != nil {
		t.Fatal(err)
	}
	if s := out.String(); !strings.Contains(s, "NOTHING WAS COMPARED") || strings.Contains(s, "Nothing needs attention") {
		t.Errorf("strict window:\n%s", s)
	}
}
