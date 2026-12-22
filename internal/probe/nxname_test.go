package probe

import (
	"regexp"
	"testing"
)

func TestNXNameShapeAndRandomness(t *testing.T) {
	re := regexp.MustCompile(`^dnsrel-nx-[0-9a-f]{12}\.corp\.example\.$`)
	a, b := NXName("corp.example"), NXName(".corp.example.")
	if !re.MatchString(a) || !re.MatchString(b) {
		t.Fatalf("bad names %q %q", a, b)
	}
	if a == b {
		t.Fatal("two names must differ")
	}
	if got := NXName(""); !regexp.MustCompile(`^dnsrel-nx-[0-9a-f]{12}\.com\.$`).MatchString(got) {
		t.Fatalf("default zone: %q", got)
	}
}
