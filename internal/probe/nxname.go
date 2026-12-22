package probe

import (
	"crypto/rand"
	"fmt"
	"strings"
)

// NXPrefix starts every name made by NXName.
const NXPrefix = "dnsrel-nx-"

// NXName returns a random name under zone that should not exist:
// dnsrel-nx-<12 random hex digits>.<zone>. An empty zone means "com".
func NXName(zone string) string {
	zone = strings.Trim(strings.TrimSpace(zone), ".")
	if zone == "" {
		zone = "com"
	}
	b := make([]byte, 6)
	rand.Read(b)
	return fmt.Sprintf("%s%x.%s.", NXPrefix, b, zone)
}
