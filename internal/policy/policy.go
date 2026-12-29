// Package policy loads the operator's declaration of intended differences
// between vantage points, chiefly split-horizon names.
package policy

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"dnsrel/internal/probe"
)

// Policy is the declared intent for the comparison.
type Policy struct {
	// Vantages documents each vantage point; the comparison warns about
	// observations from vantages not listed here.
	Vantages map[string]Vantage `yaml:"vantages"`
	// SplitHorizon lists names that are meant to resolve differently.
	SplitHorizon []SplitHorizon `yaml:"split_horizon"`
	// CDN lists names served from many places (CDNs). Different public
	// addresses for them at two vantages are normal, not split horizon.
	CDN []CDN `yaml:"cdn"`
	// TTLTolerance is the slack, in seconds, allowed when checking that a
	// TTL counted down in step with the clock. Default 2.
	TTLToleranceSeconds int `yaml:"ttl_tolerance_seconds"`
	// PairWindowSeconds is how far apart two observations from different
	// vantages may be and still be compared directly. Default 60.
	PairWindowSeconds int `yaml:"pair_window_seconds"`
	// PairWindowSet is true when the policy file sets pair_window_seconds
	// itself, so the limit is the operator's choice and not the default.
	PairWindowSet bool `yaml:"-"`
	// StaleReplyTTLs are the TTLs resolvers put on answers served past
	// expiry (RFC 8767 serve-stale). Measured in the dnsrel labs: 0 from
	// CoreDNS 1.15.0, dnsmasq 2.91 and Pi-hole FTL v6.9; 30 from Unbound
	// 1.19.2, BIND 9.18 and AdGuard Home v0.107.80. Default [0, 30]. Knot
	// Resolver 5.7.2 uses 1, which is left out on purpose (sources that
	// publish TTL 1 would look stale); its held TTL is recognised from the
	// timeline instead (REA finding F19).
	StaleReplyTTLs []uint32 `yaml:"stale_reply_ttls"`
}

// Vantage describes one place observations are taken from.
type Vantage struct {
	Description string `yaml:"description"`
	Resolver    string `yaml:"resolver"`
	// EDNSUDPSize is the EDNS0 UDP payload size dnsrel advertises when
	// probing from this vantage: 0 = default 1232 (no fragmentation, safe on
	// VPN tunnels), a larger value such as 4096 saves the TCP retry for big
	// answers where fragments pass (respdiff's choice, REA F8), -1 = no EDNS
	// (plain 512-byte DNS, what blackbox_exporter 0.30.0 sends, REA F7).
	EDNSUDPSize int `yaml:"edns_udp_size"`
}

// SplitHorizon declares that Name/Type should return different data per
// vantage. Each vantage maps to the allowed addresses or CIDR prefixes.
type SplitHorizon struct {
	Name     string              `yaml:"name"`
	Type     string              `yaml:"type"`
	Reason   string              `yaml:"reason"`
	Owner    string              `yaml:"owner"`
	Expected map[string][]string `yaml:"expected"`

	prefixes map[string][]netip.Prefix
}

// CDN declares that a name (or every name under a suffix) is served from many
// places, so two resolvers returning different public addresses for it is
// expected. Name is an exact name, or "*.suffix" for any name under suffix.
type CDN struct {
	Name   string `yaml:"name"`
	Type   string `yaml:"type"`
	Reason string `yaml:"reason"`

	suffix string // ".suffix." for a wildcard entry, "" for an exact name
}

// Load reads a policy file. Unknown keys are rejected so that typos in a
// policy do not silently weaken it.
func Load(path string) (*Policy, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, err := Parse(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse reads a policy from YAML, rejecting unknown keys.
func Parse(b []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	return &p, p.compile()
}

// Empty returns a policy that declares nothing.
func Empty() *Policy { p := &Policy{}; p.compile(); return p }

func (p *Policy) compile() error {
	for name, v := range p.Vantages {
		if v.EDNSUDPSize < -1 || (v.EDNSUDPSize > 0 && v.EDNSUDPSize < 512) || v.EDNSUDPSize > 65535 {
			return fmt.Errorf("vantage %s: edns_udp_size %d must be -1, 0, or 512..65535", name, v.EDNSUDPSize)
		}
	}
	if p.TTLToleranceSeconds == 0 {
		p.TTLToleranceSeconds = 2
	}
	p.PairWindowSet = p.PairWindowSeconds != 0
	if p.PairWindowSeconds == 0 {
		p.PairWindowSeconds = 60
	}
	if p.StaleReplyTTLs == nil {
		p.StaleReplyTTLs = []uint32{0, 30}
	}
	for i := range p.SplitHorizon {
		s := &p.SplitHorizon[i]
		if s.Name == "" || len(s.Expected) < 2 {
			return fmt.Errorf("split_horizon[%d]: name and at least two expected vantages are required", i)
		}
		s.Name = probe.CanonicalName(s.Name)
		if s.Type == "" {
			s.Type = "A"
		}
		s.Type = strings.ToUpper(s.Type)
		s.prefixes = map[string][]netip.Prefix{}
		for v, list := range s.Expected {
			for _, e := range list {
				pfx, err := parsePrefix(e)
				if err != nil {
					return fmt.Errorf("split_horizon %s, vantage %s: %w", s.Name, v, err)
				}
				s.prefixes[v] = append(s.prefixes[v], pfx)
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range p.SplitHorizon {
		seen[s.Name] = true
	}
	for i := range p.CDN {
		c := &p.CDN[i]
		if strings.TrimSpace(c.Name) == "" {
			return fmt.Errorf("cdn[%d]: name is required", i)
		}
		c.Name = probe.CanonicalName(c.Name)
		c.suffix = ""
		if strings.HasPrefix(c.Name, "*.") {
			c.suffix = c.Name[1:]
			if c.suffix == "." || strings.Contains(c.suffix[1:], "*") {
				return fmt.Errorf("cdn[%d]: %q must be an exact name or *.suffix", i, c.Name)
			}
		} else if strings.Contains(c.Name, "*") {
			return fmt.Errorf("cdn[%d]: %q must be an exact name or *.suffix", i, c.Name)
		}
		c.Type = strings.ToUpper(c.Type)
		if c.Type == "" {
			c.Type = "A"
		}
		if c.Type != "A" && c.Type != "AAAA" {
			return fmt.Errorf("cdn %s: type %s is not supported (use A or AAAA)", c.Name, c.Type)
		}
		if seen[c.Name] {
			return fmt.Errorf("cdn %s is also listed under split_horizon; a name is one or the other", c.Name)
		}
	}
	return nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Find returns the split-horizon declaration for name/type, if any.
func (p *Policy) Find(name, typ string) *SplitHorizon {
	name, typ = probe.CanonicalName(name), strings.ToUpper(typ)
	for i := range p.SplitHorizon {
		if p.SplitHorizon[i].Name == name && p.SplitHorizon[i].Type == typ {
			return &p.SplitHorizon[i]
		}
	}
	return nil
}

// FindCDN returns the cdn entry for name/type, if any: an exact name wins,
// otherwise the longest matching "*.suffix" entry.
func (p *Policy) FindCDN(name, typ string) *CDN {
	name, typ = probe.CanonicalName(name), strings.ToUpper(typ)
	var best *CDN
	for i := range p.CDN {
		c := &p.CDN[i]
		if c.Type != typ {
			continue
		}
		if c.suffix == "" {
			if c.Name == name {
				return c
			}
			continue
		}
		if len(name) > len(c.suffix) && strings.HasSuffix(name, c.suffix) &&
			(best == nil || len(c.suffix) > len(best.suffix)) {
			best = c
		}
	}
	return best
}

// Check reports whether addrs, observed from vantage, satisfy the
// declaration. Every address must fall inside an expected entry, and at least
// one address must be present. It returns a human-readable reason on failure.
func (s *SplitHorizon) Check(vantage string, addrs []string) (bool, string) {
	allowed, ok := s.prefixes[vantage]
	if !ok {
		return false, fmt.Sprintf("policy declares no expectation for vantage %q", vantage)
	}
	if len(addrs) == 0 {
		return false, "no addresses returned, policy expects " + strings.Join(s.Expected[vantage], ", ")
	}
	for _, a := range addrs {
		ip, err := netip.ParseAddr(a)
		if err != nil {
			return false, "unparseable address " + a
		}
		in := false
		for _, pfx := range allowed {
			if pfx.Contains(ip.Unmap()) {
				in = true
				break
			}
		}
		if !in {
			return false, fmt.Sprintf("%s is outside the declared %s", a, strings.Join(s.Expected[vantage], ", "))
		}
	}
	return true, ""
}

// WithoutDecls returns a copy of the policy with no split-horizon entries.
func (p *Policy) WithoutDecls() *Policy {
	c := *p
	c.SplitHorizon = nil
	return &c
}
