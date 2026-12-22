//go:build !windows

package probe

import (
	"errors"
	"os"

	"github.com/miekg/dns"
)

// SystemResolvers returns the nameservers in /etc/resolv.conf, IPv4 first
// (see RankServers), for probing "whatever this machine uses".
func SystemResolvers() ([]Candidate, error) {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	cs := RankServers(cfg.Servers, cfg.Port, "/etc/resolv.conf")
	if len(cs) == 0 {
		return nil, errors.New("no nameservers in /etc/resolv.conf")
	}
	return cs, nil
}

// SystemGateways returns the IPv4 default gateways from /proc/net/route
// (Linux), lowest metric first. Other Unix systems return an error.
func SystemGateways() ([]Gateway, error) {
	b, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return nil, err
	}
	gs := ParseProcNetRoute(string(b))
	if len(gs) == 0 {
		return nil, errNoGateway
	}
	return gs, nil
}
