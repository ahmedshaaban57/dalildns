package gui

import (
	"encoding/json"
	"net"
	"strings"
	"testing"

	"dnsrel/internal/probe"
)

// Whatever arrives as a check request is either refused or safe to run.
func FuzzCheckRequest(f *testing.F) {
	f.Add([]byte(`{"names":["example.com"],"servers":[{"label":"a","addr":"1.1.1.1"},{"label":"b","addr":"tls://dns.quad9.net"}],"rounds":2}`))
	f.Add([]byte(`{"names":["a.b","-x"],"servers":[{"label":"a","addr":"https://dns.google/dns-query"},{"label":"a","addr":"[::1]:5353"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var req CheckRequest
		if json.Unmarshal(b, &req) != nil {
			return
		}
		out, err := req.Validate()
		if err != nil {
			return
		}
		for _, n := range out.Names {
			if strings.ContainsAny(n, " /\\<>\"'\x00\r\n") || len(n) > 253 {
				t.Fatalf("name %q accepted", n)
			}
		}
		for _, s := range out.Servers {
			if probe.IsEncrypted(s.Addr) {
				if probe.CheckEncrypted(s.Addr) != nil {
					t.Fatalf("address %q accepted", s.Addr)
				}
			} else if _, _, err := net.SplitHostPort(s.Addr); err != nil {
				t.Fatalf("address %q accepted: %v", s.Addr, err)
			}
		}
	})
}
