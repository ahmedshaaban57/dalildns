package probe

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
)

func FuzzParseHosts(f *testing.F) {
	f.Add([]byte("127.0.0.1 localhost a.example\n::1 a.example # x\n"))
	f.Add([]byte("\xef\xbb\xbf1.2.3.4\ta.example\r\nfe80::1%eth0 a.example"))
	f.Fuzz(func(t *testing.T, b []byte) {
		got, _ := ParseHosts(bytes.NewReader(b), []string{"a.example", "localhost"})
		for n, ips := range got {
			if n != "a.example." && n != "localhost." || len(ips) == 0 {
				t.Fatalf("%q: %v", n, ips)
			}
			for _, ip := range ips {
				if _, err := netip.ParseAddr(ip); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
}

func FuzzSplitDoT(f *testing.F) {
	for _, s := range []string{"tls://1.1.1.1", "tls://[::1]:853", "tls://a.b:1", "tls://"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		h, p, err := SplitDoT(s)
		if err != nil {
			return
		}
		if h2, p2, err := net.SplitHostPort(net.JoinHostPort(h, p)); err != nil || h2 != h || p2 != p || h == "" {
			t.Fatalf("%q became %q %q", s, h, p)
		}
	})
}
