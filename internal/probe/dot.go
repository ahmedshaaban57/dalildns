package probe

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNS over TLS (RFC 7858). A resolver written as tls://ADDRESS or tls://NAME,
// with an optional port, is asked over TLS on port 853. The certificate must be
// valid for that address or name, as "Private DNS" on phones also requires.

const dotPrefix = "tls://"

// IsDoT reports whether resolver is a DNS over TLS address.
func IsDoT(resolver string) bool { return strings.HasPrefix(resolver, dotPrefix) }

// IsEncrypted reports whether nobody on the way can change resolver's answers
// unnoticed: it is asked over HTTPS or TLS.
func IsEncrypted(resolver string) bool { return IsDoH(resolver) || IsDoT(resolver) }

// CheckEncrypted returns an error when s is not a usable encrypted address.
func CheckEncrypted(s string) error {
	if IsDoT(s) {
		_, _, err := SplitDoT(s)
		return err
	}
	return CheckDoH(s)
}

var hostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$`)

// SplitDoT returns the host and the port (853 unless given) of a tls:// address.
func SplitDoT(s string) (host, port string, err error) {
	bad := fmt.Errorf("%q is not an address like tls://1.1.1.1", s)
	rest := strings.TrimPrefix(s, dotPrefix)
	host, port = rest, "853"
	if ip, err := netip.ParseAddr(strings.Trim(rest, "[]")); err == nil && !ip.IsUnspecified() {
		return ip.String(), port, nil
	}
	if h, p, err := net.SplitHostPort(rest); err == nil {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return "", "", bad
		}
		host, port = h, p
	}
	if ip, err := netip.ParseAddr(host); err != nil || ip.IsUnspecified() {
		// 999.1.1.1 looks like a name, but no name ends in a number.
		last := host[strings.LastIndex(host, ".")+1:]
		if _, err := strconv.Atoi(last); err == nil || len(host) > 253 || !hostRE.MatchString(host) {
			return "", "", bad
		}
	}
	return host, port, nil
}

func exchangeTLS(ctx context.Context, conf *tls.Config, timeout time.Duration, m *dns.Msg, addr string) (*dns.Msg, error) {
	host, port, err := SplitDoT(addr)
	if err != nil {
		return nil, err
	}
	if conf == nil {
		conf = &tls.Config{}
	}
	conf = conf.Clone()
	conf.ServerName, conf.MinVersion = host, tls.VersionTLS12
	// The wait covers connecting and the answer together, like one UDP try.
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: conf}
	co, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	return exchangeOn(ctx, &dns.Conn{Conn: co}, false, timeout, m, addr)
}
