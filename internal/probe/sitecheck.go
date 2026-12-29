package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"sort"
	"strings"
	"time"
)

// SiteCheck says whether an address really belongs to a website.
type SiteCheck string

const (
	SiteUnknown SiteCheck = ""         // could not tell: no HTTPS, expired certificate
	SiteOK      SiteCheck = "ok"       // the address proved it is the site
	SiteBad     SiteCheck = "bad"      // the address answered with somebody else's certificate
	SiteNoReply SiteCheck = "no reply" // time ran out: a slow connection or a silent address
)

// CheckSite makes a TLS connection to addr (host:port), asks for name and looks
// at the certificate. Big sites have many addresses; only the real ones can show
// a valid certificate for the name. No page is requested. roots nil means the
// computer's own list of trusted authorities.
func CheckSite(ctx context.Context, name, addr string, timeout time.Duration, roots *x509.CertPool) SiteCheck {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: &tls.Config{ServerName: name, RootCAs: roots}}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err == nil {
		c.Close()
		return SiteOK
	}
	var host x509.HostnameError
	var auth x509.UnknownAuthorityError
	if errors.As(err, &host) || errors.As(err, &auth) {
		return SiteBad
	}
	if isTimeout(err) || ctx.Err() != nil {
		return SiteNoReply
	}
	return SiteUnknown
}

// CheckSitePatiently is CheckSite with a second, longer attempt when time ran
// out: one lost packet can cost a slow connection more than a second.
func CheckSitePatiently(ctx context.Context, name, addr string, timeout time.Duration, roots *x509.CertPool) SiteCheck {
	r := CheckSite(ctx, name, addr, timeout, roots)
	if r == SiteNoReply && ctx.Err() == nil {
		r = CheckSite(ctx, name, addr, 2*timeout, roots)
	}
	return r
}

// SiteOwner makes the same connection and returns the names in the certificate
// that addr shows when a trusted authority signed it, whatever names those are.
// Two addresses with the same result are run by the same operator. "" means that
// there was no such certificate.
func SiteOwner(ctx context.Context, name, addr string, timeout time.Duration, roots *x509.CertPool) string {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	owner := ""
	// The certificate is checked here instead, without comparing the name. The
	// connection is closed at once and carries nothing.
	conf := &tls.Config{ServerName: name, InsecureSkipVerify: true, VerifyConnection: func(s tls.ConnectionState) error {
		opts := x509.VerifyOptions{Roots: roots, Intermediates: x509.NewCertPool()}
		for _, c := range s.PeerCertificates[1:] {
			opts.Intermediates.AddCert(c)
		}
		if _, err := s.PeerCertificates[0].Verify(opts); err != nil {
			return err
		}
		names := append([]string{}, s.PeerCertificates[0].DNSNames...)
		sort.Strings(names)
		owner = strings.Join(names, " ")
		return nil
	}}
	d := tls.Dialer{NetDialer: &net.Dialer{}, Config: conf}
	if c, err := d.DialContext(ctx, "tcp", addr); err == nil {
		c.Close()
		return owner
	}
	return ""
}
