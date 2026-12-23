package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"time"
)

// SiteCheck says whether an address really belongs to a website.
type SiteCheck string

const (
	SiteUnknown SiteCheck = ""    // could not tell: no reply, no HTTPS, expired certificate
	SiteOK      SiteCheck = "ok"  // the address proved it is the site
	SiteBad     SiteCheck = "bad" // the address answered with somebody else's certificate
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
	return SiteUnknown
}
