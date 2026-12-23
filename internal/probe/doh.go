package probe

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Encrypted DNS (DNS over HTTPS, RFC 8484). A resolver written as an https://
// address is asked over HTTPS. Nobody between this computer and that server can
// change its answers unnoticed, so it shows whether plain DNS is being altered.

// IsDoH reports whether resolver is a DNS over HTTPS address.
func IsDoH(resolver string) bool { return strings.HasPrefix(resolver, "https://") }

// CheckDoH returns an error when s is not a usable DNS over HTTPS address.
func CheckDoH(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || strings.ContainsAny(s, " {}") {
		return fmt.Errorf("%q is not an address like https://1.1.1.1/dns-query", s)
	}
	return nil
}

// One transport for all queries, so that they share connections.
var dohClient = &http.Client{
	Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 16, IdleConnTimeout: time.Minute},
	// A DNS server has no reason to send the question elsewhere.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func exchangeHTTPS(ctx context.Context, hc *http.Client, timeout time.Duration, m *dns.Msg, addr string) (*dns.Msg, error) {
	if err := CheckDoH(addr); err != nil {
		return nil, err
	}
	if hc == nil {
		hc = dohClient
	}
	q := m.Copy()
	q.Id = 0 // RFC 8484 section 4.1
	body, err := q.Pack()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, addr, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s replied with HTTP status %d instead of a DNS answer", addr, resp.StatusCode)
	}
	in := new(dns.Msg)
	if err := in.Unpack(raw); err != nil {
		return nil, fmt.Errorf("unreadable reply from %s: %v", addr, err)
	}
	if err := checkReply(q, in, raw); err != nil {
		return nil, fmt.Errorf("bad reply from %s: %v", addr, err)
	}
	return in, nil
}
