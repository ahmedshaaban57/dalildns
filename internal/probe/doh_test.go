package probe

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func dohServer(t *testing.T, h http.HandlerFunc) (*httptest.Server, Prober) {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	return ts, Prober{Vantage: "enc", Resolver: ts.URL + "/dns-query", HTTP: ts.Client(), Timeout: time.Second, Tries: 1}
}

func TestDoHQuery(t *testing.T) {
	_, p := dohServer(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if r.Method != "POST" || r.URL.Path != "/dns-query" || r.Header.Get("Content-Type") != "application/dns-message" || q.Unpack(b) != nil || q.Id != 0 {
			http.Error(w, "bad", 400)
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		if q.Question[0].Name == "gone.example." {
			m.Rcode = dns.RcodeNameError
		} else {
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 1.2.3.4")
			m.Answer = append(m.Answer, rr)
		}
		out, _ := m.Pack()
		w.Write(out)
	})
	r := p.Query(context.Background(), "a.example", "A")
	if r.Outcome != OutcomeAnswer || r.Transport != "https" || Addresses(r.Answers)[0] != "1.2.3.4" {
		t.Errorf("%+v", r)
	}
	if r = p.Query(context.Background(), "gone.example", "A"); r.Outcome != OutcomeNXDomain {
		t.Errorf("%+v", r)
	}
	p.Source = "127.0.0.1"
	if r = p.Query(context.Background(), "a.example", "A"); r.Outcome != OutcomeError {
		t.Errorf("source: %+v", r)
	}
}

func TestDoHFailures(t *testing.T) {
	_, p := dohServer(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 403) })
	if r := p.Query(context.Background(), "a.example", "A"); r.Outcome != OutcomeError || !strings.Contains(r.Error, "403") {
		t.Errorf("%+v", r)
	}
	_, p = dohServer(t, func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) })
	p.Timeout = 50 * time.Millisecond
	if r := p.Query(context.Background(), "a.example", "A"); r.Outcome != OutcomeTimeout {
		t.Errorf("%+v", r)
	}
	// Somebody in the middle with their own certificate is never believed.
	_, p = dohServer(t, func(w http.ResponseWriter, r *http.Request) {})
	p.HTTP = nil
	if r := p.Query(context.Background(), "a.example", "A"); r.Outcome != OutcomeError || r.RCode != "" {
		t.Errorf("%+v", r)
	}
}

func TestCheckDoH(t *testing.T) {
	for s, ok := range map[string]bool{"https://1.1.1.1/dns-query": true, "https://dns.quad9.net/dns-query": true,
		"http://1.1.1.1/": false, "https:///x": false, "https://u:p@h/": false, "https://a b/": false} {
		if (CheckDoH(s) == nil) != ok {
			t.Errorf("%s: want ok=%v", s, ok)
		}
	}
}

func TestCheckSite(t *testing.T) {
	ts := httptest.NewTLSServer(nil) // its certificate is for example.com
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	addr := ts.Listener.Addr().String()
	ctx := context.Background()
	if r := CheckSite(ctx, "example.com", addr, time.Second, roots); r != SiteOK {
		t.Errorf("right site: %q", r)
	}
	if r := CheckSite(ctx, "facebook.com", addr, time.Second, roots); r != SiteBad {
		t.Errorf("other site: %q", r)
	}
	if r := CheckSite(ctx, "example.com", addr, time.Second, x509.NewCertPool()); r != SiteBad {
		t.Errorf("untrusted: %q", r)
	}
	if r := CheckSite(ctx, "example.com", "127.0.0.1:1", time.Second, roots); r != SiteUnknown {
		t.Errorf("closed port: %q", r)
	}
}

func TestSiteOwner(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	addr := ts.Listener.Addr().String()
	ctx := context.Background()
	if o := SiteOwner(ctx, "facebook.com", addr, time.Second, roots); !strings.Contains(o, "example.com") {
		t.Errorf("trusted certificate for another name: %q", o)
	}
	if o := SiteOwner(ctx, "facebook.com", addr, time.Second, x509.NewCertPool()); o != "" {
		t.Errorf("untrusted: %q", o)
	}
	if o := SiteOwner(ctx, "facebook.com", "127.0.0.1:1", time.Second, roots); o != "" {
		t.Errorf("closed port: %q", o)
	}
}
