package probe

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestSplitDoT(t *testing.T) {
	for s, want := range map[string]string{
		"tls://1.1.1.1": "1.1.1.1 853", "tls://1.1.1.1:8853": "1.1.1.1 8853", "tls://dns.quad9.net": "dns.quad9.net 853",
		"tls://dns.quad9.net:853": "dns.quad9.net 853", "tls://2620:fe::fe": "2620:fe::fe 853", "tls://[2620:fe::fe]": "2620:fe::fe 853",
		"tls://[2620:fe::fe]:8853": "2620:fe::fe 8853",
		"tls://":                   "", "tls://999.1.1.1": "", "tls://1.1.1.1:0": "", "tls://1.1.1.1:99999": "", "tls://a b": "", "tls://a/b": "", "tls://u@h": "", "tls://-a.com": "", "tls://a..b": "",
	} {
		h, p, err := SplitDoT(s)
		if got := strings.TrimSpace(h + " " + p); got != want || (err != nil) != (want == "") {
			t.Errorf("%s: got %q, %v; want %q", s, got, err, want)
		}
		if (CheckEncrypted(s) == nil) != (want != "") {
			t.Errorf("CheckEncrypted(%s) disagrees", s)
		}
	}
}

// dotServer answers over TLS with a certificate for example.com and 127.0.0.1.
func dotServer(t *testing.T, h dns.HandlerFunc) (string, *tls.Config) {
	t.Helper()
	ts := httptest.NewTLSServer(nil)
	cert := ts.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: cert})
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{Listener: l, Handler: h}
	go s.ActivateAndServe()
	t.Cleanup(func() { s.Shutdown() })
	return "tls://" + l.Addr().String(), &tls.Config{RootCAs: roots}
}

func TestDoTQuery(t *testing.T) {
	addr, conf := dotServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		switch q.Question[0].Name {
		case "gone.example.":
			m.Rcode = dns.RcodeNameError
		case "slow.example.":
			time.Sleep(400 * time.Millisecond)
		case "liar.example.": // another question's answer must not be believed
			m.Question[0].Name = "other.example."
		default:
			rr, _ := dns.NewRR(q.Question[0].Name + " 60 IN A 1.2.3.4")
			m.Answer = append(m.Answer, rr)
		}
		w.WriteMsg(m)
	})
	p := Prober{Vantage: "enc", Resolver: addr, TLS: conf, Timeout: 200 * time.Millisecond, Tries: 1}
	ask := func(n string) Result { return p.Query(context.Background(), n, "A") }
	if r := ask("a.example"); r.Outcome != OutcomeAnswer || r.Transport != "tls" || Addresses(r.Answers)[0] != "1.2.3.4" {
		t.Errorf("%+v", r)
	}
	if r := ask("gone.example"); r.Outcome != OutcomeNXDomain {
		t.Errorf("%+v", r)
	}
	if r := ask("slow.example"); r.Outcome != OutcomeTimeout {
		t.Errorf("%+v", r)
	}
	if r := ask("liar.example"); r.Outcome != OutcomeError {
		t.Errorf("%+v", r)
	}
	// Without a trusted certificate, or with one for another name, nothing is believed.
	p.TLS = nil
	if r := ask("a.example"); r.Outcome != OutcomeError || r.RCode != "" {
		t.Errorf("untrusted: %+v", r)
	}
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(addr, "tls://"))
	p.TLS, p.Resolver = conf, "tls://localhost:"+port
	if r := ask("a.example"); r.Outcome != OutcomeError || r.RCode != "" {
		t.Errorf("wrong name: %+v", r)
	}
	p.Resolver, p.Source = addr, "127.0.0.1"
	if r := ask("a.example"); r.Outcome != OutcomeError {
		t.Errorf("source: %+v", r)
	}
}
