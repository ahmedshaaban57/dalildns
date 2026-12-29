package gui

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// The page and the program must accept and refuse the same addresses.
func TestAddressRulesAgree(t *testing.T) {
	want := map[string]bool{
		"1.1.1.1": true, "1.1.1.1:53": true, "1.1.1.1:0": false, "1.1.1.1:65536": false, "1.1.1.1:00053": true, "999.1.1.1": false,
		"01.1.1.1": false, "1.1.1": false, "0.0.0.0": false, "::": false, "::1": true, "[::1]": true, "[::1]:53": true, "[::1]:0": false, "1::2::3": false,
		"": false, "name.com": false, "javascript:alert(1)": false, "1.1.1.1 ": true,
		"tls://1.1.1.1": true, "tls://1.1.1.1:853": true, "tls://999.1.1.1": false, "tls://dns.quad9.net": true, "tls://dns.quad9.net:0": false,
		"tls://DNS.Quad9.net": true, "tls://": false, "tls:/dns.quad9.net": false, "tls://a/b": false, "tls://a?b": false, "tls://u@h.com": false, "tls://-a.com": false,
		"tls://a..b": false, "tls://2620:fe::fe": true, "tls://[2620:fe::fe]:853": true, "tls://[::]": false, "tls://0.0.0.0": false, "tls://1.2.3": false,
		"https://dns.google/dns-query": true, "https://1.1.1.1/dns-query": true, "http://dns.google/dns-query": false, "https://": false, "https://u:p@dns.google/": false,
	}
	for in, ok := range want {
		if _, err := normAddr(in); (err == nil) != ok {
			t.Errorf("program: %q accepted=%v, want %v", in, err == nil, ok)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed; only the program's side was checked")
	}
	js := appJS
	from, to := strings.Index(js, "  function portOK("), strings.Index(js, "  function validAddr(")
	end := to + strings.Index(js[to:], "\n  }\n") + 5
	i := strings.Index(js, "  var NAME = ")
	name := js[i : i+strings.Index(js[i:], "\n")]
	in, _ := json.Marshal(want)
	out, err := exec.Command(node, "-e", "var location={protocol:\"http:\"};"+name+"\n"+js[from:end]+"\nvar w="+string(in)+
		";for(var k in w)if(!!validAddr(k.trim())!==w[k])console.log(JSON.stringify(k)+' page accepted='+!w[k])").CombinedOutput()
	if err != nil || len(out) > 0 {
		t.Errorf("page: %v\n%s", err, out)
	}
}
