package acceptance

import (
	"bufio"
	"encoding/json"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// F9 (REA): in the live-monitoring run (lab/serve-lab.sh, CAPTURE=1) the
// metrics must match the wire. REA's inspect_packet_capture of serve.pcap
// gives, per tool, vantage and name, the answer count of the last response
// and whether it came over TCP or as truncated UDP.
//
// Agreement checked here:
//   - dnsrel_probe_answers equals REA's last answer count for every name;
//   - dnsrel_probe_udp_truncated is 1 exactly where REA saw TC over UDP, and
//     then REA's last response is TCP with the full set;
//   - blackbox_exporter 0.30.0 probe_dns_answer_rrs equals REA's count
//     (29 and 0 for 100-record answers) while its probe_success is 1. This is
//     the upstream shortcoming that dnsrel_probe_success fixes.
func TestREA_F9_LiveMetricsMatchWire(t *testing.T) {
	var rea struct {
		Findings struct {
			Final map[string]struct {
				ByVantageName map[string]struct {
					LastAnswers    int  `json:"last_answers"`
					LastTCP        bool `json:"last_tcp"`
					LastTC         bool `json:"last_tc"`
					TCUDPResponses int  `json:"tc_udp_responses"`
				} `json:"by_vantage_name"`
			} `json:"final_response_per_tool"`
		} `json:"findings"`
		Calls []struct {
			Tool    string `json:"tool"`
			IsError bool   `json:"is_error"`
		} `json:"calls"`
	}
	b, err := os.ReadFile("../../docs/evidence/rea-serve/serve-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rea); err != nil {
		t.Fatal(err)
	}
	if len(rea.Calls) == 0 || rea.Calls[0].Tool != "inspect_packet_capture" || rea.Calls[0].IsError {
		t.Fatalf("REA evidence must come from a successful inspect_packet_capture call: %+v", rea.Calls)
	}

	dn := metrics(t, "../../docs/evidence/serve-run/dnsrel-metrics.txt")
	wire := rea.Findings.Final["dnsrel"].ByVantageName
	if len(wire) < 7*2 {
		t.Fatalf("REA saw %d vantage/name pairs for dnsrel, want 14", len(wire))
	}
	for k, w := range wire {
		vantage, name, _ := strings.Cut(k, " ")
		sel := `vantage="` + vantage + `",.*qname="` + regexp.QuoteMeta(name) + `\."`
		if got := dn.get(t, "dnsrel_probe_answers", sel); got != w.LastAnswers {
			t.Errorf("%s: dnsrel_probe_answers=%d, REA last response had %d answers", k, got, w.LastAnswers)
		}
		trunc := dn.get(t, "dnsrel_probe_udp_truncated", sel)
		if (trunc == 1) != (w.TCUDPResponses > 0) {
			t.Errorf("%s: udp_truncated=%d but REA saw %d TC UDP responses", k, trunc, w.TCUDPResponses)
		}
		if trunc == 1 && !w.LastTCP {
			t.Errorf("%s: truncated but REA saw no TCP retry", k)
		}
		if dn.get(t, "dnsrel_probe_success", sel) != 1 {
			t.Errorf("%s: dnsrel_probe_success != 1", k)
		}
	}
	for _, v := range []string{"office", "vpn"} {
		if w := wire[v+" huge.corp.example"]; w.LastAnswers != 100 || !w.LastTCP {
			t.Errorf("REA: dnsrel %s huge final response = %+v, want 100 answers over TCP", v, w)
		}
	}

	bb := blackbox(t, "../../docs/evidence/serve-run/blackbox-metrics.txt")
	bwire := rea.Findings.Final["blackbox"].ByVantageName
	for _, k := range []string{"office huge.corp.example", "vpn huge.corp.example", "office big.corp.example", "vpn big.corp.example"} {
		w, ok := bwire[k]
		if !ok {
			t.Fatalf("REA saw no blackbox response for %s", k)
		}
		m := bb[k]
		if m["probe_dns_answer_rrs"] != float64(w.LastAnswers) {
			t.Errorf("%s: blackbox answer_rrs=%v, REA %d", k, m["probe_dns_answer_rrs"], w.LastAnswers)
		}
		if !w.LastTC || w.LastTCP {
			t.Errorf("%s: REA should show blackbox got TC over UDP and no TCP: %+v", k, w)
		}
		if m["probe_success"] != 1 {
			t.Errorf("%s: expected blackbox to report success despite truncation (upstream behaviour changed?)", k)
		}
	}
	if bwire["office huge.corp.example"].LastAnswers != 29 || bwire["vpn huge.corp.example"].LastAnswers != 0 {
		t.Errorf("REA blackbox huge counts: %+v", bwire)
	}
}

type promText []string

func metrics(t *testing.T, path string) promText {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(string(b), "\n")
}

// get returns the integer value of the single series of metric whose labels match sel.
func (p promText) get(t *testing.T, metric, sel string) int {
	t.Helper()
	re := regexp.MustCompile("^" + metric + `\{.*` + sel + `.*\} (\S+)$`)
	var found []string
	for _, l := range p {
		if m := re.FindStringSubmatch(l); m != nil {
			found = append(found, m[1])
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s{%s}: %d series", metric, sel, len(found))
	}
	v, err := strconv.ParseFloat(found[0], 64)
	if err != nil {
		t.Fatal(err)
	}
	return int(v)
}

// blackbox parses the "### vantage name type" sections written by serve-lab.sh.
func blackbox(t *testing.T, path string) map[string]map[string]float64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]map[string]float64{}
	var cur string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "### ") {
			fs := strings.Fields(l)
			cur = fs[1] + " " + fs[2]
			out[cur] = map[string]float64{}
			continue
		}
		fs := strings.Fields(l)
		if len(fs) == 2 && cur != "" {
			v, _ := strconv.ParseFloat(fs[1], 64)
			out[cur][fs[0]] = v
		}
	}
	return out
}
