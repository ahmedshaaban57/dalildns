//go:build hard

package hard

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// OracleStats counts dig/kdig comparisons for the report.
type OracleStats struct {
	mu               sync.Mutex
	Cases            int            `json:"cases_with_oracle"`
	DigCompared      int            `json:"dig_compared"`
	DigMismatch      int            `json:"dig_mismatches"`
	KdigCompared     int            `json:"kdig_compared"`
	KdigMismatch     int            `json:"kdig_mismatches"`
	SkippedDynamic   int            `json:"not_compared_dynamic"`
	SkippedNotNormal int            `json:"not_compared_non_normal_mode"`
	ByCase           map[string]int `json:"observations_by_case"`
	Mismatches       []string       `json:"mismatch_details"`
}

var oracleStats = OracleStats{ByCase: map[string]int{}}

func (s *OracleStats) save(dir string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, _ := json.MarshalIndent(s, "", "  ")
	os.WriteFile(filepath.Join(dir, "oracle.json"), b, 0o644)
}

// view is what both dnsrel and the oracle tools are reduced to.
type view struct {
	Outcome   string // answer, nodata, nxdomain, servfail, refused, timeout, error
	RCode     string
	Answers   []string // sorted "name type data", TTL ignored
	Transport string   // udp | tcp
}

func (v view) String() string {
	a := v.Answers
	if len(a) > 6 {
		a = append(append([]string{}, a[:6]...), fmt.Sprintf("... (%d records total)", len(v.Answers)))
	}
	return fmt.Sprintf("{%s rcode=%s via %s answers=%v}", v.Outcome, v.RCode, v.Transport, a)
}

func normData(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	return strings.Join(strings.Fields(s), " ")
}

func rrKey(name, typ, data string) string {
	return normData(name) + " " + strings.ToUpper(typ) + " " + normData(data)
}

func viewOfObs(o Obs) view {
	v := view{Outcome: o.Outcome, RCode: o.RCode, Transport: o.Transport}
	for _, a := range o.Answers {
		v.Answers = append(v.Answers, rrKey(a.Name, a.Type, a.Data))
	}
	sort.Strings(v.Answers)
	v.Answers = dedupe(v.Answers)
	return v
}

func dedupe(s []string) []string {
	var out []string
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

var (
	reStatus    = regexp.MustCompile(`status: ([A-Z]+)`)
	reTransport = regexp.MustCompile(`\((UDP|TCP)\)`)
)

// parseTool turns dig/kdig text output (+noall +comments +header +answer
// +stats) into a view. qtype is the type asked.
func parseTool(out, qtype string, ran bool) view {
	v := view{Transport: "udp"}
	if m := reStatus.FindStringSubmatch(out); m != nil {
		v.RCode = m[1]
	} else {
		v.Outcome = "timeout"
		return v
	}
	if ms := reTransport.FindAllStringSubmatch(out, -1); len(ms) > 0 {
		v.Transport = strings.ToLower(ms[len(ms)-1][1]) // the last one: after a TC retry it is TCP
	}
	inAnswer := false
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, ";; ANSWER SECTION") {
			inAnswer = true
			continue
		}
		if strings.HasPrefix(l, ";;") || strings.TrimSpace(l) == "" {
			inAnswer = false
			continue
		}
		if inAnswer {
			f := strings.Fields(l)
			if len(f) >= 5 && f[2] == "IN" {
				v.Answers = append(v.Answers, rrKey(f[0], f[3], strings.Join(f[4:], " ")))
			}
		}
	}
	sort.Strings(v.Answers)
	v.Answers = dedupe(v.Answers)
	hasType := false
	for _, a := range v.Answers {
		if strings.Fields(a)[1] == strings.ToUpper(qtype) {
			hasType = true
		}
	}
	switch v.RCode {
	case "NOERROR":
		if hasType {
			v.Outcome = "answer"
		} else {
			v.Outcome = "nodata"
		}
	case "NXDOMAIN":
		v.Outcome = "nxdomain"
	case "SERVFAIL":
		v.Outcome = "servfail"
	case "REFUSED":
		v.Outcome = "refused"
	default:
		v.Outcome = "error"
	}
	return v
}

func splitHostPort(addr string) (string, string) {
	i := strings.LastIndex(addr, ":")
	return addr[:i], addr[i+1:]
}

func runDig(addr, source, qname, qtype string) (string, view) {
	h, p := splitHostPort(addr)
	args := []string{"@" + h, "-p", p, qname, qtype, "+tries=2", "+time=2", "+bufsize=1232",
		"+noall", "+comments", "+answer", "+stats"}
	if source != "" {
		args = append([]string{"-b", source}, args...)
	}
	out, _ := exec.Command("dig", args...).CombinedOutput()
	return string(out), parseTool(string(out), qtype, true)
}

func runKdig(addr, source, qname, qtype string) (string, view) {
	h, p := splitHostPort(addr)
	args := []string{"@" + h, "-p", p, qname, qtype, "+retry=1", "+timeout=2", "+bufsize=1232",
		"+noall", "+comments", "+header", "+answer", "+stats"}
	if source != "" {
		args = append([]string{"-b", source}, args...)
	}
	out, _ := exec.Command("kdig", args...).CombinedOutput()
	return string(out), parseTool(string(out), qtype, true)
}

// dynamicSkip lists qnames whose answer legitimately changes between dnsrel's
// query and the oracle's (cache expiry, upstream stopped).
type dynamicSkip map[string]bool

// oracle re-asks every normal observation in obsFile with dig and kdig and
// fails the test on any difference in outcome, rcode, answer set (order and
// TTL ignored) or transport. Timeouts are compared too (the tool must also
// get no reply), but only the first timeout per vantage+name to bound time.
func oracle(t *testing.T, obsFile string, skip dynamicSkip) {
	t.Helper()
	if _, err := exec.LookPath("dig"); err != nil {
		t.Skip("WAITING: dig is not installed")
	}
	_, kerr := exec.LookPath("kdig")
	obs := readObs(t, obsFile)
	seen := map[string]bool{}
	var compared, digBad, kBad int
	for _, o := range obs {
		if o.Mode != "" || o.Recheck != 0 {
			oracleStats.mu.Lock()
			oracleStats.SkippedNotNormal++
			oracleStats.mu.Unlock()
			continue
		}
		if skip[strings.TrimSuffix(o.QName, ".")] {
			oracleStats.mu.Lock()
			oracleStats.SkippedDynamic++
			oracleStats.mu.Unlock()
			continue
		}
		// One comparison per distinct (vantage, name, type, outcome, answer
		// set): repeated identical rounds add no information.
		want := viewOfObs(o)
		key := fmt.Sprintf("%s|%s|%s|%s", o.Vantage, o.QName, o.QType, want)
		if seen[key] {
			continue
		}
		seen[key] = true
		if want.Outcome == "timeout" && !strings.HasSuffix(key, "timeout") && false {
			continue
		}
		name := strings.TrimSuffix(o.QName, ".")
		dtxt, dv := runDig(o.Resolver, o.Source, name, o.QType)
		compared++
		oracleStats.mu.Lock()
		oracleStats.DigCompared++
		oracleStats.mu.Unlock()
		if !sameView(want, dv) {
			digBad++
			oracleStats.mu.Lock()
			oracleStats.DigMismatch++
			oracleStats.Mismatches = append(oracleStats.Mismatches, fmt.Sprintf("%s dig %s %s: dnsrel %s vs dig %s", t.Name(), o.Vantage, name, want, dv))
			oracleStats.mu.Unlock()
			t.Errorf("ORACLE MISMATCH (dig) %s@%s %s %s\n  dnsrel: %s\n  dig:    %s\n--- dig output ---\n%s", o.Vantage, o.Resolver, name, o.QType, want, dv, clip(dtxt))
		}
		if kerr == nil {
			ktxt, kv := runKdig(o.Resolver, o.Source, name, o.QType)
			oracleStats.mu.Lock()
			oracleStats.KdigCompared++
			oracleStats.mu.Unlock()
			if !sameView(want, kv) {
				kBad++
				oracleStats.mu.Lock()
				oracleStats.KdigMismatch++
				oracleStats.Mismatches = append(oracleStats.Mismatches, fmt.Sprintf("%s kdig %s %s: dnsrel %s vs kdig %s", t.Name(), o.Vantage, name, want, kv))
				oracleStats.mu.Unlock()
				t.Errorf("ORACLE MISMATCH (kdig) %s@%s %s %s\n  dnsrel: %s\n  kdig:   %s\n--- kdig output ---\n%s", o.Vantage, o.Resolver, name, o.QType, want, kv, clip(ktxt))
			}
		}
	}
	oracleStats.mu.Lock()
	oracleStats.Cases++
	oracleStats.ByCase[t.Name()] = compared
	oracleStats.mu.Unlock()
	t.Logf("oracle: %d distinct observations compared with dig and kdig, %d dig mismatches, %d kdig mismatches", compared, digBad, kBad)
	if compared == 0 {
		t.Errorf("oracle compared nothing")
	}
}

// sameView: rcode, outcome, answer set and transport must match. The
// allowed differences are order and TTL (already removed).
func sameView(a, b view) bool {
	if a.Outcome != b.Outcome {
		return false
	}
	if a.Outcome == "timeout" {
		return true
	}
	if a.RCode != b.RCode || a.Transport != b.Transport || len(a.Answers) != len(b.Answers) {
		return false
	}
	for i := range a.Answers {
		if a.Answers[i] != b.Answers[i] {
			return false
		}
	}
	return true
}

var _ = time.Second

func clip(s string) string {
	if len(s) > 1500 {
		return s[:1500] + "\n... (clipped)"
	}
	return s
}
