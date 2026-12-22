//go:build hard

// Package hard is the phase-3 hard test suite: real resolvers, independent
// oracles (dig, kdig), a fault proxy and a hostile server. Run with
// go test -tags hard ./tests/hard/ -v.
package hard

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var (
	dnsrelBin string // built once in TestMain
	repoRoot  string
	nextBlock atomic.Int32
)

const labPort = 5353

// block hands out a unique 127.40.N.0/24 per test; hosts .1 (server),
// .2 and .3 (client source addresses), .4 .. (more servers).
type block struct{ n int32 }

func newBlock() block { return block{nextBlock.Add(1)} }

// IP returns host h of the block.
func (b block) IP(h int) string { return fmt.Sprintf("127.40.%d.%d", b.n, h) }

// Addr returns host:labPort for host h.
func (b block) Addr(h int) string { return fmt.Sprintf("%s:%d", b.IP(h), labPort) }

// Proc is a child process whose whole process group is killed on cleanup.
type Proc struct {
	cmd  *exec.Cmd
	Log  string
	done chan struct{}
}

// start launches a child; it is killed (process group) when the test ends,
// whether it passed or failed.
func start(t *testing.T, name string, args ...string) *Proc {
	t.Helper()
	logf := filepath.Join(t.TempDir(), filepath.Base(name)+".log")
	f, err := os.Create(logf)
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(name, args...)
	c.Stdout, c.Stderr = f, f
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	p := &Proc{cmd: c, Log: logf, done: make(chan struct{})}
	go func() { c.Wait(); f.Close(); close(p.done) }()
	t.Cleanup(func() {
		p.Stop()
		if t.Failed() {
			if b, err := os.ReadFile(logf); err == nil {
				if len(b) > 3000 {
					b = b[len(b)-3000:]
				}
				t.Logf("--- %s log tail ---\n%s", name, b)
			}
		}
	})
	return p
}

// Stop kills the process group and waits for it.
func (p *Proc) Stop() {
	if p.cmd.Process == nil {
		return
	}
	syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
	select {
	case <-p.done:
	case <-time.After(5 * time.Second):
	}
}

// waitDNS waits until addr answers a query (any rcode) for qname.
func waitDNS(t *testing.T, addr, qname string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	c := &dns.Client{Timeout: 400 * time.Millisecond}
	for time.Now().Before(deadline) {
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(qname), dns.TypeA)
		if _, _, err := c.Exchange(m, addr); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("%s did not answer %s within 15s", addr, qname)
}

// need skips a test with a WAITING reason when a tool is missing.
func need(t *testing.T, tools ...string) {
	t.Helper()
	for _, tool := range tools {
		if _, err := lookTool(tool); err != nil {
			t.Skipf("WAITING: tool %q is not installed here", tool)
		}
	}
}

func lookTool(name string) (string, error) {
	if name == "coredns" {
		p := filepath.Join(repoRoot, "tools", "bin", "coredns")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	return exec.LookPath(name)
}

func tool(t *testing.T, name string) string {
	t.Helper()
	p, err := lookTool(name)
	if err != nil {
		t.Skipf("WAITING: tool %q is not installed here", name)
	}
	return p
}

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// ---- running dnsrel -------------------------------------------------------

// Finding is the subset of a report finding the tests read (own struct, so
// the tests do not share types with the product).
type Finding struct {
	QName    string   `json:"qname"`
	QType    string   `json:"qtype"`
	VantageA string   `json:"vantage_a"`
	VantageB string   `json:"vantage_b"`
	Class    string   `json:"class"`
	Severity string   `json:"severity"`
	Summary  string   `json:"summary"`
	Interp   []string `json:"interpretation"`
	Evidence []Obs    `json:"evidence"`
}

// VantageInfo is a report's per-vantage summary.
type VantageInfo struct {
	Name        string `json:"name"`
	Timeouts    int    `json:"timeouts"`
	Count       int    `json:"observations"`
	MissingName string `json:"missing_name_check"`
}

// Report is a parsed `dnsrel ... -format json` report.
type Report struct {
	Findings []Finding     `json:"findings"`
	Vantages []VantageInfo `json:"vantages"`
	Warnings []string      `json:"warnings"`
	Raw      string        `json:"-"`
}

// Obs is one observation line (the JSONL schema, read independently).
type Obs struct {
	ObservedAt time.Time `json:"observed_at"`
	Vantage    string    `json:"vantage"`
	Resolver   string    `json:"resolver"`
	Source     string    `json:"source"`
	QName      string    `json:"qname"`
	QType      string    `json:"qtype"`
	Outcome    string    `json:"outcome"`
	RCode      string    `json:"rcode"`
	Answers    []struct {
		Name string `json:"name"`
		Type string `json:"type"`
		TTL  uint32 `json:"ttl"`
		Data string `json:"data"`
	} `json:"answers"`
	Transport    string   `json:"transport"`
	Error        string   `json:"error"`
	Mode         string   `json:"mode"`
	UDPTruncated bool     `json:"udp_truncated"`
	Tries        int      `json:"tries"`
	TimeoutMS    int      `json:"timeout_ms"`
	CDRetry      string   `json:"cd_retry_outcome"`
	Flags        []string `json:"flags"`
	Recheck      int      `json:"recheck"`
}

// find returns the finding for name (no trailing dot needed) and type A.
func (r *Report) find(name string) *Finding {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for i := range r.Findings {
		f := &r.Findings[i]
		if strings.TrimSuffix(strings.ToLower(f.QName), ".") == name {
			return f
		}
	}
	return nil
}

// classes lists "name:CLASS" for every finding, for failure messages.
func (r *Report) classes() string {
	var s []string
	for _, f := range r.Findings {
		s = append(s, fmt.Sprintf("%s/%s %s(%s) %s|%s", f.QName, f.QType, f.Class, f.Severity, f.VantageA, f.VantageB))
	}
	return strings.Join(s, "; ")
}

// run executes dnsrel with a timeout and returns stdout, stderr, exit code.
func run(t *testing.T, timeout time.Duration, args ...string) (string, string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c := exec.CommandContext(ctx, dnsrelBin, args...)
	var so, se strings.Builder
	c.Stdout, c.Stderr = &so, &se
	err := c.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return so.String(), se.String(), code
}

// CheckOpts configures one `dnsrel check` run.
type CheckOpts struct {
	Vantages []string // NAME=HOST:PORT[@SRC]
	Policy   string
	Names    []string
	Count    int
	Interval string
	Timeout  string
	NXZone   string // "" = nx probe off
	Extra    []string
	Out      string // observations file; default in TempDir
}

// check runs dnsrel check -format json and returns the parsed report and the
// path of the observation file.
func check(t *testing.T, o CheckOpts) (*Report, string) {
	t.Helper()
	if o.Count == 0 {
		o.Count = 2
	}
	if o.Interval == "" {
		o.Interval = "300ms"
	}
	if o.Timeout == "" {
		o.Timeout = "1s"
	}
	if o.Out == "" {
		o.Out = filepath.Join(t.TempDir(), "obs.jsonl")
	}
	args := []string{"check", "-format", "json", "-out", o.Out, "-count", fmt.Sprint(o.Count),
		"-interval", o.Interval, "-timeout", o.Timeout}
	if o.NXZone != "" {
		args = append(args, "-nx-zone", o.NXZone)
	} else {
		args = append(args, "-nx-probe=false")
	}
	if o.Policy != "" {
		args = append(args, "-policy", o.Policy)
	}
	for _, v := range o.Vantages {
		args = append(args, "-vantage", v)
	}
	args = append(args, o.Extra...)
	args = append(args, o.Names...)
	so, se, code := run(t, 3*time.Minute, args...)
	if code != 0 {
		t.Fatalf("dnsrel check exit %d\nstderr: %s\nstdout: %s", code, se, so)
	}
	rep := &Report{Raw: so}
	if err := json.Unmarshal([]byte(so), rep); err != nil {
		t.Fatalf("report is not JSON: %v\n%s", err, so)
	}
	return rep, o.Out
}

// compareFile runs `dnsrel compare -format json` over observation files.
func compareFile(t *testing.T, policy string, files ...string) *Report {
	t.Helper()
	args := []string{"compare", "-format", "json"}
	if policy != "" {
		args = append(args, "-policy", policy)
	}
	args = append(args, files...)
	so, se, code := run(t, time.Minute, args...)
	if code != 0 {
		t.Fatalf("dnsrel compare exit %d: %s", code, se)
	}
	rep := &Report{Raw: so}
	if err := json.Unmarshal([]byte(so), rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, so)
	}
	return rep
}

// wantClass asserts the exact class and, if sev != "", severity of a name.
func wantClass(t *testing.T, r *Report, name, class, sev string) *Finding {
	t.Helper()
	f := r.find(name)
	if f == nil {
		t.Errorf("no finding for %s; findings: %s", name, r.classes())
		return nil
	}
	if f.Class != class || (sev != "" && f.Severity != sev) {
		t.Errorf("%s: got %s (%s), want %s (%s)\n  summary: %s\n  all: %s", name, f.Class, f.Severity, class, sev, f.Summary, r.classes())
	}
	return f
}

func readObs(t *testing.T, path string) []Obs {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []Obs
	for _, l := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(l) == "" || l[0] == '#' {
			continue
		}
		var o Obs
		if err := json.Unmarshal([]byte(l), &o); err != nil {
			t.Fatalf("bad obs line %q: %v", l, err)
		}
		out = append(out, o)
	}
	return out
}

// listenOK reports whether addr can be bound for UDP (used for source IPs).
func listenOK(addr string) bool {
	c, err := net.ListenPacket("udp", addr)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// logTimeline logs vantage, outcome and minimum TTL of every normal
// observation of name, so a failing class can be read against the evidence.
func logTimeline(t *testing.T, obsFile, name string) {
	t.Helper()
	var t0 time.Time
	for _, o := range readObs(t, obsFile) {
		if o.Mode != "" || o.Recheck != 0 || strings.TrimSuffix(o.QName, ".") != name {
			continue
		}
		if t0.IsZero() {
			t0 = o.ObservedAt
		}
		ttl := -1
		for _, a := range o.Answers {
			if ttl < 0 || int(a.TTL) < ttl {
				ttl = int(a.TTL)
			}
		}
		t.Logf("  +%5.1fs %-6s %-8s ttl=%d answers=%d", o.ObservedAt.Sub(t0).Seconds(), o.Vantage, o.Outcome, ttl, len(o.Answers))
	}
}

// runCmd runs a command and returns combined output and exit code.
func runCmd(t *testing.T, name string, args ...string) (string, int) {
	t.Helper()
	c := exec.Command(name, args...)
	out, err := c.CombinedOutput()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			code = -1
		}
	}
	return string(out), code
}

func parseReport(t *testing.T, s string) *Report {
	t.Helper()
	r := &Report{Raw: s}
	if err := json.Unmarshal([]byte(s), r); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	return r
}
