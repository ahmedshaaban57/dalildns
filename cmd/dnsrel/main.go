// Command dnsrel probes DNS resolvers from a vantage point, compares
// observations between vantage points, and runs an offline demo.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"dnsrel/internal/agent"
	"dnsrel/internal/alert"
	"dnsrel/internal/brand"
	"dnsrel/internal/compare"
	"dnsrel/internal/demo"
	"dnsrel/internal/gui"
	"dnsrel/internal/history"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/recheck"
	"dnsrel/internal/serve"
	"dnsrel/internal/sim"
)

const usage = `dnsrel: why does the same hostname resolve differently from two places?

Usage:
  dnsrel gui      [-listen 127.0.0.1:9553] [-open=false]     (simple page in your browser; also what "dnsrel" alone does)
  dnsrel demo     [-fixture F] [-policy P] [-out DIR] [-format text|json]
  dnsrel probe    -vantage NAME -resolver HOST:PORT|system [-names FILE] [-type T]
                  [-timeout D] [-count N] [-interval D] [-source IP] [-round N]
                  [-nx-probe] [-nx-zone Z] [-cd-retry=false] [-tries N] [-out FILE] [NAME[/TYPE] ...]
  dnsrel compare  [-policy P] [-format text|json] OBSERVATIONS.jsonl ...
  dnsrel check    -vantage NAME=HOST:PORT[@SOURCE] -vantage NAME=... [-policy P]
                  [-names FILE] [-count N] [-interval D] [-timeout D] [-out FILE]
                  [-format text|json] [-recheck N] [-nx-probe=false] [-nx-zone Z] [-cd-retry=false] [-tries N] [NAME[/TYPE] ...]
  dnsrel serve    -vantage NAME=HOST:PORT[@SOURCE] -vantage NAME=... [-policy P]
                  [-names FILE] [-listen ADDR] [-interval D] [-window D] [NAME[/TYPE] ...]
                  [-ingest-token T | $DNSREL_INGEST_TOKEN] [-allow-vantage V ...] [-tls-cert F -tls-key F]
                  [-history FILE] [-nx-probe=false] [-nx-zone Z] [-cd-retry=false] [-tries N] [-view-token T | $DNSREL_VIEW_TOKEN]
                  [-alert-webhook URL | $DNSREL_ALERT_WEBHOOK] [-alert-min LOW|MEDIUM|HIGH]
  dnsrel history  [-format text|json] FILE       (when each finding started and ended)
  dnsrel agent    -vantage NAME -resolver HOST:PORT -push URL [-token T | $DNSREL_TOKEN]
                  [-names FILE] [-interval D] [-ca FILE] [-edns N] [-nx-probe=false] [-nx-zone Z] [-cd-retry=false] [-tries N] [NAME[/TYPE] ...]
  dnsrel simulate [-fixture F] [-at RFC3339]
  dnsrel selftest [-fixture F] [-policy P] [-lookup NAME]   (first-run check of this computer)
  dnsrel wait-http [-url URL] [-timeout D]                  (used by the Windows launchers)
  dnsrel gateway  [-all]        (this computer's router: its IPv4 default gateway)

Run "dnsrel <command> -h" for the flags of each command.
`

func main() {
	args := os.Args
	if len(args) < 2 {
		args = []string{args[0], "gui"} // a double-click on dnsrel.exe
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var err error
	switch args[1] {
	case "gui":
		err = cmdGUI(ctx, args[2:], os.Stdout)
	case "demo":
		err = cmdDemo(ctx, args[2:], os.Stdout)
	case "probe":
		err = cmdProbe(ctx, args[2:], os.Stdout)
	case "compare":
		err = cmdCompare(args[2:], os.Stdout)
	case "check":
		err = cmdCheck(ctx, args[2:], os.Stdout)
	case "serve":
		err = cmdServe(ctx, args[2:], os.Stderr)
	case "agent":
		err = cmdAgent(ctx, args[2:], os.Stderr)
	case "history":
		err = cmdHistory(args[2:], os.Stdout)
	case "simulate":
		err = cmdSimulate(ctx, args[2:], os.Stdout)
	case "selftest":
		err = cmdSelftest(ctx, args[2:], os.Stdout)
	case "wait-http":
		err = cmdWaitHTTP(ctx, args[2:])
	case "gateway":
		err = cmdGateway(args[2:], os.Stdout, probe.SystemGateways)
	case "version", "-version", "--version":
		fmt.Println("dnsrel", brand.Version, buildVersion())
		return
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsrel:", err)
		os.Exit(1)
	}
}

func cmdGUI(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("gui", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:9553", "address for the page (must be this computer only)")
	open := fs.Bool("open", true, "open the page in your default browser")
	remote := fs.Bool("allow-remote", false, "")
	fs.Parse(args)
	return gui.Run(ctx, gui.Options{Listen: *listen, Open: *open, AllowRemote: *remote}, stdout)
}

func cmdDemo(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	fixture := fs.String("fixture", "fixtures/demo.yaml", "scenario fixture")
	pol := fs.String("policy", "fixtures/policy.yaml", "policy file")
	outDir := fs.String("out", "out", "directory for observations.jsonl, report.txt and report.json")
	format := fs.String("format", "text", "report printed to stdout: text, json, markdown or html")
	fs.Parse(args)

	fx, err := sim.LoadFixture(*fixture)
	if err != nil {
		return err
	}
	p, err := policy.Load(*pol)
	if err != nil {
		return err
	}
	obs, err := demo.Run(ctx, fx)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(*outDir, "observations.jsonl"), func(w io.Writer) error {
		return probe.WriteJSONL(w, obs)
	}); err != nil {
		return err
	}
	rep := compare.Run(obs, p)
	rep.GeneratedFrom = []string{*fixture + " (simulated resolvers on 127.0.0.1)"}
	rep.Intro = []string{"This is the offline DEMO. Both DNS servers (\"office\" and \"vpn\") are SIMULATED on this computer (127.0.0.1), and the problems were planted on purpose to show what dnsrel can detect. The findings are expected and say nothing about your own network. To test your real DNS, double-click START_DNSREL.bat (Windows) or run dnsrel gui."}
	if err := writeFile(filepath.Join(*outDir, "report.txt"), func(w io.Writer) error {
		compare.WriteText(w, rep)
		return nil
	}); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(*outDir, "report.json"), func(w io.Writer) error {
		return compare.WriteJSON(w, rep)
	}); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(*outDir, "report.html"), func(w io.Writer) error {
		return compare.WriteHTML(w, rep)
	}); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(*outDir, "report.md"), func(w io.Writer) error {
		return compare.WriteMarkdown(w, rep)
	}); err != nil {
		return err
	}
	if err := render(stdout, rep, *format); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s/observations.jsonl, report.txt, report.json, report.html, report.md\n", *outDir)
	return nil
}

func cmdCompare(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("compare", flag.ExitOnError)
	pol := fs.String("policy", "", "policy file (optional)")
	format := fs.String("format", "text", "text, json, markdown or html")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return fmt.Errorf("compare: give one or more observation files")
	}
	obs, err := probe.ReadFiles(fs.Args()...)
	if err != nil {
		return err
	}
	p := policy.Empty()
	if *pol != "" {
		if p, err = policy.Load(*pol); err != nil {
			return err
		}
	}
	// The files may come from runs taken one after the other (VPN off, then
	// on), which are further apart than the default window. A window written
	// in the policy file is a strict limit.
	rep := compare.RunWith(obs, p, compare.Options{SeparateRuns: !p.PairWindowSet})
	rep.GeneratedFrom = fs.Args()
	return render(stdout, rep, *format)
}

func render(w io.Writer, rep compare.Report, format string) error {
	switch format {
	case "text":
		compare.WriteText(w, rep)
		return nil
	case "json":
		return compare.WriteJSON(w, rep)
	case "markdown", "md":
		return compare.WriteMarkdown(w, rep)
	case "html":
		return compare.WriteHTML(w, rep)
	}
	return fmt.Errorf("unknown format %q (text, json, markdown or html)", format)
}

func cmdProbe(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("probe", flag.ExitOnError)
	vantage := fs.String("vantage", "", "name of this vantage point, e.g. office or vpn (required)")
	resolver := fs.String("resolver", "system", `resolver as host:port, or "system": this machine's DNS servers (/etc/resolv.conf, or on Windows the connected adapters), IPv4 and real adapters first, falling back to the next one that replies`)
	names := fs.String("names", "", "file of names to query: one per line, \"name [type]\", # comments")
	qtype := fs.String("type", "A", "default query type")
	timeout := fs.Duration("timeout", 2*time.Second, "per-query timeout")
	count := fs.Int("count", 1, "number of rounds")
	interval := fs.Duration("interval", 60*time.Second, "time between rounds; use more than the TTL to see expiry")
	out := fs.String("out", "", "append observations to this JSONL file (default stdout)")
	source := fs.String("source", "", "local source address to query from (optional)")
	roundBase := fs.Int("round", 0, "round number to record on the first round (0 = none)")
	snoop := fs.Bool("snoop", false, "send RD=0 (non-recursive) queries: ask what the resolver has cached, without making it fetch")
	edns := fs.Int("edns", 0, "EDNS0 UDP size: 0 = 1232, e.g. 4096 to avoid TCP retries where fragments pass, -1 = no EDNS")
	cdRetry := fs.Bool("cd-retry", true, cdRetryHelp)
	tries := fs.Int("tries", 2, triesHelp)
	nxProbe := fs.Bool("nx-probe", false, nxProbeHelp)
	nxZone := fs.String("nx-zone", "com", nxZoneHelp)
	explain := fs.Bool("explain", false, "also print one plain-English line per query to stderr")
	fs.Parse(args)
	if *vantage == "" {
		return fmt.Errorf("probe: -vantage is required")
	}
	queries, err := loadQueries(*names, fs.Args(), *qtype)
	if err != nil {
		return err
	}
	if len(queries) == 0 {
		return fmt.Errorf("probe: no names given")
	}
	if *snoop {
		queries = append(queries, controlQuery(queries[0].Name))
	}
	p := probe.Prober{Vantage: *vantage, Resolver: *resolver, Timeout: *timeout, Source: *source, NoRecurse: *snoop, UDPSize: *edns, CDRetry: *cdRetry, Tries: *tries}
	// With -resolver system, try this computer's DNS servers in order (IPv4
	// and real adapters first) and keep the first that replies to the first
	// query; that reply is round 1's first observation.
	var first *probe.Result
	if *explain {
		fmt.Fprintf(os.Stderr, "dnsrel probe, build %s\n", buildVersion())
	}
	if *resolver == "system" {
		cands, err := probe.SystemResolvers()
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "dnsrel probe: this computer's DNS servers, in the order tried:\n")
		for i, c := range cands {
			fmt.Fprintf(os.Stderr, "  %d. %s\n", i+1, c)
		}
		attempts, ok := probe.FirstResponding(ctx, p, cands, queries[0].Name, queries[0].Type)
		for _, a := range attempts {
			if !probe.Responded(a.Result) {
				fmt.Fprintf(os.Stderr, "dnsrel probe: %s: no reply (%s), trying the next one\n", a.Candidate.Addr, a.Result.Outcome)
			}
		}
		if !ok {
			// Keep the failed attempts as evidence before giving up.
			var batch []probe.Result
			for _, a := range attempts {
				batch = append(batch, a.Result)
			}
			if err := writeProbeResults(*out, stdout, batch); err != nil {
				return err
			}
			fmt.Fprint(os.Stderr, "\n"+probe.NoServerMessage(attempts, queries[0].Name, *timeout))
			return fmt.Errorf("probe: none of this computer's %d DNS server(s) replied", len(attempts))
		}
		last := attempts[len(attempts)-1]
		p.Resolver = last.Candidate.Addr
		first = &last.Result
		fmt.Fprintf(os.Stderr, "dnsrel probe: using %s\n", last.Candidate)
	}
	w := stdout
	if *out != "" {
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	problems := 0
	for round := 1; round <= *count; round++ {
		if round > 1 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(*interval):
			}
		}
		var batch []probe.Result
		for i, q := range queries {
			var r probe.Result
			if round == 1 && i == 0 && first != nil {
				r = *first
			} else {
				r = p.Query(ctx, q.Name, q.Type)
			}
			if *explain {
				fmt.Fprintln(os.Stderr, probe.Explain(r))
			}
			if !probe.Responded(r) {
				problems++
			}
			if *snoop && strings.HasPrefix(q.Name, controlPrefix) {
				r.SnoopControl = true
			}
			if *roundBase > 0 {
				r.Round = *roundBase + round - 1
			}
			batch = append(batch, r)
		}
		if z := nxZoneOrOff(*nxProbe, *nxZone); z != "" {
			r := p.Query(ctx, probe.NXName(z), "A")
			r.Mode = probe.ModeNXProbe
			if *roundBase > 0 {
				r.Round = *roundBase + round - 1
			}
			batch = append(batch, r)
		}
		if err := probe.WriteJSONL(w, batch); err != nil {
			return err
		}
	}
	if *explain && problems > 0 {
		fmt.Fprintf(os.Stderr, "%d quer(ies) got no reply from %s. Try again with -timeout 5s; if it keeps happening, a firewall or VPN may be blocking DNS.\n", problems, p.Resolver)
	}
	return nil
}

// writeProbeResults appends results to file (or w when file is empty).
func writeProbeResults(file string, w io.Writer, rs []probe.Result) error {
	if file == "" {
		return probe.WriteJSONL(w, rs)
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	return probe.WriteJSONL(f, rs)
}

func loadQueries(file string, args []string, defType string) ([]sim.Query, error) {
	var qs []sim.Query
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" || strings.HasPrefix(s, "#") {
			return
		}
		f := strings.Fields(strings.ReplaceAll(s, "/", " "))
		q := sim.Query{Name: f[0], Type: defType}
		if len(f) > 1 {
			q.Type = strings.ToUpper(f[1])
		}
		qs = append(qs, q)
	}
	if file != "" {
		fh, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer fh.Close()
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			add(sc.Text())
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	for _, a := range args {
		add(a)
	}
	return qs, nil
}

func cmdSimulate(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("simulate", flag.ExitOnError)
	fixture := fs.String("fixture", "fixtures/demo.yaml", "scenario fixture")
	at := fs.String("at", "", "simulated time (RFC3339); default is the fixture start")
	fs.Parse(args)
	fx, err := sim.LoadFixture(*fixture)
	if err != nil {
		return err
	}
	t := fx.Start
	if *at != "" {
		if t, err = time.Parse(time.RFC3339, *at); err != nil {
			return err
		}
	}
	clock := sim.NewFakeClock(t)
	for _, def := range fx.Resolvers {
		r, err := sim.NewResolver(def, fx.Zone, clock)
		if err != nil {
			return err
		}
		if err := r.Start(); err != nil {
			return err
		}
		defer r.Stop()
		fmt.Fprintf(stdout, "%-8s listening on %s  (try: dig @%s -p %s intranet.%s)\n",
			def.Vantage, r.Addr(), host(r.Addr()), port(r.Addr()), strings.TrimSuffix(fx.Zone, "."))
	}
	fmt.Fprintf(stdout, "simulated clock frozen at %s; Ctrl-C to stop\n", t.UTC().Format(time.RFC3339))
	<-ctx.Done()
	return nil
}

func host(a string) string { return a[:strings.LastIndex(a, ":")] }
func port(a string) string { return a[strings.LastIndex(a, ":")+1:] }

func writeFile(path string, fn func(io.Writer) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// cmdCheck probes several resolvers from this host in the same rounds and
// prints the comparison: one command for "do these resolvers agree, and if
// not, why?". Each -vantage is NAME=HOST:PORT, optionally @SOURCE to pin the
// local address (for split-horizon servers that choose by client address).
func cmdCheck(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	var vantages multiFlag
	fs.Var(&vantages, "vantage", "NAME=HOST:PORT[@SOURCE]; repeat for each resolver (at least two)")
	pol := fs.String("policy", "", "policy file (optional)")
	names := fs.String("names", "", "file of names to query")
	qtype := fs.String("type", "A", "default query type")
	count := fs.Int("count", 3, "number of rounds")
	interval := fs.Duration("interval", 30*time.Second, "time between rounds")
	timeout := fs.Duration("timeout", 2*time.Second, "per-query timeout")
	out := fs.String("out", "", "also append observations to this JSONL file")
	format := fs.String("format", "text", "text, json, markdown or html")
	reask := fs.Int("recheck", 3, "re-ask names that disagree this many times right after each round (0 = off)")
	reaskGap := fs.Duration("recheck-gap", 200*time.Millisecond, "pause before each re-ask")
	nxProbe := fs.Bool("nx-probe", true, nxProbeHelp)
	nxZone := fs.String("nx-zone", "com", nxZoneHelp)
	cdRetry := fs.Bool("cd-retry", true, cdRetryHelp)
	tries := fs.Int("tries", 2, triesHelp)
	fs.Parse(args)
	if len(vantages) < 2 {
		return fmt.Errorf("check: give at least two -vantage NAME=HOST:PORT")
	}
	probers, err := parseVantages("check", vantages, *timeout)
	setCDRetry(probers, *cdRetry)
	setTries(probers, *tries)
	if err != nil {
		return err
	}
	queries, err := loadQueries(*names, fs.Args(), *qtype)
	if err != nil {
		return err
	}
	if len(queries) == 0 {
		return fmt.Errorf("check: no names given")
	}
	p := policy.Empty()
	if *pol != "" {
		if p, err = policy.Load(*pol); err != nil {
			return err
		}
	}
	applyVantageSettings(probers, p)
	var obs []probe.Result
	for round := 1; round <= *count; round++ {
		if round > 1 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(*interval):
			}
		}
		obs = append(obs, recheck.RoundNX(ctx, probers, queries, round, *reask, *reaskGap, nxZoneOrOff(*nxProbe, *nxZone))...)
		fmt.Fprintf(os.Stderr, "round %d/%d done\n", round, *count)
	}
	if *out != "" {
		if err := appendFile(*out, obs); err != nil {
			return err
		}
	}
	rep := compare.Run(obs, p)
	return render(stdout, rep, *format)
}

const cdRetryHelp = "when a query gets SERVFAIL, ask once more with the CD (checking disabled) bit: an answer then means DNSSEC validation is what fails"

const triesHelp = "UDP attempts per query, sent one after another, each waiting -timeout (like dig +tries); 1 = a single attempt"

// setTries applies -tries to every prober.
func setTries(ps []probe.Prober, n int) {
	for i := range ps {
		ps[i].Tries = n
	}
}

// setCDRetry applies -cd-retry to every prober.
func setCDRetry(ps []probe.Prober, on bool) {
	for i := range ps {
		ps[i].CDRetry = on
	}
}

const (
	nxProbeHelp = "also ask each resolver for a random name that cannot exist: an address back means it rewrites missing names, no reply means it swallows them"
	nxZoneHelp  = "zone for the missing-name check's random names (default com, where ISP rewriting happens; use your own zone in a lab)"
)

// nxZoneOrOff is the zone to test, or "" when the check is off.
func nxZoneOrOff(on bool, zone string) string {
	if !on {
		return ""
	}
	if zone == "" {
		return "com"
	}
	return zone
}

func parseVantages(cmd string, vantages []string, timeout time.Duration) ([]probe.Prober, error) {
	var probers []probe.Prober
	for _, v := range vantages {
		name, rest, ok := strings.Cut(v, "=")
		if !ok || name == "" || rest == "" {
			return nil, fmt.Errorf("%s: bad -vantage %q, want NAME=HOST:PORT[@SOURCE]", cmd, v)
		}
		addr, src, _ := strings.Cut(rest, "@")
		probers = append(probers, probe.Prober{Vantage: name, Resolver: addr, Source: src, Timeout: timeout})
	}
	return probers, nil
}

// cmdServe probes continuously and serves /metrics (Prometheus), /report,
// /report.json and a live HTML page.
func cmdServe(ctx context.Context, args []string, logw io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	var vantages multiFlag
	fs.Var(&vantages, "vantage", "NAME=HOST:PORT[@SOURCE]; repeat for each resolver (at least two)")
	pol := fs.String("policy", "", "policy file (optional)")
	names := fs.String("names", "", "file of names to query")
	qtype := fs.String("type", "A", "default query type")
	listen := fs.String("listen", "127.0.0.1:9553", "HTTP listen address")
	interval := fs.Duration("interval", 30*time.Second, "time between rounds")
	window := fs.Duration("window", 10*time.Minute, "how long observations are kept for the comparison")
	timeout := fs.Duration("timeout", 2*time.Second, "per-query timeout")
	reask := fs.Int("recheck", 3, "re-ask names that disagree this many times right after each round (0 = off)")
	reaskGap := fs.Duration("recheck-gap", 200*time.Millisecond, "pause before each re-ask")
	ingestToken := fs.String("ingest-token", os.Getenv("DNSREL_INGEST_TOKEN"), "accept observations from remote agents on POST /ingest with this bearer token (default $DNSREL_INGEST_TOKEN)")
	var allowed multiFlag
	fs.Var(&allowed, "allow-vantage", "vantage name remote agents may report as; repeat (default: any)")
	tlsCert := fs.String("tls-cert", "", "serve HTTPS with this certificate (PEM)")
	tlsKey := fs.String("tls-key", "", "private key for -tls-cert (PEM)")
	viewToken := fs.String("view-token", os.Getenv("DNSREL_VIEW_TOKEN"), "require this token for the page, /metrics, /report and /history.json: Bearer token, or any user name with it as the password in a browser (default $DNSREL_VIEW_TOKEN)")
	alertURL := fs.String("alert-webhook", os.Getenv("DNSREL_ALERT_WEBHOOK"), "post findings that open, change or close to this webhook URL (Slack, Teams Workflows, Mattermost; default $DNSREL_ALERT_WEBHOOK)")
	alertMin := fs.String("alert-min", "MEDIUM", "lowest severity to alert on: LOW, MEDIUM or HIGH")
	histFile := fs.String("history", "", "append when each finding starts, changes class and ends to this JSONL file (replayed on restart)")
	nxProbe := fs.Bool("nx-probe", true, nxProbeHelp)
	nxZone := fs.String("nx-zone", "com", nxZoneHelp)
	cdRetry := fs.Bool("cd-retry", true, cdRetryHelp)
	tries := fs.Int("tries", 2, triesHelp)
	note := fs.String("note", "", "plain-English note shown at the top of the page and reports, e.g. that the resolvers are simulated")
	fs.Parse(args)
	if *ingestToken == "" && len(vantages) < 2 {
		return fmt.Errorf("serve: give at least two -vantage NAME=HOST:PORT, or -ingest-token to collect from agents")
	}
	if *ingestToken != "" && len(*ingestToken) < 16 {
		return fmt.Errorf("serve: -ingest-token must be at least 16 characters")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return fmt.Errorf("serve: give both -tls-cert and -tls-key")
	}
	if *viewToken != "" && len(*viewToken) < 16 {
		return fmt.Errorf("serve: -view-token must be at least 16 characters")
	}
	probers, err := parseVantages("serve", vantages, *timeout)
	setCDRetry(probers, *cdRetry)
	setTries(probers, *tries)
	if err != nil {
		return err
	}
	queries, err := loadQueries(*names, fs.Args(), *qtype)
	if err != nil {
		return err
	}
	if len(queries) == 0 && len(probers) > 0 {
		return fmt.Errorf("serve: no names given")
	}
	p := policy.Empty()
	if *pol != "" {
		if p, err = policy.Load(*pol); err != nil {
			return err
		}
	}
	applyVantageSettings(probers, p)
	m := &serve.Monitor{Probers: probers, Queries: queries, Policy: p, Window: *window, Recheck: *reask, RecheckGap: *reaskGap,
		NXZone: nxZoneOrOff(*nxProbe, *nxZone), IngestToken: *ingestToken, ViewToken: *viewToken}
	if *note != "" {
		m.Intro = []string{*note}
	}
	if *histFile != "" {
		h, f, err := openHistory(*histFile)
		if err != nil {
			return err
		}
		defer f.Close()
		m.History = h
		fmt.Fprintf(logw, "dnsrel serve: history in %s (%d open, %d resolved episodes loaded)\n",
			*histFile, len(h.Open()), len(h.Closed()))
	}
	if *alertURL != "" {
		if !alert.ValidSeverity(*alertMin) {
			return fmt.Errorf("serve: -alert-min %q: use LOW, MEDIUM or HIGH", *alertMin)
		}
		if m.History == nil {
			m.History = history.New(io.Discard) // alerts need open/close tracking
		}
		wh := &alert.Webhook{URL: *alertURL, MinSeverity: *alertMin,
			Logf: func(f string, v ...any) { fmt.Fprintf(logw, "dnsrel serve: "+f+"\n", v...) }}
		m.Alert = func(evs []history.Event) { wh.Send(ctx, evs) }
		fmt.Fprintf(logw, "dnsrel serve: alerts at %s and above go to the webhook\n", strings.ToUpper(*alertMin))
	}
	if len(allowed) > 0 {
		m.AllowedVantages = map[string]bool{}
		for _, v := range allowed {
			m.AllowedVantages[v] = true
		}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("%w (another program may use this port, or Windows reserves it: give another one with -listen)", err)
	}
	srv := &http.Server{Handler: m.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go m.Run(ctx, *interval)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srv.Shutdown(sctx)
	}()
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	fmt.Fprintf(logw, "dnsrel serve: %s://%s/ (metrics at /metrics), %d names x %d local vantages every %s\n",
		scheme, ln.Addr(), len(queries), len(probers), *interval)
	if *viewToken == "" && !isLoopback(ln.Addr()) {
		fmt.Fprintf(logw, "dnsrel serve: WARNING: the page and /metrics are open to anyone who can reach %s; set -view-token\n", ln.Addr())
	}
	if *viewToken != "" && scheme == "http" && !isLoopback(ln.Addr()) {
		fmt.Fprintf(logw, "dnsrel serve: WARNING: the view token travels unencrypted; use -tls-cert/-tls-key or a TLS reverse proxy\n")
	}
	if *ingestToken != "" {
		fmt.Fprintf(logw, "dnsrel serve: accepting agent observations on POST /ingest\n")
		if scheme == "http" && !isLoopback(ln.Addr()) {
			fmt.Fprintf(logw, "dnsrel serve: WARNING: the ingest token travels unencrypted; use -tls-cert/-tls-key or a TLS reverse proxy\n")
		}
	}
	var serr error
	if *tlsCert != "" {
		serr = srv.ServeTLS(ln, *tlsCert, *tlsKey)
	} else {
		serr = srv.Serve(ln)
	}
	if serr != nil && serr != http.ErrServerClosed {
		return serr
	}
	return nil
}

// openHistory replays an existing history file and opens it for appending.
func openHistory(path string) (*history.History, *os.File, error) {
	var h *history.History
	if r, err := os.Open(path); err == nil {
		h, err = history.Load(r, nil)
		r.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return nil, nil, err
	}
	if h == nil {
		h = history.New(f)
	} else {
		h.SetWriter(f)
	}
	return h, f, nil
}

// cmdHistory prints the episodes recorded by "serve -history FILE".
func cmdHistory(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("history", flag.ExitOnError)
	format := fs.String("format", "text", "text, json, markdown or html")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("history: give the history file written by serve -history")
	}
	r, err := os.Open(fs.Arg(0))
	if err != nil {
		return err
	}
	defer r.Close()
	h, err := history.Load(r, nil)
	if err != nil {
		return err
	}
	if *format == "json" {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(struct {
			Open   []history.Episode `json:"open"`
			Closed []history.Episode `json:"closed"`
		}{h.Open(), h.Closed()})
	}
	return history.WriteText(stdout, h)
}

func isLoopback(a net.Addr) bool {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.IP.IsLoopback()
	}
	return false
}

// cmdAgent probes one vantage every interval and pushes the observations to
// a central "dnsrel serve -ingest-token ...".
func cmdAgent(ctx context.Context, args []string, logw io.Writer) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	vantage := fs.String("vantage", "", "name of this vantage point (required)")
	resolver := fs.String("resolver", "system", `resolver as host:port, or "system"`)
	names := fs.String("names", "", "file of names to query")
	qtype := fs.String("type", "A", "default query type")
	push := fs.String("push", "", "collector base URL, e.g. https://dnsrel.example:9553 (required)")
	token := fs.String("token", os.Getenv("DNSREL_TOKEN"), "bearer token for the collector (default $DNSREL_TOKEN)")
	ca := fs.String("ca", "", "extra CA certificate (PEM) to trust for the collector")
	interval := fs.Duration("interval", 30*time.Second, "time between rounds")
	timeout := fs.Duration("timeout", 2*time.Second, "per-query timeout")
	source := fs.String("source", "", "local source address to query from (optional)")
	edns := fs.Int("edns", 0, "EDNS0 UDP size: 0 = 1232, -1 = no EDNS")
	count := fs.Int("count", 0, "stop after this many rounds (0 = run until interrupted)")
	reask := fs.Int("recheck", 3, "when the collector says a name disagrees with another site, re-ask it this many times at once (0 = off)")
	reaskGap := fs.Duration("recheck-gap", 200*time.Millisecond, "pause between re-asks")
	nxProbe := fs.Bool("nx-probe", true, nxProbeHelp)
	nxZone := fs.String("nx-zone", "com", nxZoneHelp)
	cdRetry := fs.Bool("cd-retry", true, cdRetryHelp)
	tries := fs.Int("tries", 2, triesHelp)
	fs.Parse(args)
	if *vantage == "" || *push == "" || *token == "" {
		return fmt.Errorf("agent: -vantage, -push and -token (or $DNSREL_TOKEN) are required")
	}
	queries, err := loadQueries(*names, fs.Args(), *qtype)
	if err != nil {
		return err
	}
	if len(queries) == 0 {
		return fmt.Errorf("agent: no names given")
	}
	if *resolver == "system" {
		cands, err := probe.SystemResolvers()
		if err != nil {
			return err
		}
		// Use the first of this machine's servers that replies; if none
		// does yet, start with the first and let the timeouts be recorded.
		base := probe.Prober{Vantage: *vantage, Timeout: *timeout, Source: *source, UDPSize: *edns, CDRetry: *cdRetry, Tries: *tries}
		attempts, ok := probe.FirstResponding(ctx, base, cands, queries[0].Name, queries[0].Type)
		*resolver = cands[0].Addr
		if ok {
			*resolver = attempts[len(attempts)-1].Candidate.Addr
		}
		fmt.Fprintf(logw, "dnsrel agent %s: using resolver %s\n", *vantage, *resolver)
	}
	client, err := agent.NewClient(*ca)
	if err != nil {
		return err
	}
	a := &agent.Agent{Prober: probe.Prober{Vantage: *vantage, Resolver: *resolver, Timeout: *timeout, Source: *source, UDPSize: *edns, CDRetry: *cdRetry, Tries: *tries},
		Queries: queries, URL: *push, Token: *token, Client: client, Recheck: *reask, RecheckGap: *reaskGap,
		NXZone: nxZoneOrOff(*nxProbe, *nxZone)}
	logf := func(f string, v ...any) {
		fmt.Fprintf(logw, "dnsrel agent %s: "+f+"\n", append([]any{*vantage}, v...)...)
	}
	if *count > 0 {
		var last error
		for i := 0; i < *count; i++ {
			if i > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(*interval):
				}
			}
			n, err := a.Round(ctx)
			last = err
			if err != nil {
				pending, _ := a.Pending()
				logf("push failed (%d kept for retry): %v", pending, err)
			} else {
				logf("pushed %d observations", n)
			}
		}
		return last
	}
	a.Run(ctx, *interval, logf)
	return nil
}

// applyVantageSettings copies per-vantage probe settings from the policy.
func applyVantageSettings(probers []probe.Prober, p *policy.Policy) {
	for i := range probers {
		if v, ok := p.Vantages[probers[i].Vantage]; ok && v.EDNSUDPSize != 0 {
			probers[i].UDPSize = v.EDNSUDPSize
		}
	}
}

func appendFile(path string, obs []probe.Result) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if err := probe.WriteJSONL(f, obs); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

const controlPrefix = "dnsrel-snoop-control-"

// controlQuery returns a random, certainly-uncached name in the same zone as
// name. Its RD=0 answer shows whether the resolver really answers from cache
// only: a resolver that returns NXDOMAIN or data for it went and asked.
func controlQuery(name string) sim.Query {
	zone := strings.TrimSuffix(name, ".")
	if i := strings.Index(zone, "."); i >= 0 {
		zone = zone[i+1:]
	}
	b := make([]byte, 4)
	rand.Read(b)
	return sim.Query{Name: fmt.Sprintf("%s%x.%s", controlPrefix, b, zone), Type: "A"}
}

// cmdGateway prints this computer's router address (IPv4 default gateway of
// the best real adapter), so a launcher can probe the router's own DNS
// without knowing the address. With -all it lists every gateway found, with
// its adapter.
func cmdGateway(args []string, stdout io.Writer, find func() ([]probe.Gateway, error)) error {
	fs := flag.NewFlagSet("gateway", flag.ExitOnError)
	all := fs.Bool("all", false, "list every IPv4 gateway with its adapter, best first")
	fs.Parse(args)
	gs, err := find()
	if err != nil {
		return err
	}
	if !*all {
		fmt.Fprintln(stdout, gs[0].IP)
		return nil
	}
	for _, g := range gs {
		line := g.IP + "  (" + g.Adapter
		if g.Note != "" {
			line += ", " + g.Note
		}
		fmt.Fprintln(stdout, line+")")
	}
	return nil
}
