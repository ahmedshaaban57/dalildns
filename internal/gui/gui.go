// Package gui is dnsrel's simple local browser page: pick DNS servers and
// names, press one button, read a plain verdict, open "More details" if wanted.
package gui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"dnsrel/internal/brand"
	"dnsrel/internal/compare"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/recheck"
	"dnsrel/internal/sim"
)

//go:embed page.html
var pageSrc string

//go:embed app.js
var appJS string

//go:embed i18n.js
var i18nJS string

//go:embed style.css
var styleCSS string

var pageTmpl = template.Must(template.New("page").Parse(pageSrc))

// CommonNames is the ready list of well-known sites.
var CommonNames = []string{"google.com", "youtube.com", "facebook.com", "whatsapp.com", "microsoft.com", "wikipedia.org", "github.com", "cloudflare.com", "amazon.com", "apple.com"}

// Server is the GUI's state. Zero values of the tuning fields mean the same
// defaults as `dnsrel check`.
type App struct {
	Port        string // port the page is served on; used by the Host check
	AllowRemote bool   // skip the Host check (not advertised)
	Interval    time.Duration
	Timeout     time.Duration
	Tries       int
	Recheck     int
	RecheckGap  time.Duration
	NXZone      string

	Resolvers func() ([]probe.Candidate, error)
	Gateways  func() ([]probe.Gateway, error)

	// CheckSite asks an address to prove that it is a website; see checkSites.
	CheckSite func(ctx context.Context, name, addr string) probe.SiteCheck
	// SiteOwner names the trusted certificate that an address shows.
	SiteOwner func(ctx context.Context, name, addr string) string
	// HTTP is used for encrypted DNS; nil means the default client.
	HTTP *http.Client
	// TLS is used for DNS over TLS; nil means the default settings.
	TLS *tls.Config
	// Hosts looks names up in this computer's hosts file.
	Hosts func(names []string) (map[string][]string, error)

	Ctx   context.Context
	token string

	mu   sync.Mutex
	jobs map[string]*job
	seq  int
	cdn  *policy.Policy
}

// New returns an App with the defaults of `dnsrel check`.
func New(ctx context.Context) *App {
	b := make([]byte, 16)
	rand.Read(b)
	a := &App{
		Interval: 5 * time.Second, Timeout: 2 * time.Second, Tries: 2, Recheck: 3,
		RecheckGap: 200 * time.Millisecond, NXZone: "com",
		Resolvers: probe.SystemResolvers, Gateways: probe.SystemGateways,
		CheckSite: func(ctx context.Context, name, addr string) probe.SiteCheck {
			return probe.CheckSitePatiently(ctx, name, addr, siteTimeout, nil)
		},
		SiteOwner: func(ctx context.Context, name, addr string) string {
			return probe.SiteOwner(ctx, name, addr, siteTimeout, nil)
		},
		Hosts: probe.HostsEntries,
		Ctx:   ctx, token: hex.EncodeToString(b), jobs: map[string]*job{},
	}
	var y strings.Builder
	y.WriteString("cdn:\n")
	for _, n := range CommonNames {
		y.WriteString("  - name: " + n + "\n")
	}
	a.cdn, _ = policy.Parse([]byte(y.String()))
	return a
}

// Token is the value POST requests must carry in X-Dnsrel-Token.
func (a *App) Token() string { return a.token }

// Handler returns the HTTP handler with the security checks applied.
func (a *App) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", a.handlePage)
	for path, f := range map[string]struct{ ct, body string }{
		"/app.js":    {"text/javascript; charset=utf-8", appJS},
		"/i18n.js":   {"text/javascript; charset=utf-8", i18nJS},
		"/style.css": {"text/css; charset=utf-8", styleCSS},
	} {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", f.ct)
			io.WriteString(w, f.body)
		})
	}
	mux.HandleFunc("/api/setup", a.handleSetup)
	mux.HandleFunc("/api/check", a.handleCheck)
	mux.HandleFunc("/api/job/", a.handleJob)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !a.AllowRemote && !a.hostOK(r.Host) {
			http.Error(w, "This page only answers on this computer (127.0.0.1 or localhost).", http.StatusForbidden)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		if r.Method == http.MethodPost && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Dnsrel-Token")), []byte(a.token)) != 1 {
			http.Error(w, "Missing or wrong token. Reload the page and try again.", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *App) hostOK(h string) bool {
	host, port, err := net.SplitHostPort(h)
	if err != nil || port != a.Port {
		return false
	}
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func (a *App) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	var buf bytes.Buffer
	if err := pageTmpl.Execute(&buf, map[string]any{"Token": a.token, "Name": brand.Name, "NameAR": brand.NameAR, "Version": brand.Version}); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(buf.Bytes())
}

// SetupServer is one choice on the page.
type SetupServer struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Addr  string `json:"addr"`
	Kind  string `json:"kind"` // system, router, cloudflare or google
}

// Setup is the /api/setup reply.
type Setup struct {
	Servers     []SetupServer `json:"servers"`
	CommonNames []string      `json:"common_names"`
	Default     []string      `json:"default"`
	Notes       []string      `json:"notes"`
	// NoteKeys names the notes ("no-system", "no-router") for translation.
	NoteKeys []string `json:"note_keys"`
}

func shortAddr(a string) string {
	if u, err := url.Parse(a); err == nil && probe.IsDoH(a) {
		return u.Host
	}
	if ap, err := netip.ParseAddrPort(a); err == nil && ap.Port() == 53 {
		return ap.Addr().String()
	}
	return a
}

func (a *App) setup() Setup {
	s := Setup{CommonNames: CommonNames, Default: []string{}, Notes: []string{}, NoteKeys: []string{}}
	ticked := map[string]bool{}
	add := func(id, label, addr, kind string, def bool) {
		s.Servers = append(s.Servers, SetupServer{ID: id, Label: label, Addr: addr, Kind: kind})
		key := shortAddr(addr)
		if probe.IsEncrypted(addr) {
			key = addr // the same machine over HTTPS is another way in
		}
		if def && !ticked[key] {
			s.Default = append(s.Default, id)
			ticked[key] = true
		}
	}
	if cs, err := a.Resolvers(); err != nil {
		s.NoteKeys = append(s.NoteKeys, "no-system")
		s.Notes = append(s.Notes, "Could not find this computer's DNS servers ("+err.Error()+"). You can still type one under Custom server.")
	} else {
		for i, c := range cs {
			add("system-"+strconv.Itoa(i+1), "This computer's DNS ("+shortAddr(c.Addr)+")", c.Addr, "system", i == 0)
		}
	}
	if gs, err := a.Gateways(); err != nil || len(gs) == 0 {
		s.NoteKeys = append(s.NoteKeys, "no-router")
		s.Notes = append(s.Notes, "Could not find your router. You can type its address under Custom server.")
	} else {
		add("router", "Your router ("+gs[0].IP+")", net.JoinHostPort(gs[0].IP, "53"), "router", true)
	}
	add("cloudflare", "Cloudflare (1.1.1.1)", "1.1.1.1:53", "cloudflare", true)
	add("google", "Google (8.8.8.8)", "8.8.8.8:53", "google", len(s.Default) < 2)
	add("doh", "Cloudflare encrypted (1.1.1.1)", "https://1.1.1.1/dns-query", "doh", true)
	return s
}

func (a *App) handleSetup(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, a.setup())
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// CheckRequest is the body of POST /api/check.
type CheckRequest struct {
	Names   []string `json:"names"`
	Servers []Server `json:"servers"`
	Rounds  int      `json:"rounds"`
	// Practice runs the built-in practice network instead of real servers.
	Practice bool `json:"practice"`
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$`)

// inputError is a mistake in a check request. Key names the page's own text for
// it (i18n.js), so the page can show it in the reader's language.
type inputError struct{ Key, Value, Msg string }

func (e *inputError) Error() string { return e.Msg }

// normAddr checks an IP with optional port and returns host:port. An https://
// or tls:// address (encrypted DNS) is kept as it is.
func normAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	if probe.IsEncrypted(s) {
		if err := probe.CheckEncrypted(s); err != nil {
			return "", &inputError{"eAddr", s, err.Error()}
		}
		return s, nil
	}
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		var ad netip.Addr
		if ad, err = netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
			ap = netip.AddrPortFrom(ad, 53)
		}
	}
	// Port 0 and "no address" (0.0.0.0, ::) parse, but no server can be there.
	if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() {
		return "", &inputError{"eAddr", s, fmt.Sprintf("%q is not an address like 192.168.1.1 or 192.168.1.1:5353", s)}
	}
	return ap.String(), nil
}

// Validate checks a request and returns it cleaned up.
func (req CheckRequest) Validate() (CheckRequest, error) {
	var out CheckRequest
	if len(req.Names) < 1 {
		return out, &inputError{Key: "eNames", Msg: "Give between 1 and 50 website names."}
	}
	if len(req.Names) > 50 {
		return out, &inputError{Key: "eMany", Msg: "Give between 1 and 50 website names."}
	}
	seen := map[string]bool{}
	for _, n := range req.Names {
		n = strings.ToLower(strings.TrimSpace(n))
		if len(n) > 253 || !nameRE.MatchString(n) {
			return out, &inputError{"eName", n, fmt.Sprintf("%q is not a website name. Use letters, digits, dots and hyphens, like example.com.", n)}
		}
		if !seen[n] {
			seen[n] = true
			out.Names = append(out.Names, strings.TrimSuffix(n, "."))
		}
	}
	if len(req.Servers) < 2 || len(req.Servers) > 6 {
		return out, &inputError{Key: "eServers", Msg: "Pick between 2 and 6 DNS servers to compare."}
	}
	labels := map[string]bool{}
	for _, s := range req.Servers {
		ad, err := normAddr(s.Addr)
		if err != nil {
			return out, err
		}
		label := strings.TrimSpace(s.Label)
		if label == "" {
			label = "Server " + shortAddr(ad)
		}
		if len(label) > 80 {
			return out, errors.New("A server name is too long.")
		}
		for i := 2; labels[label]; i++ {
			label = fmt.Sprintf("%s #%d", strings.TrimSpace(s.Label), i)
		}
		labels[label] = true
		out.Servers = append(out.Servers, Server{Label: label, Addr: ad, Kind: knownKind(s.Kind)})
	}
	if req.Rounds < 1 || req.Rounds > 5 {
		return out, errors.New("Rounds must be between 1 and 5.")
	}
	out.Rounds = req.Rounds
	return out, nil
}

func knownKind(k string) string {
	switch k {
	case "system", "router", "cloudflare", "google", "doh", "custom":
		return k
	}
	return ""
}

type job struct {
	ID       string
	State    string // running, done, failed
	Progress string
	Names    []string
	Round    int
	Rounds   int
	Asked    int // questions answered (or given up on) so far, without re-asks
	Total    int
	Live     map[string]Row // newest answer per name and server while running
	Practice bool
	cancel   context.CancelFunc
	Error    string
	Servers  []Server
	Report   compare.Report
	Verdict  Verdict
	Rows     []Row
}

// Row is one name asked of one server, as the details table shows it.
type Row struct {
	Name      string   `json:"name"`
	Server    string   `json:"server"`
	Result    string   `json:"result"`
	State     string   `json:"state"` // the probe outcome: answer, nxdomain, timeout, ...
	Addresses []string `json:"addresses"`
	TTL       *uint32  `json:"ttl,omitempty"`
	Tries     int      `json:"tries,omitempty"`
	LatencyMS float64  `json:"latency_ms"`
	IPv6      []string `json:"ipv6,omitempty"`   // the server's IPv6 addresses for the name
	Reason    string   `json:"reason,omitempty"` // the server's own reason for its reply
}

func newRow(name string, o probe.Result) Row {
	r := Row{Name: name, Server: o.Vantage, Result: resultText(o), State: string(o.Outcome), Addresses: probe.Addresses(o.Answers), Tries: o.Tries, LatencyMS: o.LatencyMS, Reason: o.EDEText()}
	if o.LateMS > 0 && o.Outcome == probe.OutcomeTimeout {
		r.State, r.Result, r.LatencyMS = "late", "answered late", o.LateMS
	}
	if r.Addresses == nil {
		r.Addresses = []string{}
	}
	sort.Strings(r.Addresses)
	if t, ok := o.MinTTL(); ok {
		r.TTL = &t
	}
	return r
}

func (a *App) handleCheck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		jsonErr(w, 405, "Use POST.")
		return
	}
	var req CheckRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		jsonErr(w, 400, "That request could not be read.")
		return
	}
	practice := req.Practice
	if practice {
		req = practiceRequest()
	} else {
		var err error
		if req, err = req.Validate(); err != nil {
			reply := map[string]string{"error": err.Error()}
			var bad *inputError
			if errors.As(err, &bad) {
				reply["key"], reply["value"] = bad.Key, bad.Value
			}
			writeJSON(w, 400, reply)
			return
		}
	}
	a.mu.Lock()
	for _, j := range a.jobs {
		if j.State == "running" {
			a.mu.Unlock()
			jsonErr(w, 409, "A check is already running. Wait for it to finish.")
			return
		}
	}
	ctx := a.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	a.seq++
	j := &job{ID: strconv.Itoa(a.seq), State: "running", Servers: req.Servers, Names: req.Names, Rounds: req.Rounds, Round: 1,
		Progress: "starting", Practice: practice, Live: map[string]Row{}, cancel: cancel}
	j.Total = req.Rounds * len(req.Servers) * len(req.Names)
	a.jobs[j.ID] = j
	delete(a.jobs, strconv.Itoa(a.seq-5))
	a.mu.Unlock()
	go func() {
		defer cancel()
		if practice {
			a.runPractice(ctx, j, req)
			return
		}
		a.run(ctx, j, req, runOptions{interval: a.Interval, timeout: a.Timeout, gap: a.RecheckGap, tries: a.Tries, nxZone: a.NXZone,
			intro: "This check was run from the " + brand.Name + " browser page. It asked each DNS server the same names and compared the answers."})
	}()
	writeJSON(w, 200, map[string]string{"job": j.ID})
}

type runOptions struct {
	interval, timeout, gap time.Duration
	tries                  int
	nxZone, intro          string
}

func (a *App) run(ctx context.Context, j *job, req CheckRequest, o runOptions) {
	if gs, err := a.Gateways(); err == nil && !j.Practice {
		markGateways(req.Servers, gs)
	}
	var probers []probe.Prober
	for _, s := range req.Servers {
		probers = append(probers, probe.Prober{Vantage: s.Label, Resolver: s.Addr, Timeout: o.timeout, Tries: o.tries, CDRetry: true, HTTP: a.HTTP, TLS: a.TLS})
	}
	var queries []sim.Query
	for _, n := range req.Names {
		queries = append(queries, sim.Query{Name: n, Type: "A"})
	}
	var obs []probe.Result
	for round := 1; round <= req.Rounds; round++ {
		a.set(j, func() { j.Round, j.Progress = round, fmt.Sprintf("round %d of %d", round, req.Rounds) })
		if round > 1 {
			select {
			case <-ctx.Done():
			case <-time.After(o.interval):
			}
		}
		if ctx.Err() == nil {
			seen := map[string]bool{} // per round, so re-asks are not counted twice
			for i := range probers {
				probers[i].OnResult = func(r probe.Result) { a.onResult(ctx, j, seen, r) }
			}
			obs = append(obs, recheck.RoundNX(ctx, probers, queries, round, a.Recheck, o.gap, o.nxZone)...)
			skipKnownSlow(probers, obs)
		}
		if ctx.Err() != nil { // stopped: the last answers are cut short, so give no verdict
			a.set(j, func() { j.State, j.Error = "failed", "Stopped." })
			return
		}
	}
	a.set(j, func() { j.Progress = "finishing" })
	var opt compare.Options
	if !j.Practice {
		opt.Sites = a.checkSites(ctx, obs)
		opt.Outside = outsideServers(req.Servers)
	}
	if ctx.Err() != nil {
		a.set(j, func() { j.State, j.Error = "failed", "Stopped." })
		return
	}
	rep := compare.RunWith(obs, a.cdn, opt)
	rep.Intro = []string{o.intro}
	e := extras{explained: map[string]bool{}, v6only: map[string]bool{}, invented: inventedNames(rep)}
	rows := buildRows(obs, req)
	if !j.Practice {
		p := &prover{a: a, memo: map[string]probe.SiteCheck{}}
		a.checkHosts(ctx, req.Names, obs, p, &e)
		needsPlain := onlyPlain(obs)
		for i := range probers {
			if needsPlain[probers[i].Vantage] {
				probers[i].UDPSize = -1 // it would ignore the IPv6 questions for their EDNS
			}
		}
		six := askIPv6(ctx, probers, req.Names, obs)
		a.checkIPv6(ctx, probers, req.Servers, six, newest(obs), answered(obs), insideNames(rep), p, &e)
		for i, r := range rows {
			rows[i].IPv6 = probe.Addresses(six[r.Server][probe.CanonicalName(r.Name)].Answers)
		}
		if ctx.Err() != nil {
			a.set(j, func() { j.State, j.Error = "failed", "Stopped." })
			return
		}
	}
	rep.Warnings = append(rep.Warnings, e.lines...)
	v := summarize(rep, req.Servers, e)
	a.set(j, func() { j.Report, j.Verdict, j.Rows, j.State, j.Progress = rep, v, rows, "done", "done" })
}

// onlyPlain returns the servers that answered a question only without EDNS.
func onlyPlain(obs []probe.Result) map[string]bool {
	out := map[string]bool{}
	for _, o := range obs {
		out[o.Vantage] = out[o.Vantage] || o.EDNSFallback && !o.EDNSAnswered
	}
	return out
}

// skipKnownSlow stops the missing-name check for a server that already said "not
// found" only after a longer wait than one try: asking again would make every
// round several seconds longer and show nothing new. The extra try in plain DNS is
// left out too, unless this server needed it before.
func skipKnownSlow(probers []probe.Prober, obs []probe.Result) {
	needsPlain := onlyPlain(obs)
	for i := range probers {
		for _, o := range obs {
			if o.Mode == probe.ModeNXProbe && o.Vantage == probers[i].Vantage && o.LateMS > probers[i].Timeout.Seconds()*1000 {
				probers[i].SkipNX = true
				probers[i].NoPlainRetry = !needsPlain[o.Vantage]
			}
		}
	}
}

// onResult records one finished question for the live view. seen is guarded by
// the App's lock, like the job itself.
func (a *App) onResult(ctx context.Context, j *job, seen map[string]bool, r probe.Result) {
	if ctx.Err() != nil {
		return
	}
	name := strings.TrimSuffix(r.QName, ".")
	key := name + "\x00" + r.Vantage
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range j.Names {
		if n == name && !seen[key] {
			seen[key] = true
			j.Asked++
			j.Live[key] = newRow(name, r)
			return
		}
	}
}

func (a *App) set(j *job, f func()) { a.mu.Lock(); f(); a.mu.Unlock() }

// newest is each server's newest ordinary answer per canonical name.
func newest(obs []probe.Result) map[string]map[string]probe.Result {
	out := map[string]map[string]probe.Result{}
	for _, o := range obs {
		if o.Mode != "" {
			continue
		}
		if out[o.Vantage] == nil {
			out[o.Vantage] = map[string]probe.Result{}
		}
		if p, ok := out[o.Vantage][o.QName]; !ok || !o.ObservedAt.Before(p.ObservedAt) {
			out[o.Vantage][o.QName] = o
		}
	}
	return out
}

// buildRows keeps each server's newest ordinary answer per name.
func buildRows(obs []probe.Result, req CheckRequest) []Row {
	last := newest(obs)
	rows := []Row{}
	for _, n := range req.Names {
		for _, s := range req.Servers {
			o, ok := last[s.Label][probe.CanonicalName(n)]
			if !ok {
				continue
			}
			rows = append(rows, newRow(n, o))
		}
	}
	return rows
}

func resultText(o probe.Result) string {
	switch o.Outcome {
	case probe.OutcomeAnswer:
		if ad := probe.Addresses(o.Answers); len(ad) > 0 {
			sort.Strings(ad)
			return strings.Join(ad, ", ")
		}
		return "answered, no address"
	case probe.OutcomeNXDomain:
		return "does not exist"
	case probe.OutcomeNoData:
		return "no address of this kind"
	case probe.OutcomeTimeout:
		return "no answer"
	case probe.OutcomeServFail:
		return "server error"
	case probe.OutcomeRefused:
		return "refused"
	}
	return "no answer"
}

func (a *App) handleJob(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/job/")
	id, file, _ := strings.Cut(rest, "/")
	a.mu.Lock()
	j, ok := a.jobs[id]
	var c job
	live := []Row{}
	if ok {
		c = *j
		for _, r := range j.Live {
			live = append(live, r)
		}
	}
	a.mu.Unlock()
	if !ok {
		jsonErr(w, 404, "That check is no longer available.")
		return
	}
	switch file {
	case "":
		out := map[string]any{"state": c.State, "progress": c.Progress, "servers": c.Servers, "names": c.Names,
			"practice": c.Practice, "round": c.Round, "rounds": c.Rounds, "asked": c.Asked, "total": c.Total}
		if c.State == "running" {
			out["live"] = live
		}
		if c.State == "failed" {
			out["error"] = c.Error
		}
		if c.State == "done" {
			out["verdict"], out["report"], out["rows"], out["glossary"] = c.Verdict, c.Report, c.Rows, glossaryBoth()
		}
		writeJSON(w, 200, out)
	case "cancel":
		if r.Method != http.MethodPost { // POST carries the token check
			w.Header().Set("Allow", "POST")
			jsonErr(w, 405, "Use POST.")
			return
		}
		c.cancel()
		writeJSON(w, 200, map[string]string{"state": "stopping"})
	case "report.html", "report.md", "report.json":
		if c.State != "done" {
			jsonErr(w, 404, "The report is not ready yet.")
			return
		}
		var buf bytes.Buffer
		var ct string
		var err error
		switch file {
		case "report.html":
			ct, err = "text/html; charset=utf-8", compare.WriteHTML(&buf, c.Report)
		case "report.md":
			ct, err = "text/markdown; charset=utf-8", compare.WriteMarkdown(&buf, c.Report)
		default:
			ct, err = "application/json", compare.WriteJSON(&buf, c.Report)
		}
		if err != nil {
			jsonErr(w, 500, err.Error())
			return
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Disposition", `attachment; filename="dns-`+file+`"`)
		w.Write(buf.Bytes())
	default:
		http.NotFound(w, r)
	}
}

// Options configures Run.
type Options struct {
	Listen      string
	Open        bool
	AllowRemote bool
}

// Listen binds the address, trying the next 10 ports when it is busy and then
// any free port: Windows can reserve whole blocks of ports (Hyper-V, WSL), and
// then every one of the 11 is refused.
func Listen(addr string) (net.Listener, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	p, err := strconv.Atoi(ps)
	if err != nil {
		return nil, err
	}
	var last error
	for i := 0; i <= 10; i++ {
		l, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(p+i)))
		if err == nil {
			return l, nil
		}
		last = err
		if p == 0 {
			return nil, last
		}
	}
	if l, err := net.Listen("tcp", net.JoinHostPort(host, "0")); err == nil {
		return l, nil
	}
	return nil, last
}

// IsLoopback reports whether a listen address is only reachable from this computer.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}

// OpenBrowser is replaced in tests.
var OpenBrowser = func(url string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		return exec.Command("open", url).Start()
	}
	return exec.Command("xdg-open", url).Start()
}

// Run serves the page until ctx ends.
func Run(ctx context.Context, o Options, out io.Writer) error {
	if !o.AllowRemote && !IsLoopback(o.Listen) {
		return fmt.Errorf("gui: -listen %s is not a loopback address (127.0.0.1, ::1 or localhost); the page can start checks, so it only listens on this computer", o.Listen)
	}
	l, err := Listen(o.Listen)
	if err != nil {
		return fmt.Errorf("gui: %w", err)
	}
	app := New(ctx)
	_, app.Port, _ = net.SplitHostPort(l.Addr().String())
	app.AllowRemote = o.AllowRemote
	host, _, _ := net.SplitHostPort(l.Addr().String())
	if host == "::1" {
		host = "[::1]"
	}
	url := "http://" + host + ":" + app.Port + "/"
	srv := &http.Server{Handler: app.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() { <-ctx.Done(); srv.Close() }()
	fmt.Fprintf(out, brand.Name+" (dnsrel) is running at %s - close this window to stop.\n", url)
	if o.Open {
		if err := OpenBrowser(url); err != nil {
			fmt.Fprintf(out, "Could not open your browser. Open this address yourself: %s\n", url)
		}
	}
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
