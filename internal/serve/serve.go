// Package serve runs dnsrel continuously: it probes every vantage each
// interval, keeps a sliding window of observations, re-runs the comparison
// and exposes the result as Prometheus metrics and as a live report.
//
// The idea is blackbox_exporter's (continuous probing, scraped by
// Prometheus) applied to dnsrel's question. blackbox reports one resolver
// per probe and calls a truncated answer a success (REA finding F7).
// Here a metric says whether two locations agree, and why not.
package serve

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"dnsrel/internal/brand"
	"dnsrel/internal/compare"
	"dnsrel/internal/history"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/recheck"
	"dnsrel/internal/sim"
)

// Monitor holds the probers, the observation window and the latest report.
type Monitor struct {
	Probers []probe.Prober
	Queries []sim.Query
	Policy  *policy.Policy
	// Window is how long observations are kept for the comparison. TTL
	// timelines need several observations, so keep it well above the
	// interval (default 10 minutes).
	Window time.Duration
	// Now returns the current time (tests replace it).
	Now func() time.Time
	// Recheck re-asks names that disagree this many times right after each
	// round, RecheckGap apart (see package recheck).
	Recheck    int
	RecheckGap time.Duration
	// NXZone turns on the missing-name check: each round every local vantage
	// is also asked for a random name under this zone that cannot exist
	// (see probe.NXName). Empty = off.
	NXZone string
	// IngestToken enables POST /ingest for remote agents (dnsrel agent).
	// Requests must carry "Authorization: Bearer <token>". Empty = off.
	IngestToken string
	// Vantages a remote agent may report as (empty = any). Observations
	// for other vantages are rejected.
	AllowedVantages map[string]bool
	// ViewToken, when set, protects every page except /healthz and
	// /ingest: send "Authorization: Bearer <token>" (Prometheus
	// authorization.credentials) or, from a browser, any user name with the
	// token as password (HTTP Basic). Empty = pages are open.
	ViewToken string
	// History, when set, records when each finding started and ended.
	History *history.History
	// Alert, when set, receives the open / change / close events of each
	// update (needs History). It runs in its own goroutine.
	Alert func([]history.Event)
	// Intro is plain-English context shown at the top of the page and every
	// report, e.g. that the resolvers are simulated.
	Intro []string

	mu        sync.RWMutex
	obs       []probe.Result
	report    compare.Report
	latest    map[string]probe.Result // vantage|name|type -> last observation
	rounds    int
	lastRound time.Time
	lastDur   time.Duration
	ingested  int
	lastSeen  map[string]time.Time // vantage -> last observation received
	source    map[string]string    // vantage -> "local" or "agent"
	histErr   error

	asking  map[string]bool // name|type with local re-asks running for an agent
	reaskWG sync.WaitGroup
}

func (m *Monitor) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// Round probes every query from every vantage once, then recomputes the
// report over the window.
func (m *Monitor) Round(ctx context.Context) {
	start := m.now()
	fresh := recheck.RoundNX(ctx, m.Probers, m.Queries, 0, m.Recheck, m.RecheckGap, m.NXZone)
	m.Add(fresh, start)
	m.mu.Lock()
	m.lastDur = m.now().Sub(start)
	m.mu.Unlock()
}

// Add records observations taken in one round and recomputes the report.
func (m *Monitor) Add(fresh []probe.Result, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.rounds++
	for i := range fresh {
		fresh[i].Round = m.rounds
	}
	m.record(fresh, at, "local")
	m.lastRound = at
}

// Ingest adds observations pushed by a remote agent. Rounds are cleared
// (each agent counts its own), so they pair with other vantages by time.
// It returns the names the agent should re-ask (see Reask).
func (m *Monitor) Ingest(obs []probe.Result) ([]sim.Query, error) {
	for i := range obs {
		if err := obs[i].Validate(); err != nil {
			return nil, fmt.Errorf("observation %d: %w", i+1, err)
		}
		if len(m.AllowedVantages) > 0 && !m.AllowedVantages[obs[i].Vantage] {
			return nil, fmt.Errorf("observation %d: vantage %q is not allowed", i+1, obs[i].Vantage)
		}
		obs[i].Round = 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ingested += len(obs)
	m.record(obs, m.now(), "agent")
	return m.reask(obs), nil
}

// reask is per-site re-asking for agents. A remote agent cannot be re-asked
// inside a local round, so for every fresh agent observation that disagrees
// with another vantage's latest observation of the same name, the collector
// (1) tells the agent to re-ask that name (returned list, sent back in the
// /ingest response) and (2) re-asks it from its own local probers at the same
// time. The comparison pairs the two series by time (compare.rechecksByTime).
// The caller holds m.mu.
func (m *Monitor) reask(obs []probe.Result) []sim.Query {
	if m.Recheck <= 0 {
		return nil
	}
	window := 2 * time.Minute
	if m.Policy != nil && m.Policy.PairWindowSeconds > 0 {
		window = time.Duration(m.Policy.PairWindowSeconds) * time.Second
	}
	var out []sim.Query
	seen := map[string]bool{}
	for _, o := range obs {
		if o.Mode != "" {
			continue
		}
		name, typ := probe.CanonicalName(o.QName), strings.ToUpper(o.QType)
		nk := name + "|" + typ
		var locals []probe.Prober
		disagree := false
		for k, p := range m.latest {
			if p.Vantage == o.Vantage || !strings.HasSuffix(k, "|"+nk) {
				continue
			}
			d := o.ObservedAt.Sub(p.ObservedAt)
			if d < 0 {
				d = -d
			}
			if d > window || !compare.Disagree([]probe.Result{o, p}) {
				continue
			}
			disagree = true
			for _, pr := range m.Probers {
				if pr.Vantage == p.Vantage {
					locals = append(locals, pr)
				}
			}
		}
		if !disagree || seen[nk] {
			continue
		}
		seen[nk] = true
		q := sim.Query{Name: name, Type: typ}
		out = append(out, q)
		if len(locals) == 0 || m.asking[nk] {
			continue
		}
		if m.asking == nil {
			m.asking = map[string]bool{}
		}
		m.asking[nk] = true
		m.reaskWG.Add(1)
		go m.reaskLocal(locals, q, nk)
	}
	return out
}

func (m *Monitor) reaskLocal(probers []probe.Prober, q sim.Query, nk string) {
	defer m.reaskWG.Done()
	got := recheck.Reask(context.Background(), probers, q, m.Recheck, m.RecheckGap)
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.asking, nk)
	m.record(got, m.now(), "local")
}

// WaitReasks waits for local re-asks started for agents (tests, shutdown).
func (m *Monitor) WaitReasks() { m.reaskWG.Wait() }

// record appends observations, prunes the window and recomputes the
// report. The caller holds m.mu.
func (m *Monitor) record(fresh []probe.Result, at time.Time, source string) {
	m.obs = append(m.obs, fresh...)
	window := m.Window
	if window <= 0 {
		window = 10 * time.Minute
	}
	cut := at.Add(-window)
	kept := m.obs[:0]
	for _, o := range m.obs {
		if !o.ObservedAt.Before(cut) {
			kept = append(kept, o)
		}
	}
	m.obs = kept
	if m.latest == nil {
		m.latest = map[string]probe.Result{}
		m.lastSeen = map[string]time.Time{}
		m.source = map[string]string{}
	}
	for _, o := range fresh {
		if o.Mode != probe.ModeRecheck && o.Mode != probe.ModeNXProbe {
			m.latest[key(o)] = o
		}
		if o.ObservedAt.After(m.lastSeen[o.Vantage]) {
			m.lastSeen[o.Vantage] = o.ObservedAt
		}
		m.source[o.Vantage] = source
	}
	m.report = compare.Run(append([]probe.Result(nil), m.obs...), m.Policy)
	if m.History != nil {
		evs, err := m.History.Update(m.report, at)
		if err != nil {
			m.histErr = err
		}
		if m.Alert != nil && len(evs) > 0 {
			go m.Alert(evs)
		}
	}
}

// HistoryError is the last error writing the history file, if any.
func (m *Monitor) HistoryError() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.histErr
}

func key(o probe.Result) string {
	return o.Vantage + "|" + probe.CanonicalName(o.QName) + "|" + strings.ToUpper(o.QType)
}

// Run probes until ctx is cancelled, once immediately and then every
// interval. With no local probers (a pure collector) it only waits.
func (m *Monitor) Run(ctx context.Context, interval time.Duration) {
	if len(m.Probers) == 0 {
		<-ctx.Done()
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		m.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Report returns the latest comparison.
func (m *Monitor) Report() compare.Report {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r := m.report
	r.Intro = m.Intro
	return r
}

// Handler serves /metrics, /report, /report.json, /healthz and an HTML page at /.
func (m *Monitor) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		m.WriteMetrics(w)
	})
	mux.HandleFunc("/report", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		compare.WriteText(w, m.Report())
	})
	mux.HandleFunc("/report.html", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="dnsrel-report.html"`)
		compare.WriteHTML(w, m.Report())
	})
	mux.HandleFunc("/report.md", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		compare.WriteMarkdown(w, m.Report())
	})
	mux.HandleFunc("/report.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		compare.WriteJSON(w, m.Report())
	})
	mux.HandleFunc("/history.json", func(w http.ResponseWriter, r *http.Request) {
		if m.History == nil {
			http.Error(w, "history is off (start serve with -history FILE)", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(struct {
			Open   []history.Episode `json:"open"`
			Closed []history.Episode `json:"closed"`
		}{m.History.Open(), m.History.Closed()})
	})
	if m.IngestToken != "" {
		mux.HandleFunc("/ingest", m.handleIngest)
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		m.mu.RLock()
		n := m.rounds + m.ingested
		m.mu.RUnlock()
		if n == 0 {
			http.Error(w, "no observations yet", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintln(w, "ok")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		m.writeHTML(w)
	})
	if m.ViewToken == "" {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /healthz stays open for load balancers; /ingest has its own token.
		if r.URL.Path == "/healthz" || (r.URL.Path == "/ingest" && m.IngestToken != "") || m.viewAllowed(r) {
			mux.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="dnsrel", charset="UTF-8"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	})
}

// viewAllowed checks the view token as a bearer token or a Basic password.
func (m *Monitor) viewAllowed(r *http.Request) bool {
	want := []byte(m.ViewToken)
	if _, pass, ok := r.BasicAuth(); ok {
		return subtle.ConstantTimeCompare([]byte(pass), want) == 1
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), want) == 1
}

// IngestReply is the /ingest response. Recheck lists names that disagree
// with another vantage right now: the agent re-asks them (per-site re-ask).
type IngestReply struct {
	Accepted int         `json:"accepted"`
	Recheck  []sim.Query `json:"recheck"`
}

// maxIngestBytes bounds one /ingest request body.
const maxIngestBytes = 8 << 20

func (m *Monitor) handleIngest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "POST JSONL observations", http.StatusMethodNotAllowed)
		return
	}
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if subtle.ConstantTimeCompare([]byte(got), []byte(m.IngestToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	obs, err := probe.ReadJSONL(http.MaxBytesReader(w, r.Body, maxIngestBytes))
	if err != nil {
		http.Error(w, "bad observations: "+err.Error(), http.StatusBadRequest)
		return
	}
	ask, err := m.Ingest(obs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if ask == nil {
		ask = []sim.Query{}
	}
	json.NewEncoder(w).Encode(IngestReply{Accepted: len(obs), Recheck: ask})
}

// Success is true when the resolver gave a definitive, complete answer:
// data, NODATA or NXDOMAIN, with a truncated UDP answer recovered over TCP.
func Success(o probe.Result) bool {
	switch o.Outcome {
	case probe.OutcomeAnswer, probe.OutcomeNoData, probe.OutcomeNXDomain:
		return true
	}
	return false
}

// WriteMetrics writes the Prometheus text exposition format.
func (m *Monitor) WriteMetrics(w io.Writer) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rep := m.report

	help := func(name, typ, text string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, text, name, typ)
	}

	help("dnsrel_rounds_total", "counter", "Probe rounds completed.")
	fmt.Fprintf(w, "dnsrel_rounds_total %d\n", m.rounds)
	help("dnsrel_last_round_timestamp_seconds", "gauge", "Unix time of the last round.")
	fmt.Fprintf(w, "dnsrel_last_round_timestamp_seconds %d\n", m.lastRound.Unix())
	help("dnsrel_last_round_duration_seconds", "gauge", "Wall time of the last round.")
	fmt.Fprintf(w, "dnsrel_last_round_duration_seconds %g\n", m.lastDur.Seconds())
	help("dnsrel_window_observations", "gauge", "Observations in the comparison window.")
	fmt.Fprintf(w, "dnsrel_window_observations %d\n", len(m.obs))
	help("dnsrel_ingested_observations_total", "counter", "Observations received from remote agents on /ingest.")
	fmt.Fprintf(w, "dnsrel_ingested_observations_total %d\n", m.ingested)
	help("dnsrel_vantage_last_seen_timestamp_seconds", "gauge", "Time of the newest observation from each vantage (alert when an agent goes quiet).")
	vs := make([]string, 0, len(m.lastSeen))
	for v := range m.lastSeen {
		vs = append(vs, v)
	}
	sort.Strings(vs)
	for _, v := range vs {
		fmt.Fprintf(w, "dnsrel_vantage_last_seen_timestamp_seconds{vantage=%q,source=%q} %d\n", v, m.source[v], m.lastSeen[v].Unix())
	}

	help("dnsrel_finding", "gauge", "One series per name and vantage pair with its current class; value is the severity rank (4 HIGH, 3 MEDIUM, 2 LOW, 1 INFO, 0 OK).")
	for _, f := range rep.Findings {
		fmt.Fprintf(w, "dnsrel_finding{qname=%q,qtype=%q,vantage_a=%q,vantage_b=%q,class=%q,severity=%q} %d\n",
			f.QName, f.QType, f.VantageA, f.VantageB, f.Class, f.Severity.String(), int(f.Severity))
	}
	if m.History != nil {
		help("dnsrel_finding_first_seen_timestamp_seconds", "gauge", "Unix time each open problem finding (LOW or worse) was first reported in its current episode.")
		for _, e := range m.History.Open() {
			fmt.Fprintf(w, "dnsrel_finding_first_seen_timestamp_seconds{qname=%q,qtype=%q,vantage_a=%q,vantage_b=%q} %d\n",
				e.QName, e.QType, e.VantageA, e.VantageB, e.FirstSeen.Unix())
		}
		herr := 0
		if m.histErr != nil {
			herr = 1
		}
		help("dnsrel_history_write_error", "gauge", "1 if the last write to the history file failed.")
		fmt.Fprintf(w, "dnsrel_history_write_error %d\n", herr)
	}
	help("dnsrel_findings", "gauge", "Number of current findings per class.")
	classes := make([]string, 0, len(rep.Counts))
	for c := range rep.Counts {
		classes = append(classes, string(c))
	}
	sort.Strings(classes)
	for _, c := range classes {
		fmt.Fprintf(w, "dnsrel_findings{class=%q} %d\n", c, rep.Counts[compare.Class(c)])
	}
	worst := 0
	for _, f := range rep.Findings {
		if r := int(f.Severity); r > worst {
			worst = r
		}
	}
	help("dnsrel_worst_severity", "gauge", "Highest severity rank among current findings (alert on >= 3).")
	fmt.Fprintf(w, "dnsrel_worst_severity %d\n", worst)

	keys := make([]string, 0, len(m.latest))
	for k := range m.latest {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	help("dnsrel_probe_success", "gauge", "1 if the last probe got a definitive, complete answer (truncated UDP answers count only after a successful TCP retry).")
	for _, k := range keys {
		o := m.latest[k]
		fmt.Fprintf(w, "dnsrel_probe_success{%s} %d\n", labels(o), b2i(Success(o)))
	}
	help("dnsrel_probe_answers", "gauge", "Answer records in the last probe's final response.")
	for _, k := range keys {
		o := m.latest[k]
		fmt.Fprintf(w, "dnsrel_probe_answers{%s} %d\n", labels(o), len(o.Answers))
	}
	help("dnsrel_probe_udp_truncated", "gauge", "1 if the last probe's UDP answer had TC set (then retried over TCP).")
	for _, k := range keys {
		o := m.latest[k]
		fmt.Fprintf(w, "dnsrel_probe_udp_truncated{%s} %d\n", labels(o), b2i(o.UDPTruncated))
	}
	help("dnsrel_probe_cname_order_risk", "gauge", "1 if the last answer put a CNAME after the records it points to, so glibc getaddrinfo would see fewer (often zero) addresses (REA F10).")
	for _, k := range keys {
		o := m.latest[k]
		fmt.Fprintf(w, "dnsrel_probe_cname_order_risk{%s} %d\n", labels(o), b2i(probe.CNAMEOrderRisk(o.QName, o.QType, o.Answers)))
	}
	help("dnsrel_probe_min_ttl_seconds", "gauge", "Smallest answer TTL in the last probe (absent when there are no answers).")
	for _, k := range keys {
		o := m.latest[k]
		if ttl, ok := o.MinTTL(); ok {
			fmt.Fprintf(w, "dnsrel_probe_min_ttl_seconds{%s} %d\n", labels(o), ttl)
		}
	}
	help("dnsrel_probe_duration_seconds", "gauge", "Latency of the last probe, including any TCP retry.")
	for _, k := range keys {
		o := m.latest[k]
		fmt.Fprintf(w, "dnsrel_probe_duration_seconds{%s} %g\n", labels(o), o.LatencyMS/1000)
	}
}

func labels(o probe.Result) string {
	return fmt.Sprintf("vantage=%q,resolver=%q,qname=%q,qtype=%q,outcome=%q",
		o.Vantage, o.Resolver, probe.CanonicalName(o.QName), strings.ToUpper(o.QType), o.Outcome)
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (m *Monitor) writeHTML(w io.Writer) {
	rep := m.Report()
	m.mu.RLock()
	rounds, last := m.rounds, m.lastRound
	m.mu.RUnlock()
	var sb strings.Builder
	compare.WriteText(&sb, rep)
	fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><meta http-equiv="refresh" content="15">
<title>DNS live comparison</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<style>%s</style></head><body>
<p class="brand">%s</p>
<h1>Do these locations resolve the same names?</h1>
<p>%d rounds, last at %s. Links: <a href="/metrics">/metrics</a> · <a href="/report">/report</a> · <a href="/report.json">/report.json</a> · <a href="/report.html">download HTML report</a> · <a href="/report.md">/report.md</a></p>
`, brand.PageCSS, brand.Name, rounds, html.EscapeString(last.UTC().Format(time.RFC3339)))
	fmt.Fprintf(w, "<div class=\"guide\"><h2>What this means</h2><ul>\n")
	for _, g := range compare.ReadingGuide(rep) {
		fmt.Fprintf(w, "<li>%s</li>\n", html.EscapeString(g))
	}
	fmt.Fprintf(w, "</ul></div>\n")
	fmt.Fprintf(w, "<table><tr><th>Severity</th><th>Class</th><th>Name</th><th>Type</th><th>Vantages</th><th>Since</th><th>Summary</th></tr>\n")
	for _, f := range rep.Findings {
		since := ""
		if m.History != nil {
			if t, ok := m.History.Since(f.QName, f.QType, f.VantageA, f.VantageB); ok {
				since = t.UTC().Format(time.RFC3339)
			}
		}
		fmt.Fprintf(w, "<tr><td><span class=\"sev %s\">%s</span></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
			f.Severity.String(), f.Severity, f.Class, html.EscapeString(f.QName), f.QType,
			html.EscapeString(f.Vantages()), since, html.EscapeString(f.Summary))
	}
	fmt.Fprintf(w, "</table>\n")
	if m.History != nil {
		closed := m.History.Closed()
		if len(closed) > 20 {
			closed = closed[:20]
		}
		fmt.Fprintf(w, "<h2>Recently resolved</h2>\n<p>Full history: <a href=\"/history.json\">/history.json</a></p>\n<table><tr><th>Severity</th><th>Classes</th><th>Name</th><th>Type</th><th>Vantages</th><th>First seen</th><th>Last seen</th><th>Lasted</th></tr>\n")
		for _, e := range closed {
			fmt.Fprintf(w, "<tr><td><span class=\"sev %s\">%s</span></td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n",
				e.Severity, e.Severity, html.EscapeString(strings.Join(e.Classes, " → ")), html.EscapeString(e.QName), html.EscapeString(e.QType),
				html.EscapeString(compare.VantagesText(e.VantageA, e.VantageB)),
				e.FirstSeen.UTC().Format(time.RFC3339), e.LastSeen.UTC().Format(time.RFC3339), e.Duration().Round(time.Second))
		}
		fmt.Fprintf(w, "</table>\n")
	}
	fmt.Fprintf(w, "<h2>Full report</h2>\n<pre>%s</pre></body></html>\n", html.EscapeString(sb.String()))
}
