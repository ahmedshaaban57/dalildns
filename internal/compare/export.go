package compare

import (
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"dnsrel/internal/brand"
	"dnsrel/internal/probe"
)

// WriteMarkdown writes the report as Markdown, for a ticket, a wiki page or
// a chat message: summary table first, then each finding that needs a look
// with its evidence.
func WriteMarkdown(w io.Writer, r Report) error {
	p := func(f string, a ...any) { fmt.Fprintf(w, f, a...) }
	p("# DNS resolution comparison report\n\n")
	p("%d observations from %s to %s (UTC).\n\n", r.Observations, r.From.UTC().Format(time.DateTime), r.To.UTC().Format(time.DateTime))
	if len(r.GeneratedFrom) > 0 {
		p("Source: %s\n\n", mdEsc(strings.Join(r.GeneratedFrom, ", ")))
	}
	p("## What this means\n\n")
	for _, s := range ReadingGuide(r) {
		p("- %s\n", mdEsc(s))
	}
	p("\n")
	p("## Vantage points\n\n| Vantage | Resolver(s) | Observations | Timeouts | Median latency | Slowest | Description | Missing-name check |\n|---|---|---|---|---|---|---|---|\n")
	for _, v := range r.Vantages {
		p("| %s | %s | %d | %d | %s | %s | %s | %s |\n", mdEsc(v.Name), mdEsc(strings.Join(v.Resolvers, ", ")), v.Count, v.Timeouts, msText(v.MedianMS), msText(v.MaxMS), mdEsc(v.Description), mdEsc(v.MissingName))
	}
	p("\n## Summary\n\n%s\n\n| # | Severity | Finding | Name | Type | Vantages |\n|---|---|---|---|---|---|\n", countsLine(r))
	for i, f := range r.Findings {
		p("| %d | %s | %s | `%s` | %s | %s |\n", i+1, f.Severity, f.Class, f.QName, f.QType, mdEsc(f.Vantages()))
	}
	if len(r.ByLocation) > 0 {
		p("\n## By location\n\nThe resolver at each location below causes these findings.\n\n| Severity | Location | What it does | Names | Findings |\n|---|---|---|---|---|\n")
		for _, l := range r.ByLocation {
			p("| %s | %s | %s | %s | %s |\n", l.Severity, mdEsc(l.Vantage), mdEsc(l.Issue), mdEsc(strings.Join(l.Names, ", ")), FindingList(l.Findings))
		}
	}
	for i, f := range r.Findings {
		if f.Severity == SevOK {
			continue
		}
		p("\n## %d. %s: `%s` %s (%s)\n\n**%s.** %s\n", i+1, f.Class, f.QName, f.QType, mdEsc(f.Vantages()), f.Severity, mdEsc(f.Summary))
		if len(f.Interpretation) > 0 {
			p("\nInterpretation:\n\n")
			for _, l := range f.Interpretation {
				p("- %s\n", mdEsc(l))
			}
		}
		if len(f.NextSteps) > 0 {
			p("\nNext steps:\n\n")
			for _, l := range f.NextSteps {
				p("- %s\n", mdEsc(l))
			}
		}
		p("\n| Time (UTC) | Vantage | Resolver | Rcode | Outcome | Answers (ttl) |\n|---|---|---|---|---|---|\n")
		for _, o := range f.Evidence {
			p("| %s | %s | %s | %s | %s | %s |\n", o.ObservedAt.UTC().Format(time.DateTime), mdEsc(o.Vantage), mdEsc(o.Resolver), o.RCode, evidenceOutcome(o), mdEsc(answersText(o)))
		}
	}
	if len(r.Warnings) > 0 {
		p("\n## Warnings\n\n")
		for _, l := range r.Warnings {
			p("- %s\n", mdEsc(l))
		}
	}
	return nil
}

// WriteHTML writes the report as one self-contained HTML page (no scripts,
// no external files) that opens in any browser and prints cleanly.
func WriteHTML(w io.Writer, r Report) error {
	type ev struct{ Time, Vantage, Resolver, RCode, Outcome, Answers string }
	type fv struct {
		N                               int
		Sev, Class, Name, Type, A, Summ string
		Interp, Next                    []string
		Evidence                        []ev
		OK                              bool
	}
	var fs []fv
	for i, f := range r.Findings {
		x := fv{N: i + 1, Sev: f.Severity.String(), Class: string(f.Class), Name: f.QName, Type: f.QType, A: f.Vantages(),
			Summ: f.Summary, Interp: f.Interpretation, Next: f.NextSteps, OK: f.Severity == SevOK}
		for _, o := range f.Evidence {
			x.Evidence = append(x.Evidence, ev{o.ObservedAt.UTC().Format(time.DateTime), o.Vantage, o.Resolver, o.RCode, evidenceOutcome(o), answersText(o)})
		}
		fs = append(fs, x)
	}
	return htmlReport.Execute(w, map[string]any{
		"CSS": template.CSS(brand.PageCSS), "Brand": brand.Name,
		"R": r, "From": r.From.UTC().Format(time.DateTime), "To": r.To.UTC().Format(time.DateTime),
		"Counts": countsLine(r), "Findings": fs, "Guide": ReadingGuide(r), "ByLocation": byLocationView(r.ByLocation),
	})
}

var htmlReport = template.Must(template.New("report").Funcs(template.FuncMap{"ms": msText}).Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>DNS resolution comparison report</title>
<style>{{.CSS}}</style><meta name="viewport" content="width=device-width, initial-scale=1"></head><body>
<p class="brand">{{.Brand}}</p>
<h1>DNS resolution comparison report</h1>
<p>{{.R.Observations}} observations from {{.From}} to {{.To}} (UTC).{{range .R.GeneratedFrom}} Source: {{.}}.{{end}}</p>
<div class="guide"><h2>What this means</h2><ul>{{range .Guide}}<li>{{.}}</li>{{end}}</ul></div>
<h2>Vantage points</h2>
<table><tr><th>Vantage</th><th>Resolver(s)</th><th>Observations</th><th>Timeouts</th><th>Median latency</th><th>Slowest</th><th>Description</th><th>Missing-name check</th></tr>
{{range .R.Vantages}}<tr><td>{{.Name}}</td><td>{{range $i, $r := .Resolvers}}{{if $i}}, {{end}}{{$r}}{{end}}</td><td>{{.Count}}</td><td>{{.Timeouts}}</td><td>{{ms .MedianMS}}</td><td>{{ms .MaxMS}}</td><td>{{.Description}}</td><td>{{.MissingName}}</td></tr>
{{end}}</table>
<h2>Summary</h2><p>{{.Counts}}</p>
<table><tr><th>#</th><th>Severity</th><th>Finding</th><th>Name</th><th>Type</th><th>Vantages</th></tr>
{{range .Findings}}<tr><td>{{.N}}</td><td><span class="sev {{.Sev}}">{{.Sev}}</span></td><td>{{.Class}}</td><td><code>{{.Name}}</code></td><td>{{.Type}}</td><td>{{.A}}</td></tr>
{{end}}</table>
{{if .ByLocation}}<h2>By location</h2><p>The resolver at each location below causes these findings.</p>
<table><tr><th>Severity</th><th>Location</th><th>What it does</th><th>Names</th><th>Findings</th></tr>
{{range .ByLocation}}<tr><td><span class="sev {{.Sev}}">{{.Sev}}</span></td><td>{{.Vantage}}</td><td>{{.Issue}}</td><td>{{.Names}}</td><td>{{.Findings}}</td></tr>
{{end}}</table>{{end}}
{{range .Findings}}{{if not .OK}}<section><h3>{{.N}}. <span class="sev {{.Sev}}">{{.Sev}}</span> {{.Class}} <code>{{.Name}}</code> {{.Type}} ({{.A}})</h3>
<p>{{.Summ}}</p>
{{if .Interp}}<h4>Interpretation</h4><ul>{{range .Interp}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Next}}<h4>Next steps</h4><ul>{{range .Next}}<li>{{.}}</li>{{end}}</ul>{{end}}
<table><tr><th>Time (UTC)</th><th>Vantage</th><th>Resolver</th><th>Rcode</th><th>Outcome</th><th>Answers (ttl)</th></tr>
{{range .Evidence}}<tr><td>{{.Time}}</td><td>{{.Vantage}}</td><td>{{.Resolver}}</td><td>{{.RCode}}</td><td>{{.Outcome}}</td><td>{{.Answers}}</td></tr>
{{end}}</table></section>
{{end}}{{end}}
{{if .R.Warnings}}<h2>Warnings</h2><ul>{{range .R.Warnings}}<li>{{.}}</li>{{end}}</ul>{{end}}
</body></html>
`))

func byLocationView(ls []LocationIssue) []map[string]string {
	var out []map[string]string
	for _, l := range ls {
		out = append(out, map[string]string{"Sev": l.Severity.String(), "Vantage": l.Vantage, "Issue": l.Issue,
			"Names": strings.Join(l.Names, ", "), "Findings": FindingList(l.Findings)})
	}
	return out
}

func countsLine(r Report) string {
	var cs []string
	for c, n := range r.Counts {
		cs = append(cs, fmt.Sprintf("%s %d", c, n))
	}
	sort.Strings(cs)
	return strings.Join(cs, ", ")
}

func answersText(o probe.Result) string {
	if len(o.Answers) == 0 {
		if o.Error != "" {
			return o.Error
		}
		return "-"
	}
	var parts []string
	for _, a := range o.Answers {
		s := a.Data
		if !strings.EqualFold(a.Type, o.QType) {
			s = a.Type + " " + s
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", s, a.TTL))
	}
	return strings.Join(parts, ", ")
}

func mdEsc(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}

// msText formats a latency for the report tables ("-" when there is none).
func msText(ms float64) string {
	if ms == 0 {
		return "-"
	}
	return fmt.Sprintf("%.1f ms", ms)
}
