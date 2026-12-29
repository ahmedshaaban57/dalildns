package compare

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"dnsrel/internal/probe"
)

// WriteJSON writes the report as indented JSON for tooling.
func WriteJSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes the operator-readable report.
func WriteText(w io.Writer, r Report) {
	line := strings.Repeat("=", 78)
	fmt.Fprintln(w, line)
	fmt.Fprintln(w, "DNS RESOLUTION COMPARISON REPORT")
	fmt.Fprintln(w, "Question: why does the same internal hostname resolve differently from these locations?")
	fmt.Fprintln(w, line)
	fmt.Fprintln(w, "WHAT THIS MEANS (plain English)")
	for _, s := range ReadingGuide(r) {
		wrap(w, "  - ", s)
	}
	fmt.Fprintln(w, line)
	fmt.Fprintf(w, "Observations: %d, from %s to %s (UTC)\n", r.Observations,
		r.From.UTC().Format("2006-01-02 15:04:05"), r.To.UTC().Format("2006-01-02 15:04:05"))
	fmt.Fprintln(w, "Vantage points:")
	for _, v := range r.Vantages {
		desc := v.Description
		if desc == "" {
			desc = "(not described in policy)"
		}
		fmt.Fprintf(w, "  - %-8s %s\n             resolver %s, %d observations, %d timeouts%s\n",
			v.Name, desc, strings.Join(v.Resolvers, ", "), v.Count, v.Timeouts, latencyText(v))
		if v.MissingName != "" {
			wrap(w, "             missing-name check: ", v.MissingName)
		}
	}
	if len(r.Zones) > 0 {
		fmt.Fprintln(w, "Zone versions (latest SOA serial per vantage):")
		for _, z := range r.Zones {
			var parts []string
			for _, v := range sortedKeys(z.Serials) {
				parts = append(parts, fmt.Sprintf("%s %d", v, z.Serials[v]))
			}
			mark := "same"
			if z.Differ {
				mark = "DIFFER"
			}
			fmt.Fprintf(w, "  - %s: %s (%s)\n", z.Zone, strings.Join(parts, ", "), mark)
		}
	}
	if len(r.Snoop) > 0 {
		fmt.Fprintln(w, "Cache snooping (RD=0) capability per vantage:")
		for _, sv := range r.Snoop {
			wrap(w, "  - ", fmt.Sprintf("%s: %s. %s", sv.Vantage, strings.ToUpper(string(sv.Verdict)), sv.Reason))
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "SUMMARY")
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  #\tSEVERITY\tFINDING\tNAME\tTYPE\tVANTAGES")
	for i, f := range r.Findings {
		fmt.Fprintf(tw, "  %d\t%s\t%s\t%s\t%s\t%s\n", i+1, f.Severity, f.Class, f.QName, f.QType, f.Vantages())
	}
	tw.Flush()
	if len(r.ByLocation) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "BY LOCATION (the resolver at this location causes these findings; numbers as above)")
		for _, l := range r.ByLocation {
			wrap(w, "  ", fmt.Sprintf("%s %s: %s. Names: %s. Findings %s.", l.Severity, l.Vantage, l.Issue, strings.Join(l.Names, ", "), FindingList(l.Findings)))
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintln(w)
		fmt.Fprintln(w, "WARNINGS")
		for _, x := range r.Warnings {
			fmt.Fprintln(w, "  - "+x)
		}
	}
	for i, f := range r.Findings {
		fmt.Fprintln(w)
		fmt.Fprintln(w, strings.Repeat("-", 78))
		fmt.Fprintf(w, "%d. [%s] %s  %s %s  (%s)\n", i+1, f.Severity, f.Class, f.QName, f.QType, f.Vantages())
		fmt.Fprintln(w, strings.Repeat("-", 78))
		wrap(w, "", f.Summary)
		if f.Policy != nil {
			fmt.Fprintln(w, "\nPolicy declaration:")
			wrap(w, "  ", "reason: "+f.Policy.Reason)
			if f.Policy.Owner != "" {
				wrap(w, "  ", "owner: "+f.Policy.Owner)
			}
			for _, v := range sortedKeys(f.Policy.Expected) {
				wrap(w, "  ", fmt.Sprintf("expected from %s: %s", v, strings.Join(f.Policy.Expected[v], ", ")))
			}
		}
		fmt.Fprintln(w, "\nEvidence (every observation used, oldest first; answers in the order received):")
		writeEvidence(w, f.Evidence)
		if len(f.Temporal) > 0 {
			fmt.Fprintln(w, "\nHow answers and TTLs changed over time:")
			for _, t := range f.Temporal {
				wrap(w, "  - ", t)
			}
		}
		if len(f.Interpretation) > 0 {
			fmt.Fprintln(w, "\nInterpretation:")
			for _, t := range f.Interpretation {
				wrap(w, "  - ", t)
			}
		}
		if len(f.NextSteps) > 0 {
			fmt.Fprintln(w, "\nNext steps:")
			for _, t := range f.NextSteps {
				wrap(w, "  - ", t)
			}
		}
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, line)
	fmt.Fprintln(w, "Notes: answers are compared after sorting and de-duplicating records and ignoring")
	fmt.Fprintln(w, "TTLs. NODATA (NOERROR, empty), NXDOMAIN and timeout are kept distinct throughout.")
	fmt.Fprintln(w, line)
}

func writeEvidence(w io.Writer, rs []probe.Result) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  TIME (UTC)\tVANTAGE\tRESOLVER\tRCODE\tOUTCOME\tANSWERS (ttl)\tLATENCY")
	for _, o := range rs {
		rcode := o.RCode
		if rcode == "" {
			rcode = "-"
		}
		var ans []string
		for _, a := range o.Answers {
			d := probe.CanonicalData(a.Type, a.Data)
			if t := strings.ToUpper(a.Type); t != "A" && t != "AAAA" {
				d = t + " " + d
			}
			ans = append(ans, fmt.Sprintf("%s (%d)", d, a.TTL))
		}
		a := strings.Join(ans, ", ")
		if a == "" {
			a = "-"
			if o.Authority != nil {
				a = fmt.Sprintf("- [SOA %s serial %d]", o.Authority.Zone, o.Authority.Serial)
			}
		}
		lat := fmt.Sprintf("%.1fms", o.LatencyMS)
		if o.Outcome == probe.OutcomeTimeout {
			lat = fmt.Sprintf(">%.0fms", o.LatencyMS)
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\t%s\t%s\t%s\n", o.ObservedAt.UTC().Format("2006-01-02 15:04:05"),
			o.Vantage, o.Resolver, rcode, evidenceOutcome(o), a, lat)
	}
	tw.Flush()
}

// wrap prints text wrapped at 78 columns with a hanging indent.
func wrap(w io.Writer, prefix, text string) {
	const width = 78
	indent := strings.Repeat(" ", len([]rune(prefix)))
	line, empty := prefix, true
	for _, word := range strings.Fields(text) {
		if !empty && len([]rune(line))+1+len([]rune(word)) > width {
			fmt.Fprintln(w, line)
			line, empty = indent, true
		}
		if !empty {
			line += " "
		}
		line += word
		empty = false
	}
	fmt.Fprintln(w, line)
}

// FindingList writes 1-based finding numbers compactly: "1-5, 7, 9-10".
func FindingList(ns []int) string {
	var parts []string
	for i := 0; i < len(ns); {
		j := i
		for j+1 < len(ns) && ns[j+1] == ns[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, fmt.Sprintf("%d-%d", ns[i], ns[j]))
		} else {
			parts = append(parts, fmt.Sprintf("%d", ns[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ", ")
}

// ReadingGuide explains the report to someone who does not read DNS: the
// caller's Intro first, then what the report compares, what the severities
// mean and what this run found.
func ReadingGuide(r Report) []string {
	out := append([]string(nil), r.Intro...)
	when := "at the same times"
	if r.RunsApartSeconds > 0 {
		when = fmt.Sprintf("in runs taken one after the other (up to %s apart)", time.Duration(r.RunsApartSeconds*float64(time.Second)).Round(time.Second))
	}
	out = append(out,
		"This report compares what each location's DNS server answered for the same names "+when+". DNS is the service that turns a name such as git.corp.example into an address.",
		"Severity: HIGH = people at one location probably reach the wrong server or none; MEDIUM = worth checking; LOW and INFO = minor or explained; OK = the locations agree, or differ in a way the policy file says is intended.")
	n := map[Severity]int{}
	cdn := 0
	for _, f := range r.Findings {
		n[f.Severity]++
		if f.Class == ClassCDN {
			cdn++
		}
	}
	if n := classCount(r, ClassNXRewriting); n > 0 {
		out = append(out, "NXDOMAIN_REWRITING (HIGH) = a DNS server answered a made-up name that cannot exist with a real address instead of 'not found'. Providers and routers do this to show ads or a search page; programs that expect 'not found' get a wrong address.")
	}
	if n := classCount(r, ClassMissingNoAnswer); n > 0 {
		out = append(out, "MISSING_NAME_NO_ANSWER (MEDIUM) = a DNS server answers real names but never says 'not found' for names that do not exist. It stays silent or takes seconds, so apps wait for the full timeout, or it replies with an error, so apps see a DNS failure instead of a mistyped or blocked name. The finding says which.")
	}
	for _, f := range r.Findings {
		if f.Class == ClassOutcome || f.Class == ClassDNSSECFailure || f.Class == ClassInconclusive {
			sf := false
			for _, o := range f.Evidence {
				sf = sf || o.Outcome == probe.OutcomeServFail
			}
			if sf {
				out = append(out, "SERVFAIL (server failure) = the server tried and failed (upstream unreachable, broken delegation, DNSSEC). It is not 'name does not exist' and not a timeout.")
				break
			}
		}
	}
	if n := classCount(r, ClassEDNSDropped); n > 0 {
		out = append(out, "EDNS_DROPPED (LOW) = a DNS server only answered when dnsrel left out EDNS, a modern DNS extension. An old router or firewall on the path drops these queries; modern apps may time out.")
	}
	if n := classCount(r, ClassDNSSECFailure); n > 0 {
		out = append(out, "DNSSEC_FAILURE_LIKELY (HIGH) = one DNS server refused to answer (SERVFAIL) but answered when asked to skip the DNSSEC signature check. Either the domain's DNSSEC is broken, or something on the path tampers with answers.")
	}
	if n := classCount(r, ClassBlocked); n > 0 {
		out = append(out, "BLOCKED_NAME = one DNS server answers with a dead-end address such as 0.0.0.0, or says in its reply that it blocks the name. Ad blockers and filters do that on purpose.")
	}
	if n := classCount(r, ClassInternal); n > 0 {
		out = append(out, "INTERNAL_NAME = a DNS server inside the network or VPN gives a name an address that only works there (split DNS). Normal for company names. MEDIUM when the name also has a public address and nothing proves the inside one.")
	}
	if cdn > 0 {
		out = append(out, "CDN_DIFFERENCE (OK) = big sites are served from many places, so two DNS servers often give different addresses for the same site. When every address is a public one that is normal, not a fault.")
	}
	skipped := notComparedText(r)
	if r.Compared() == 0 {
		s := "NOTHING WAS COMPARED. This report does not say whether the locations agree."
		if skipped != "" {
			s += " " + skipped
		}
		if k := n[SevHigh] + n[SevMedium]; k > 0 {
			s += fmt.Sprintf(" It did find %d problem(s) with single DNS servers, listed below.", k)
		}
		return append(out, s)
	}
	if skipped != "" {
		out = append(out, "NOT EVERYTHING WAS COMPARED. "+skipped)
	}
	if n[SevHigh]+n[SevMedium] == 0 && skipped != "" {
		out = append(out, fmt.Sprintf("This run: %d finding(s), none HIGH or MEDIUM among the names that were compared.", len(r.Findings)))
	} else if n[SevHigh]+n[SevMedium] == 0 {
		out = append(out, fmt.Sprintf("This run: %d finding(s), none HIGH or MEDIUM. Nothing needs attention.", len(r.Findings)))
	} else {
		out = append(out, fmt.Sprintf("This run: %d finding(s), %d HIGH and %d MEDIUM. Each one below says what differs, the evidence (every query used) and what to do next.", len(r.Findings), n[SevHigh], n[SevMedium]))
	}
	return out
}

// notComparedText says how many names were left out of the comparison and
// why, or "" when none were.
func notComparedText(r Report) string {
	apart, single := map[string]bool{}, map[string]bool{}
	for _, x := range r.NotCompared {
		k := x.QName + " " + x.QType
		if x.VantageB == "" {
			single[k] = true
		} else {
			apart[k] = true
		}
	}
	var out []string
	if len(apart) > 0 {
		out = append(out, fmt.Sprintf("%d name(s) had answers too far apart in time to compare: run the checks closer together, or raise pair_window_seconds in the policy file.", len(apart)))
	}
	if len(single) > 0 {
		out = append(out, fmt.Sprintf("%d name(s) were only asked at one location: ask the same names everywhere.", len(single)))
	}
	if len(r.Vantages) < 2 {
		out = append(out, "All ordinary answers carry fewer than two location names: give each location its own -vantage name.")
	}
	if len(out) > 0 && len(r.Warnings) > 0 {
		out = append(out, "See the warnings.")
	}
	return strings.Join(out, " ")
}

func classCount(r Report, c Class) int {
	n := 0
	for _, f := range r.Findings {
		if f.Class == c {
			n++
		}
	}
	return n
}

// latencyText is ", answers in 12.3ms median (slowest 40.1ms)" or "".
func latencyText(v VantageInfo) string {
	if v.MaxMS == 0 {
		return ""
	}
	return fmt.Sprintf(", answers in %.1fms median (slowest %.1fms)", v.MedianMS, v.MaxMS)
}
