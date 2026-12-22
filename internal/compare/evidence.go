package compare

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"dnsrel/internal/probe"
)

// Zone versions (SOA serials) and cache snooping (RD=0) are supporting
// evidence: they are not compared as names, but attached to findings.

type zoneSerial struct {
	Serial uint32
	At     time.Time
	Via    string // "SOA answer" or "negative answer"
}

// ZoneView lists the latest SOA serial each vantage saw for a zone.
type ZoneView struct {
	Zone    string            `json:"zone"`
	Serials map[string]uint32 `json:"serials"`
	Differ  bool              `json:"differ"`
}

func noteSerial(zones map[string]map[string]zoneSerial, o probe.Result) {
	set := func(zone string, serial uint32, via string) {
		if zones[zone] == nil {
			zones[zone] = map[string]zoneSerial{}
		}
		if cur, ok := zones[zone][o.Vantage]; !ok || !o.ObservedAt.Before(cur.At) {
			zones[zone][o.Vantage] = zoneSerial{Serial: serial, At: o.ObservedAt, Via: via}
		}
	}
	if o.Mode == probe.ModeSnoop {
		return
	}
	if o.QType == "SOA" && o.Outcome == probe.OutcomeAnswer {
		for _, a := range o.Answers {
			if strings.EqualFold(a.Type, "SOA") {
				f := strings.Fields(a.Data)
				if len(f) >= 3 {
					if n, err := strconv.ParseUint(f[2], 10, 32); err == nil {
						set(probe.CanonicalName(a.Name), uint32(n), "SOA answer")
					}
				}
			}
		}
	}
	if o.Authority != nil {
		set(o.Authority.Zone, o.Authority.Serial, "negative answer")
	}
}

func zoneViews(zones map[string]map[string]zoneSerial) []ZoneView {
	var out []ZoneView
	for _, z := range sortedKeys(zones) {
		v := ZoneView{Zone: z, Serials: map[string]uint32{}}
		var first *uint32
		for _, vn := range sortedKeys(zones[z]) {
			s := zones[z][vn].Serial
			v.Serials[vn] = s
			if first == nil {
				first = &s
			} else if *first != s {
				v.Differ = true
			}
		}
		out = append(out, v)
	}
	return out
}

// SnoopVerdict says what RD=0 queries can show for one vantage's resolver.
type SnoopVerdict string

const (
	SnoopRefused   SnoopVerdict = "refused"    // resolver refuses RD=0 (Unbound default under "allow")
	SnoopRecurses  SnoopVerdict = "recurses"   // resolver fetched the random control name: RD=0 is not a cache test (CoreDNS forward)
	SnoopCacheOnly SnoopVerdict = "cache-only" // control name not answered: RD=0 answers reflect cache contents (Unbound allow_snoop)
	SnoopUnknown   SnoopVerdict = "unknown"
)

// SnoopView is the RD=0 assessment for one vantage.
type SnoopView struct {
	Vantage string                  `json:"vantage"`
	Verdict SnoopVerdict            `json:"verdict"`
	Reason  string                  `json:"reason"`
	Names   map[string]probe.Result `json:"names"`
}

func assessSnoop(snoops []probe.Result) []SnoopView {
	byV := map[string][]probe.Result{}
	for _, o := range snoops {
		byV[o.Vantage] = append(byV[o.Vantage], o)
	}
	var out []SnoopView
	for _, v := range sortedKeys(byV) {
		sv := SnoopView{Vantage: v, Verdict: SnoopUnknown, Names: map[string]probe.Result{}}
		var control *probe.Result
		refused := 0
		for i, o := range byV[v] {
			if o.SnoopControl {
				control = &byV[v][i]
				continue
			}
			sv.Names[o.QName+"/"+o.QType] = o
			if o.Outcome == probe.OutcomeRefused {
				refused++
			}
		}
		switch {
		case control != nil && control.Outcome == probe.OutcomeRefused || control == nil && refused > 0 && refused == len(sv.Names):
			sv.Verdict = SnoopRefused
			sv.Reason = "the resolver REFUSED non-recursive (RD=0) queries, so its cache cannot be inspected this way (Unbound does this unless access-control grants allow_snoop)"
		case control != nil && (control.Outcome == probe.OutcomeNXDomain || control.Outcome == probe.OutcomeAnswer):
			sv.Verdict = SnoopRecurses
			sv.Reason = fmt.Sprintf("a random never-asked control name (%s) got %s with RD=0, so the resolver went and asked upstream; its RD=0 answers do not show cache contents (CoreDNS's forward plugin behaves this way)", control.QName, strings.ToUpper(string(control.Outcome)))
		case control != nil:
			sv.Verdict = SnoopCacheOnly
			sv.Reason = fmt.Sprintf("the random control name got %s with RD=0, as expected from a resolver answering only from cache; an RD=0 answer with data therefore means the record is cached", control.RCode)
		default:
			sv.Reason = "no control query was sent; cannot tell whether RD=0 answers reflect the cache"
		}
		out = append(out, sv)
	}
	return out
}

// annotate attaches zone-version and cache-snoop evidence to a finding.
func annotate(f *Finding, zones map[string]map[string]zoneSerial, snoop []SnoopView) {
	annotateTransport(f)
	if f.Class == ClassMatch || f.Class == ClassOrderOnly {
		return
	}
	// Longest zone that contains the name.
	var zone string
	for z := range zones {
		if strings.HasSuffix(f.QName, "."+z) || f.QName == z {
			if len(z) > len(zone) {
				zone = z
			}
		}
	}
	if zone != "" {
		a, okA := zones[zone][f.VantageA]
		b, okB := zones[zone][f.VantageB]
		if okA && okB {
			line := fmt.Sprintf("Zone %s serials: %s %d (%s), %s %d (%s).", zone, f.VantageA, a.Serial, a.Via, f.VantageB, b.Serial, b.Via)
			if a.Serial != b.Serial {
				line += " They differ, so the two resolvers are reading different versions or views of the zone. A cache lag alone does not change the serial a resolver reports for the zone it is currently serving."
			} else {
				line += " They are equal, so the difference is not a zone-version lag; look at per-name overrides, views or caching."
			}
			f.Interpretation = append(f.Interpretation, line)
		}
	}
	for _, sv := range snoop {
		if sv.Vantage != f.VantageA && sv.Vantage != f.VantageB && !strings.HasPrefix(sv.Vantage, f.VantageA+"-") && !strings.HasPrefix(sv.Vantage, f.VantageB+"-") {
			continue
		}
		line := fmt.Sprintf("Cache snoop (RD=0) via %s: %s.", sv.Vantage, sv.Reason)
		if o, ok := sv.Names[f.QName+"/"+f.QType]; ok && sv.Verdict == SnoopCacheOnly {
			switch o.Outcome {
			case probe.OutcomeAnswer:
				t, _ := o.MinTTL()
				line += fmt.Sprintf(" At %s the cache held %s with %ds left.", fmtTime(o.ObservedAt), strings.Join(probe.Addresses(o.Answers), ", "), t)
			default:
				line += fmt.Sprintf(" At %s the name was not cached (%s).", fmtTime(o.ObservedAt), o.RCode)
			}
		}
		f.Interpretation = append(f.Interpretation, line)
	}
}

var _ = sort.Strings

// annotateTransport adds truncation and header-flag notes. Both are
// recorded but never decide the class: a flag difference such as AA passed
// through by a forwarder does not change what clients receive (respdiff
// ranks flags above answer data, so flag noise can hide real differences),
// and a truncated UDP answer is only a problem for clients without TCP
// fallback (blackbox_exporter 0.30.0 reports success on the partial answer).
func annotateTransport(f *Finding) {
	seenTrunc := map[string]bool{}
	for _, o := range f.Evidence {
		if o.UDPTruncated && !seenTrunc[o.Vantage] {
			seenTrunc[o.Vantage] = true
			n := 0
			if o.UDPAnswerCount != nil {
				n = *o.UDPAnswerCount
			}
			f.Interpretation = append(f.Interpretation, fmt.Sprintf(
				"%s's UDP answer was truncated (TC set, %d of %d answer records) at %s; dnsrel retried over TCP and compared the complete answer. A probe without TCP fallback sees the partial answer and can still report success (observed with blackbox_exporter 0.30.0: 29 and 0 of 100 records, probe_success=1).",
				o.Vantage, n, len(o.Answers), fmtTime(o.ObservedAt)))
		}
	}
	seenLate := map[string]bool{}
	for _, o := range f.Evidence {
		if answeredLate(o) && !seenLate[o.Vantage] {
			seenLate[o.Vantage] = true
			f.Interpretation = append(f.Interpretation, fmt.Sprintf(
				"%s answered only on try %d of its UDP query at %s: the first query or its reply was lost. A single case is noise; if it keeps happening, look for packet loss or an overloaded resolver on the path to %s.",
				o.Vantage, o.Tries, fmtTime(o.ObservedAt), o.Resolver))
		}
	}
	flags := map[string]string{}
	for _, o := range f.Evidence {
		if len(o.Flags) == 0 {
			continue
		}
		var fl []string
		for _, x := range o.Flags {
			if x != "tc" {
				fl = append(fl, x)
			}
		}
		flags[o.Vantage] = strings.Join(fl, " ")
	}
	if a, b := flags[f.VantageA], flags[f.VantageB]; a != "" && b != "" && a != b {
		f.Interpretation = append(f.Interpretation, fmt.Sprintf(
			"Header flags differ (%s: %s; %s: %s). Not treated as a resolution difference: flags such as AA (passed through by a forwarding resolver) and RA vary by implementation without changing the answer clients receive.",
			f.VantageA, a, f.VantageB, b))
	}
}
