package compare

import (
	"fmt"
	"strings"

	"dnsrel/internal/probe"
)

// ClassDNSSECFailure: one location got SERVFAIL, the other an answer, and
// re-asking with the CD (checking disabled) bit made the SERVFAIL go away.
// That pattern is a DNSSEC validation failure: the server refuses data
// whose signatures do not check out (idea from DNSViz and dig +cd).
const ClassDNSSECFailure Class = "DNSSEC_FAILURE_LIKELY"

const servfailMeaning = "SERVFAIL means the server tried and failed (upstream unreachable, broken delegation, DNSSEC); it is not 'name does not exist' and not a timeout."

// servfailVsAnswer reports whether exactly one side is SERVFAIL and the
// other gave a definitive answer (data, NODATA or NXDOMAIN).
func servfailVsAnswer(p Pair) bool {
	return (p.A.Outcome == probe.OutcomeServFail && usable(p.B)) ||
		(p.B.Outcome == probe.OutcomeServFail && usable(p.A))
}

// servfailDifference classifies a pair where one side is SERVFAIL.
func servfailDifference(f *Finding, last Pair) {
	bad, good := last.A, last.B
	if good.Outcome == probe.OutcomeServFail {
		bad, good = good, bad
	}
	name := strings.TrimSuffix(f.QName, ".")
	if bad.CDRetryOutcome == probe.OutcomeAnswer {
		f.Class = ClassDNSSECFailure
		f.Summary = fmt.Sprintf("%s refuses to answer %s because the DNSSEC signature check fails (it answers when told to skip the check). Either the domain's DNSSEC is broken, or something on the path tampers with answers.", bad.Vantage, name)
		f.Interpretation = append(f.Interpretation,
			fmt.Sprintf("%s answered SERVFAIL; the same query re-sent with CD=1 (checking disabled) was answered, so the server can fetch the data and only its validation fails. %s got %s.", bad.Vantage, good.Vantage, describe(good)),
			servfailMeaning)
		f.NextSteps = append(f.NextSteps,
			"Check the domain at DNSViz (dnsviz.net) for expired or mismatched signatures and DS records.",
			"Compare with a validating public resolver: if it also says SERVFAIL, the domain's DNSSEC is broken; if it answers, look at what changes or filters DNS answers on the path from "+bad.Vantage+".")
		f.Causes = append(f.Causes, Cause{Vantage: bad.Vantage, Issue: "refuses answers that fail DNSSEC validation"})
		return
	}
	f.Class = ClassOutcome
	f.Summary = fmt.Sprintf("%s gets %s but %s gets %s.", bad.Vantage, outcomeText(bad), good.Vantage, outcomeText(good))
	f.Interpretation = append(f.Interpretation, servfailMeaning)
	switch bad.CDRetryOutcome {
	case "":
		f.Interpretation = append(f.Interpretation, "No CD=1 retry was recorded, so a DNSSEC cause cannot be told from an upstream failure.")
	default:
		f.Interpretation = append(f.Interpretation, fmt.Sprintf("Re-sending with CD=1 (checking disabled) gave %s too, so this is not a DNSSEC validation failure: look at the server's upstream and the zone's delegation.", outcomeText(probe.Result{Outcome: bad.CDRetryOutcome})))
	}
	f.NextSteps = append(f.NextSteps,
		"On "+bad.Vantage+"'s resolver, look at its log for the reason (upstream timeout, lame delegation, validation error) and test the zone's name servers directly.",
		"Re-probe: a SERVFAIL that comes and goes points to an unreachable upstream, a constant one to configuration or DNSSEC.")
}

// evidenceOutcome is the outcome column of the evidence tables: the outcome,
// plus the CD=1 retry result when there was one.
func evidenceOutcome(o probe.Result) string {
	s := string(o.Outcome)
	if o.CDRetryOutcome != "" {
		s += " (CD=1 retry: " + string(o.CDRetryOutcome) + ")"
	}
	if t := o.EDEText(); t != "" {
		s += " (server's reason: " + t + ")"
	}
	if o.EDNSFallback {
		s += " (EDNS query unanswered; plain DNS answered)"
		if o.EDNSAnswered {
			s = strings.TrimSuffix(s, ")") + "; EDNS answered when asked again, so packets were lost)"
		}
	}
	switch {
	case answeredLate(o):
		s += fmt.Sprintf(" (answered on try %d)", o.Tries)
	case o.Outcome == probe.OutcomeTimeout && o.Tries > 1:
		s += fmt.Sprintf(" (after %d tries)", o.Tries)
	}
	return s
}
