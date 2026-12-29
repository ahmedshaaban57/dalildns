package compare

import (
	"fmt"
	"time"

	"dnsrel/internal/probe"
)

// triesMade is the number of UDP attempts behind an observation.
func triesMade(o probe.Result) int {
	if o.Tries > 1 {
		return o.Tries
	}
	return 1
}

// noReplyText says how long dnsrel waited before calling a timeout:
// "no reply after 2 tries of 2s each over UDP". Empty when the observation
// predates the retry policy (no timeout_ms recorded).
func noReplyText(o probe.Result) string {
	if o.TimeoutMS <= 0 {
		return ""
	}
	per := (time.Duration(o.TimeoutMS) * time.Millisecond).String()
	via := "UDP"
	if probe.IsDoH(o.Resolver) {
		via = "HTTPS"
	} else if probe.IsDoT(o.Resolver) {
		via = "TLS"
	}
	if n := triesMade(o); n > 1 {
		return fmt.Sprintf("no reply after %d tries of %s each over %s", n, per, via)
	}
	return fmt.Sprintf("no reply after 1 try of %s over %s", per, via)
}

// answeredLate reports an observation that got its reply only on a later
// try: the first query, or its reply, was lost.
func answeredLate(o probe.Result) bool {
	return o.Tries > 1 && o.Outcome != probe.OutcomeTimeout && o.Outcome != probe.OutcomeError
}
