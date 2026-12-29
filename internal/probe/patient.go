package probe

import (
	"context"
	"time"
)

// patientAsks is how many times QueryPatiently sends its question.
const patientAsks = 3

// QueryPatiently tells a slow server from a silent one. It asks the same
// question a few times, started half a Timeout apart so that one lost packet
// does not decide, and gives each three times the Timeout. The first reply of
// any kind wins. (One home router needed 3 s to say "not found" while every
// ordinary try waited 2 s.) The last question goes without EDNS, because a
// server that drops EDNS questions is neither slow nor silent.
func (p Prober) QueryPatiently(ctx context.Context, qname, qtype string) Result {
	if p.Timeout == 0 {
		p.Timeout = 2 * time.Second
	}
	gap := p.Timeout / 2
	p.Timeout *= 3
	p.Tries, p.NoPlainRetry, p.CDRetry, p.OnResult = 1, true, false, nil
	n := patientAsks
	if p.UDPSize >= 0 && !IsEncrypted(p.Resolver) {
		n++
	}
	res := make(chan Result, n)
	for i := range n {
		p := p
		if i == patientAsks {
			p.UDPSize = -1
		}
		go func() {
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(i) * gap):
			}
			r := p.query(ctx, qname, qtype)
			r.EDNSFallback = i == patientAsks && r.RCode != "" // as in Query: only the plain question was answered
			res <- r
		}()
	}
	var last Result
	for range n {
		if last = <-res; last.Outcome != OutcomeTimeout {
			break
		}
	}
	return last
}
