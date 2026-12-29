// Package probe defines the observation format recorded for every DNS query
// and a client that produces observations by querying a resolver.
package probe

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// SchemaVersion is written into every observation so that files from older
// probes can be recognised if the format changes.
const SchemaVersion = 1

// Outcome is the high-level classification of a probe. It is derived from the
// response code and the answer section, and keeps three cases apart that are
// easy to conflate:
//
//   - OutcomeNoData:   NOERROR with no records of the queried type ("the name
//     exists, but has nothing of this type").
//   - OutcomeNXDomain: NXDOMAIN ("this name does not exist at all").
//   - OutcomeTimeout:  no response arrived; nothing is known about the name.
type Outcome string

const (
	OutcomeAnswer   Outcome = "answer"   // NOERROR with at least one answer record
	OutcomeNoData   Outcome = "nodata"   // NOERROR, empty answer for this type
	OutcomeNXDomain Outcome = "nxdomain" // NXDOMAIN
	OutcomeServFail Outcome = "servfail" // SERVFAIL
	OutcomeRefused  Outcome = "refused"  // REFUSED
	OutcomeTimeout  Outcome = "timeout"  // no response within the deadline
	OutcomeError    Outcome = "error"    // other rcode or transport failure
)

// ModeSnoop marks an RD=0 observation.
const ModeSnoop = "snoop"

// ModeRecheck marks an immediate re-ask of a name whose round disagreed;
// re-asks decide whether a difference is reproducible, not the class itself.
const ModeRecheck = "recheck"

// ModeNXProbe marks the query for a random name that cannot exist (the
// missing-name check). It is analysed per vantage, never compared pairwise.
const ModeNXProbe = "nxprobe"

// Record is one resource record from the answer section, as returned.
type Record struct {
	Name string `json:"name"`
	Type string `json:"type"`
	// TTL is the remaining TTL as reported by the resolver at observation
	// time. A caching resolver counts this down; an authoritative source
	// usually reports a constant value.
	TTL  uint32 `json:"ttl"`
	Data string `json:"data"`
}

// SOA summarises the SOA record from the authority section of a negative
// (NXDOMAIN / NODATA) response. It tells you which zone, and which version of
// it, produced the negative answer.
type SOA struct {
	Zone    string `json:"zone"`
	Serial  uint32 `json:"serial"`
	TTL     uint32 `json:"ttl"`
	Minimum uint32 `json:"minimum"`
}

// Result is one observation: one query, from one vantage point, to one
// resolver, at one moment. Results are stored one JSON object per line.
type Result struct {
	Schema     int       `json:"schema"`
	ObservedAt time.Time `json:"observed_at"`
	Vantage    string    `json:"vantage"`
	Resolver   string    `json:"resolver"`
	// Source is the local address the query was sent from, when pinned.
	// Split-horizon servers choose the answer by this address, and nothing
	// in the response says which view answered, so it is recorded here.
	Source  string  `json:"source,omitempty"`
	QName   string  `json:"qname"`
	QType   string  `json:"qtype"`
	Outcome Outcome `json:"outcome"`
	// RCode is the DNS response code name (NOERROR, NXDOMAIN, ...). Empty
	// when no response was received.
	RCode string `json:"rcode,omitempty"`
	// Answers is the answer section in the order the resolver sent it.
	// Ordering is preserved here on purpose; comparison normalises it.
	Answers   []Record `json:"answers"`
	Authority *SOA     `json:"authority_soa,omitempty"`
	LatencyMS float64  `json:"latency_ms"`
	Transport string   `json:"transport,omitempty"`
	Error     string   `json:"error,omitempty"`
	// Mode is empty for normal recursive queries and "snoop" for RD=0
	// queries, which are analysed separately from normal answers.
	Mode string `json:"mode,omitempty"`
	// SnoopControl marks the random never-asked name sent with RD=0
	// queries to test whether the resolver answers from cache only.
	SnoopControl bool `json:"snoop_control,omitempty"`
	// Recheck numbers the re-asks (1..N) of a ModeRecheck observation.
	Recheck int `json:"recheck,omitempty"`
	// RA reports whether the response had Recursion Available set.
	RA *bool `json:"ra,omitempty"`
	// Flags lists the response header flags (qr aa tc rd ra ad cd).
	// Recorded as evidence; they are not part of the answer comparison,
	// because they differ by resolver implementation (a forwarder may pass
	// the authoritative AA bit through) without changing what clients get.
	Flags []string `json:"flags,omitempty"`
	// UDPTruncated is true when the UDP answer had TC set and the result
	// comes from the TCP retry. Tools without that retry see partial data.
	UDPTruncated bool `json:"udp_truncated,omitempty"`
	// UDPAnswerCount is the number of answer records in the truncated UDP
	// reply, when UDPTruncated is set.
	UDPAnswerCount *int `json:"udp_answer_count,omitempty"`
	// CDRetryOutcome is the outcome of the same query re-sent with the CD
	// (checking disabled) bit after the first answer was SERVFAIL. Outcome
	// stays servfail, because that is what a client would have seen. An
	// "answer" here means the server can answer when it skips DNSSEC
	// validation: the failure is a signature problem, not a dead upstream.
	CDRetryOutcome Outcome `json:"cd_retry_outcome,omitempty"`
	// Tries is the number of UDP attempts made when more than one was needed
	// (omitted when the first attempt got the reply or the only try was
	// used). Tries 2 with an answer means the first query or its reply was
	// lost: "answered on try 2", a loss hint.
	Tries int `json:"tries,omitempty"`
	// LateOutcome and LateMS are set on an observation that timed out when
	// one more question, with a longer wait, did get a reply: the server is
	// slow with this name (or, for ModeNXProbe, with missing names), not silent.
	LateOutcome Outcome `json:"late_outcome,omitempty"`
	LateMS      float64 `json:"late_ms,omitempty"`
	// TimeoutMS is the wait per UDP attempt, in milliseconds.
	TimeoutMS int `json:"timeout_ms,omitempty"`
	// EDNSFallback is true when the query with EDNS got no reply after all
	// tries and a second query without EDNS (plain DNS) was answered; the
	// answer recorded is that plain-DNS answer. Something on the path drops
	// EDNS queries, or packets were lost: see EDNSAnswered.
	EDNSFallback bool `json:"edns_fallback,omitempty"`
	// EDNSAnswered is true when, after such a fallback, the EDNS question was
	// asked again and got a reply. Then the earlier silence was packet loss.
	EDNSAnswered bool `json:"edns_answered,omitempty"`
	// EDE holds the reasons the server gave for its reply (RFC 8914).
	EDE []EDE `json:"ede,omitempty"`
	// Round optionally groups observations that were taken together.
	Round int `json:"round,omitempty"`
}

// MinTTL returns the smallest TTL in the answer section and whether any
// answers were present.
func (r Result) MinTTL() (uint32, bool) {
	if len(r.Answers) == 0 {
		return 0, false
	}
	m := r.Answers[0].TTL
	for _, a := range r.Answers[1:] {
		if a.TTL < m {
			m = a.TTL
		}
	}
	return m, true
}

// WriteJSONL appends results to w, one JSON object per line.
func WriteJSONL(w io.Writer, results []Result) error {
	enc := json.NewEncoder(w)
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

// ReadJSONL reads observations from r. Blank lines and lines starting with
// '#' are ignored.
func ReadJSONL(r io.Reader) ([]Result, error) {
	var out []Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		b := sc.Bytes()
		if len(b) == 0 || b[0] == '#' {
			continue
		}
		var res Result
		if err := json.Unmarshal(b, &res); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if err := res.Validate(); err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		out = append(out, res)
	}
	return out, sc.Err()
}

// ReadFiles reads and concatenates observations from several JSONL files, so
// that files collected on different hosts can be compared together.
func ReadFiles(paths ...string) ([]Result, error) {
	var all []Result
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		rs, err := ReadJSONL(f)
		f.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		all = append(all, rs...)
	}
	return all, nil
}

// Validate checks that the fields needed for comparison are present.
func (r Result) Validate() error {
	switch {
	case r.Vantage == "":
		return fmt.Errorf("missing vantage")
	case r.QName == "":
		return fmt.Errorf("missing qname")
	case r.QType == "":
		return fmt.Errorf("missing qtype")
	case r.ObservedAt.IsZero():
		return fmt.Errorf("missing observed_at")
	}
	switch r.Outcome {
	case OutcomeAnswer, OutcomeNoData, OutcomeNXDomain, OutcomeServFail,
		OutcomeRefused, OutcomeTimeout, OutcomeError:
	default:
		return fmt.Errorf("unknown outcome %q", r.Outcome)
	}
	if r.Outcome == OutcomeAnswer && len(r.Answers) == 0 {
		return fmt.Errorf("outcome answer with no answer records")
	}
	return nil
}
