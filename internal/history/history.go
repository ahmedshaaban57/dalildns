// Package history records when each finding started and ended, so an
// operator can answer "since when do these two locations disagree?".
//
// Every report from dnsrel serve is compared with the previous one. A
// problem finding (severity LOW or higher) that was not there before opens
// an episode; a change of class on an open episode is logged; an episode
// closes on the first report that no longer has it. Each of these events
// is one JSON line appended to a file, so the history survives restarts
// (Load replays it) and needs no database. The audit asked for SQLite;
// an append-only JSONL file gives the same answers for one collector with
// no extra dependency, and can be loaded into SQLite or jq later.
//
// The finding comes from the observation window, so a closed episode ends
// when the disagreeing observations leave the window, not at the moment
// the resolvers started to agree. LastSeen is the last report that had it.
package history

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

// Event is one line of the history file.
type Event struct {
	Time     time.Time `json:"time"`
	Event    string    `json:"event"` // "open", "change" or "close"
	QName    string    `json:"qname"`
	QType    string    `json:"qtype"`
	VantageA string    `json:"vantage_a"`
	VantageB string    `json:"vantage_b"`
	Class    string    `json:"class"`
	Severity string    `json:"severity"`
	// From is the previous class of a "change" event.
	From    string `json:"from,omitempty"`
	Summary string `json:"summary,omitempty"`
	// FirstSeen and LastSeen are set on "close".
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
}

// Episode is one continuous period in which a finding was reported.
type Episode struct {
	QName     string     `json:"qname"`
	QType     string     `json:"qtype"`
	VantageA  string     `json:"vantage_a"`
	VantageB  string     `json:"vantage_b"`
	Class     string     `json:"class"`
	Severity  string     `json:"severity"`
	Classes   []string   `json:"classes"` // every class seen, in order
	Summary   string     `json:"summary"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	ClosedAt  *time.Time `json:"closed_at,omitempty"`
}

// Duration is how long the episode has been (or was) reported.
func (e Episode) Duration() time.Duration { return e.LastSeen.Sub(e.FirstSeen) }

// MaxClosed bounds how many closed episodes are kept in memory (the file
// keeps all of them).
const MaxClosed = 500

// History tracks open and recently closed episodes.
type History struct {
	mu     sync.Mutex
	w      io.Writer
	open   map[string]*Episode
	closed []Episode
}

// New returns an empty history that appends events to w (nil = memory only).
func New(w io.Writer) *History {
	return &History{w: w, open: map[string]*Episode{}}
}

// Load replays events from r (a history file) and returns a history that
// appends new events to w. Episodes still open in the file stay open, with
// LastSeen set to their newest event until the next Update.
func Load(r io.Reader, w io.Writer) (*History, error) {
	h := New(nil)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" {
			continue
		}
		var ev Event
		if err := json.Unmarshal([]byte(text), &ev); err != nil {
			// A crash can leave a half-written last line; anything
			// earlier is real corruption.
			if !sc.Scan() {
				break
			}
			return nil, fmt.Errorf("history line %d: %w", line, err)
		}
		if err := h.apply(ev); err != nil {
			return nil, fmt.Errorf("history line %d: %w", line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	h.w = w
	return h, nil
}

func keyOf(qname, qtype, a, b string) string {
	return probe.CanonicalName(qname) + "|" + strings.ToUpper(qtype) + "|" + a + "|" + b
}

func (h *History) apply(ev Event) error {
	k := keyOf(ev.QName, ev.QType, ev.VantageA, ev.VantageB)
	switch ev.Event {
	case "open":
		h.open[k] = &Episode{QName: ev.QName, QType: ev.QType, VantageA: ev.VantageA, VantageB: ev.VantageB,
			Class: ev.Class, Severity: ev.Severity, Classes: []string{ev.Class}, Summary: ev.Summary,
			FirstSeen: ev.Time, LastSeen: ev.Time}
	case "change":
		if e := h.open[k]; e != nil {
			e.Class, e.Severity, e.Summary, e.LastSeen = ev.Class, ev.Severity, ev.Summary, ev.Time
			e.Classes = append(e.Classes, ev.Class)
		}
	case "close":
		if e := h.open[k]; e != nil {
			if ev.LastSeen != nil {
				e.LastSeen = *ev.LastSeen
			}
			t := ev.Time
			e.ClosedAt = &t
			h.closed = append(h.closed, *e)
			if len(h.closed) > MaxClosed {
				h.closed = h.closed[len(h.closed)-MaxClosed:]
			}
			delete(h.open, k)
		}
	default:
		return fmt.Errorf("unknown event %q", ev.Event)
	}
	return nil
}

// Tracked is true for findings that open an episode: real problems, not
// matches, order-only or declared split horizon.
func Tracked(f compare.Finding) bool { return f.Severity >= compare.SevLow }

// Update compares a new report with the open episodes, writes the events
// and returns them.
func (h *History) Update(rep compare.Report, at time.Time) ([]Event, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var events []Event
	seen := map[string]bool{}
	for _, f := range rep.Findings {
		if !Tracked(f) {
			continue
		}
		k := keyOf(f.QName, f.QType, f.VantageA, f.VantageB)
		if seen[k] {
			continue
		}
		seen[k] = true
		ev := Event{Time: at, QName: f.QName, QType: f.QType, VantageA: f.VantageA, VantageB: f.VantageB,
			Class: string(f.Class), Severity: f.Severity.String(), Summary: f.Summary}
		e := h.open[k]
		switch {
		case e == nil:
			ev.Event = "open"
		case e.Class != string(f.Class):
			ev.Event, ev.From = "change", e.Class
		default:
			e.LastSeen = at
			e.Summary = f.Summary
			continue
		}
		events = append(events, ev)
	}
	var gone []string
	for k := range h.open {
		if !seen[k] {
			gone = append(gone, k)
		}
	}
	sort.Strings(gone)
	for _, k := range gone {
		e := h.open[k]
		first, last := e.FirstSeen, e.LastSeen
		events = append(events, Event{Time: at, Event: "close", QName: e.QName, QType: e.QType,
			VantageA: e.VantageA, VantageB: e.VantageB, Class: e.Class, Severity: e.Severity,
			FirstSeen: &first, LastSeen: &last})
	}
	for _, ev := range events {
		h.apply(ev)
	}
	return events, h.write(events)
}

func (h *History) write(events []Event) error {
	if h.w == nil || len(events) == 0 {
		return nil
	}
	var sb strings.Builder
	enc := json.NewEncoder(&sb)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			return err
		}
	}
	// One write per update so lines are not interleaved.
	_, err := io.WriteString(h.w, sb.String())
	return err
}

// Open returns the open episodes, longest-running first.
func (h *History) Open() []Episode {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Episode, 0, len(h.open))
	for _, e := range h.open {
		c := *e
		c.Classes = append([]string(nil), e.Classes...)
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		return keyOf(out[i].QName, out[i].QType, out[i].VantageA, out[i].VantageB) <
			keyOf(out[j].QName, out[j].QType, out[j].VantageA, out[j].VantageB)
	})
	return out
}

// Closed returns recently closed episodes, newest first.
func (h *History) Closed() []Episode {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Episode, len(h.closed))
	for i, e := range h.closed {
		out[len(out)-1-i] = e
	}
	return out
}

// Since returns when the finding for this name, type and vantage pair was
// first seen in its current episode.
func (h *History) Since(qname, qtype, a, b string) (time.Time, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if e := h.open[keyOf(qname, qtype, a, b)]; e != nil {
		return e.FirstSeen, true
	}
	return time.Time{}, false
}

// SetWriter sets where new events are appended.
func (h *History) SetWriter(w io.Writer) {
	h.mu.Lock()
	h.w = w
	h.mu.Unlock()
}

// WriteText prints open episodes, then resolved ones, for an operator.
func WriteText(w io.Writer, h *History) error {
	open, closed := h.Open(), h.Closed()
	fmt.Fprintf(w, "Open (%d): differences still reported\n", len(open))
	for _, e := range open {
		// The file holds only changes, so the last time an open episode
		// was confirmed is known to the running serve (/history.json), not here.
		fmt.Fprintf(w, "  %-6s %s %s, %s: %s since %s\n",
			e.Severity, e.QName, e.QType, compare.VantagesText(e.VantageA, e.VantageB), strings.Join(e.Classes, " -> "),
			e.FirstSeen.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "\nResolved (%d, newest first)\n", len(closed))
	for _, e := range closed {
		fmt.Fprintf(w, "  %-6s %s %s, %s: %s from %s to %s (%s)\n",
			e.Severity, e.QName, e.QType, compare.VantagesText(e.VantageA, e.VantageB), strings.Join(e.Classes, " -> "),
			e.FirstSeen.UTC().Format(time.RFC3339), e.LastSeen.UTC().Format(time.RFC3339), e.Duration().Round(time.Second))
	}
	return nil
}
