// Package alert posts finding events (open, change, close) to a webhook.
//
// The body carries a plain "text" field, which Slack incoming webhooks,
// Mattermost, Rocket.Chat and Microsoft Teams Workflows ("Post to a channel
// when a webhook request is received") all display, plus the structured
// events for anything else (a script, an incident tool).
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/history"
)

// Webhook sends events at or above MinSeverity to URL.
type Webhook struct {
	URL         string
	MinSeverity string // OK, INFO, LOW, MEDIUM or HIGH; empty = LOW
	Client      *http.Client
	// Logf reports delivery failures (optional).
	Logf func(string, ...any)
}

var rank = map[string]int{"OK": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4}

// ValidSeverity reports whether s is a severity name.
func ValidSeverity(s string) bool { _, ok := rank[strings.ToUpper(s)]; return ok }

// Payload is the JSON body posted to the webhook.
type Payload struct {
	Text   string          `json:"text"`
	Events []history.Event `json:"events"`
}

// Filter keeps the events worth alerting on. A "close" event carries the
// class it had while open, so it passes when the opening did.
func (w *Webhook) Filter(evs []history.Event) []history.Event {
	min := rank["LOW"]
	if w.MinSeverity != "" {
		min = rank[strings.ToUpper(w.MinSeverity)]
	}
	var out []history.Event
	for _, e := range evs {
		if rank[e.Severity] >= min {
			out = append(out, e)
		}
	}
	return out
}

// Text renders events as short lines for a chat message.
func Text(evs []history.Event) string {
	var b strings.Builder
	for _, e := range evs {
		pair := compare.VantagesText(e.VantageA, e.VantageB)
		switch e.Event {
		case "open":
			fmt.Fprintf(&b, "🔴 [%s] %s %s %s (%s): %s\n", e.Severity, e.Class, e.QName, e.QType, pair, e.Summary)
		case "change":
			fmt.Fprintf(&b, "🟠 [%s] %s %s (%s) is now %s (was %s): %s\n", e.Severity, e.QName, e.QType, pair, e.Class, e.From, e.Summary)
		case "close":
			d := ""
			if e.FirstSeen != nil && e.LastSeen != nil {
				d = fmt.Sprintf(" after %s", e.LastSeen.Sub(*e.FirstSeen).Round(time.Second))
			}
			fmt.Fprintf(&b, "🟢 resolved%s: %s %s %s (%s)\n", d, e.Class, e.QName, e.QType, pair)
		}
	}
	return strings.TrimSpace(b.String())
}

// Send posts the events that pass Filter. It retries once after 2 s.
func (w *Webhook) Send(ctx context.Context, evs []history.Event) error {
	evs = w.Filter(evs)
	if len(evs) == 0 {
		return nil
	}
	body, err := json.Marshal(Payload{Text: "dnsrel: " + Text(evs), Events: evs})
	if err != nil {
		return err
	}
	c := w.Client
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	var last error
	for try := 0; try < 2; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.URL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.Do(req)
		if err != nil {
			last = err
			continue
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			return nil
		}
		last = fmt.Errorf("webhook answered %s: %s", resp.Status, strings.TrimSpace(string(msg)))
	}
	if w.Logf != nil {
		w.Logf("alert not delivered: %v", last)
	}
	return last
}
