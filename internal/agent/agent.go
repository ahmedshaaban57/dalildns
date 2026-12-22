// Package agent runs dnsrel at a remote site: it probes the site's resolver
// every interval and pushes the observations to a central `dnsrel serve`
// (POST /ingest), keeping unsent observations for the next attempt.
package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"dnsrel/internal/probe"
	"dnsrel/internal/recheck"
	"dnsrel/internal/sim"
)

// MaxBacklog bounds how many unsent observations are kept while the
// collector is unreachable; the oldest are dropped first.
const MaxBacklog = 20000

// Agent probes one vantage and pushes to a collector.
type Agent struct {
	Prober  probe.Prober
	Queries []sim.Query
	URL     string // collector base URL, e.g. https://dnsrel.corp:9553
	Token   string
	Client  *http.Client
	// Recheck is per-site re-ask: when the collector answers that a name
	// disagrees with another vantage, re-ask it this many times, RecheckGap
	// apart, and push the re-asks at once (0 = off).
	Recheck    int
	RecheckGap time.Duration
	// NXZone turns on the missing-name check: each round the agent also asks
	// for a random name under this zone that cannot exist. Empty = off.
	NXZone string

	mu      sync.Mutex
	backlog []probe.Result
	dropped int
}

// NewClient returns an HTTP client that also trusts the PEM CA file, if given.
func NewClient(caFile string) (*http.Client, error) {
	c := &http.Client{Timeout: 15 * time.Second}
	if caFile == "" {
		return c, nil
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificates found", caFile)
	}
	c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return c, nil
}

// Round probes every query once and pushes everything not yet delivered.
// It returns the number of observations delivered.
func (a *Agent) Round(ctx context.Context) (int, error) {
	var fresh []probe.Result
	for _, q := range a.Queries {
		fresh = append(fresh, a.Prober.Query(ctx, q.Name, q.Type))
	}
	if a.NXZone != "" {
		fresh = append(fresh, recheck.NXRound(ctx, []probe.Prober{a.Prober}, a.NXZone, 0)...)
	}
	a.mu.Lock()
	a.backlog = append(a.backlog, fresh...)
	if over := len(a.backlog) - MaxBacklog; over > 0 {
		a.backlog = a.backlog[over:]
		a.dropped += over
	}
	batch := append([]probe.Result(nil), a.backlog...)
	a.mu.Unlock()

	ask, err := a.push(ctx, batch)
	if err != nil {
		return 0, err
	}
	a.mu.Lock()
	a.backlog = a.backlog[len(batch):]
	a.mu.Unlock()
	n := len(batch)
	if a.Recheck > 0 && len(ask) > 0 {
		var re []probe.Result
		for _, q := range ask {
			re = append(re, recheck.Reask(ctx, []probe.Prober{a.Prober}, q, a.Recheck, a.RecheckGap)...)
		}
		if _, err := a.push(ctx, re); err != nil {
			a.mu.Lock()
			a.backlog = append(a.backlog, re...)
			a.mu.Unlock()
			return n, fmt.Errorf("re-asks of %d name(s) kept for retry: %w", len(ask), err)
		}
		n += len(re)
	}
	return n, nil
}

// Pending returns how many observations wait to be delivered, and how many
// were dropped because the backlog was full.
func (a *Agent) Pending() (int, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.backlog), a.dropped
}

// push sends observations and returns the names the collector asks to re-ask.
func (a *Agent) push(ctx context.Context, obs []probe.Result) ([]sim.Query, error) {
	var buf bytes.Buffer
	if err := probe.WriteJSONL(&buf, obs); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(a.URL, "/")+"/ingest", &buf)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+a.Token)
	req.Header.Set("Content-Type", "application/x-ndjson")
	c := a.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("collector answered %s: %s", resp.Status, strings.TrimSpace(string(body)))
	}
	// Older collectors answer {"accepted": N} without a recheck list.
	var reply struct {
		Recheck []sim.Query `json:"recheck"`
	}
	_ = json.Unmarshal(body, &reply)
	return reply.Recheck, nil
}

// Run calls Round immediately and then every interval until ctx ends,
// logging failures to logf.
func (a *Agent) Run(ctx context.Context, interval time.Duration, logf func(string, ...any)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		n, err := a.Round(ctx)
		pending, dropped := a.Pending()
		if err != nil {
			logf("push failed (%d observations kept for retry, %d dropped): %v", pending, dropped, err)
		} else {
			logf("pushed %d observations", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
