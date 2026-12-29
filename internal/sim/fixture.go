// Package sim runs deterministic DNS resolver simulators on localhost. Each
// simulator is a real UDP DNS server, so the probe exercises the same code
// path it would against a production resolver, but the data, the cache and
// the clock are all controlled by a fixture file.
package sim

import (
	"fmt"
	"os"
	"time"

	"go.yaml.in/yaml/v3"
)

// Fixture describes a complete offline scenario: the resolvers, the names to
// query, and the schedule of probe rounds on a simulated clock.
type Fixture struct {
	Description  string        `yaml:"description"`
	Zone         string        `yaml:"zone"`
	Start        time.Time     `yaml:"start"`
	Rounds       int           `yaml:"rounds"`
	Interval     time.Duration `yaml:"interval"`
	ProbeTimeout time.Duration `yaml:"probe_timeout"`
	Queries      []Query       `yaml:"queries"`
	Resolvers    []ResolverDef `yaml:"resolvers"`
	// Recheck re-asks names that disagree this many times after each round.
	Recheck int `yaml:"recheck"`
}

// Query is one name/type pair probed from every vantage point each round.
type Query struct {
	Name string `yaml:"name" json:"name"`
	Type string `yaml:"type" json:"type"`
}

// ResolverDef defines one simulated resolver and the vantage point it serves.
type ResolverDef struct {
	Vantage     string `yaml:"vantage"`
	Description string `yaml:"description"`
	// Serial is the SOA serial of this resolver's view of the zone.
	Serial uint32 `yaml:"serial"`
	// Records is the data this resolver would fetch on a cache miss. Order
	// within a name/type is the order the resolver returns them in.
	Records []RecordDef `yaml:"records"`
	// CacheSeed pre-populates the cache, e.g. with an answer fetched before
	// the zone changed.
	CacheSeed []CacheSeed `yaml:"cache_seed"`
	// Drop lists names for which the resolver never answers (timeout).
	Drop []string `yaml:"drop"`
	// NXRewrite makes the resolver answer every name that does not exist in
	// its view with this A address instead of NXDOMAIN (an ISP or router
	// "DNS assist" / error redirect).
	NXRewrite string `yaml:"nx_rewrite"`
	// DropMissing makes the resolver never answer a name that does not
	// exist (a router that handles real names but swallows the rest).
	DropMissing bool `yaml:"drop_missing"`
	// DropEDNS makes the resolver ignore every query that carries an EDNS
	// OPT record (an old router or firewall that drops them); plain DNS
	// queries are answered.
	DropEDNS bool `yaml:"drop_edns"`
	// ServFail lists names the resolver always answers with SERVFAIL (an
	// unreachable upstream or a broken delegation).
	ServFail []string `yaml:"servfail"`
	// DNSSECBroken lists names whose DNSSEC validation fails: SERVFAIL
	// unless the query has the CD bit set, in which case they resolve.
	DNSSECBroken []string `yaml:"dnssec_broken"`
	// CNAMEOrder is where CNAME records go in an answer that follows a
	// chain: "first" (default, owner order like every major resolver) or
	// "last" (after the final records, as 1.1.1.1 did on 8 Jan 2026).
	CNAMEOrder string `yaml:"cname_order"`
	// Listen fixes the UDP+TCP listen address (default 127.0.0.1:0).
	Listen string `yaml:"listen"`
	// Sequences answer a name with a different value on each query,
	// bypassing the cache: an intermittent resolver pool, or a one-off blip.
	Sequences []Sequence `yaml:"sequences"`
}

// Sequence gives the answers to successive queries for one name/type. With
// Cycle the list repeats; otherwise its last value is kept.
type Sequence struct {
	Name  string   `yaml:"name"`
	Type  string   `yaml:"type"`
	TTL   uint32   `yaml:"ttl"`
	Data  []string `yaml:"data"`
	Cycle bool     `yaml:"cycle"`
}

// RecordDef is one record in a resolver's view. From/Until bound the period
// during which the record is served on a cache miss, to model a zone change.
type RecordDef struct {
	Name  string     `yaml:"name"`
	Type  string     `yaml:"type"`
	TTL   uint32     `yaml:"ttl"`
	Data  string     `yaml:"data"`
	From  *time.Time `yaml:"from"`
	Until *time.Time `yaml:"until"`
}

// CacheSeed is an RRset already in the resolver's cache at CachedAt.
type CacheSeed struct {
	Name     string    `yaml:"name"`
	Type     string    `yaml:"type"`
	TTL      uint32    `yaml:"ttl"`
	Data     []string  `yaml:"data"`
	CachedAt time.Time `yaml:"cached_at"`
}

// LoadFixture reads and validates a fixture file.
func LoadFixture(path string) (*Fixture, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f Fixture
	dec := yaml.NewDecoder(bytesReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if f.Zone == "" || f.Start.IsZero() || len(f.Resolvers) == 0 || len(f.Queries) == 0 {
		return nil, fmt.Errorf("%s: zone, start, resolvers and queries are required", path)
	}
	if f.Rounds <= 0 {
		f.Rounds = 1
	}
	if f.ProbeTimeout == 0 {
		f.ProbeTimeout = 500 * time.Millisecond
	}
	return &f, nil
}
