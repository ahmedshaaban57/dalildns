package gui

import (
	"context"
	"net"
	"sort"
	"sync"
	"time"

	"dnsrel/internal/compare"
	"dnsrel/internal/probe"
)

const (
	siteTimeout  = 3 * time.Second
	sitesPerName = 6 // addresses checked for one website, at most
)

// checkSites finds the websites for which servers gave different public
// addresses and asks each address to prove that it is the site
// (probe.CheckSite). Names on which the servers agree are left alone.
func (a *App) checkSites(ctx context.Context, obs []probe.Result) map[string]map[string]probe.SiteCheck {
	out := map[string]map[string]probe.SiteCheck{}
	byName := map[string][]probe.Result{}
	for _, o := range obs {
		if o.Mode == "" && o.Outcome == probe.OutcomeAnswer {
			n := probe.CanonicalName(o.QName)
			byName[n] = append(byName[n], o)
		}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for name, rs := range byName {
		if !compare.Disagree(rs) {
			continue
		}
		out[name] = map[string]probe.SiteCheck{}
		for _, ip := range pickAddresses(rs) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				r := a.CheckSite(ctx, name[:len(name)-1], net.JoinHostPort(ip, "443"))
				mu.Lock()
				out[name][ip] = r
				mu.Unlock()
			}()
		}
	}
	wg.Wait()
	if a.connectionsOpened(ctx, out) {
		for _, m := range out {
			clear(m)
		}
		return out
	}
	for _, m := range out {
		// No address could prove itself, and some showed another certificate:
		// more likely the site has no proper HTTPS, or something on this
		// network opens secure connections. That is no evidence against one.
		ok := false
		for _, r := range m {
			ok = ok || r == probe.SiteOK
		}
		if !ok {
			clear(m)
		}
	}
	return out
}

// connectionsOpened reports whether something on this network opens secure
// connections and signs them itself (some offices and antivirus programs do).
// Then every address seems to prove any name, so a made-up one passes as well.
func (a *App) connectionsOpened(ctx context.Context, sites map[string]map[string]probe.SiteCheck) bool {
	for _, m := range sites {
		for ip, r := range m {
			if r == probe.SiteOK {
				made := probe.NXName("com")
				return a.CheckSite(ctx, made[:len(made)-1], net.JoinHostPort(ip, "443")) == probe.SiteOK
			}
		}
	}
	return false
}

// pickAddresses returns public addresses to check: first one from every
// different answer, then more until sitesPerName.
func pickAddresses(rs []probe.Result) []string {
	var out []string
	seen := map[string]bool{}
	for i := 0; ; i++ {
		more := false
		for _, o := range rs {
			as := probe.Addresses(o.Answers)
			sort.Strings(as)
			if i >= len(as) {
				continue
			}
			more = true
			if !seen[as[i]] && compare.PublicUnicast(as[i]) {
				seen[as[i]] = true
				if out = append(out, as[i]); len(out) == sitesPerName {
					return out
				}
			}
		}
		if !more {
			return out
		}
	}
}
