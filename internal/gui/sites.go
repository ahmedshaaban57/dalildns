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

// checkSites finds the websites for which servers gave different addresses and
// asks each address, public or inside a private network, to prove that it is the
// site (probe.CheckSite). Names on which the servers agree are left alone.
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
	a.checkInside(ctx, out)
	if a.connectionsOpened(ctx, out) {
		for _, m := range out {
			clear(m)
		}
		return out
	}
	for name, m := range out {
		// No address could prove itself, and some showed another certificate:
		// more likely the site has no proper HTTPS, or something on this
		// network opens secure connections. That is no evidence against one.
		ok := false
		for _, r := range m {
			ok = ok || r == probe.SiteOK
		}
		if !ok {
			same := a.sameOwner(ctx, name, m)
			for ip := range m {
				if delete(m, ip); same {
					m[ip] = probe.SiteOK
				}
			}
		}
	}
	return out
}

// controlAddr has a certificate of its own and nothing to do with other sites.
const controlAddr = "1.1.1.1:443"

// sameOwner reports whether every address showed the same trusted certificate,
// though not one for this name: then one operator runs them all, and different
// addresses are normal. (googlevideo.com answers as www.google.com.) Where
// something on the network answers in place of every site, the control address
// shows that certificate too.
func (a *App) sameOwner(ctx context.Context, name string, checked map[string]probe.SiteCheck) bool {
	if len(checked) < 2 || a.SiteOwner == nil {
		return false
	}
	for _, r := range checked {
		if r != probe.SiteBad {
			return false
		}
	}
	name = name[:len(name)-1]
	owners := make([]string, 0, len(checked)+1)
	var mu sync.Mutex
	var wg sync.WaitGroup
	control := ""
	ask := func(addr string, control *string) {
		defer wg.Done()
		o := a.SiteOwner(ctx, name, addr)
		mu.Lock()
		defer mu.Unlock()
		if control != nil {
			*control = o
		} else {
			owners = append(owners, o)
		}
	}
	wg.Add(len(checked) + 1)
	for ip := range checked {
		go ask(net.JoinHostPort(ip, "443"), nil)
	}
	go ask(controlAddr, &control)
	wg.Wait()
	for _, o := range owners {
		if o == "" || o != owners[0] || o == control {
			return false
		}
	}
	return true
}

// connectionsOpened reports whether something on this network opens secure
// connections and signs them itself (some offices and antivirus programs do).
// Then every address seems to prove any name, so a made-up one passes as well.
func (a *App) connectionsOpened(ctx context.Context, sites map[string]map[string]probe.SiteCheck) bool {
	for _, m := range sites {
		for ip, r := range m {
			if r == probe.SiteOK && compare.PublicUnicast(ip) {
				made := probe.NXName("com")
				return a.CheckSite(ctx, made[:len(made)-1], net.JoinHostPort(ip, "443")) == probe.SiteOK
			}
		}
	}
	return false
}

// checkInside drops the proof of a private address that proves a made-up name
// too: something there signs whatever it is asked for.
func (a *App) checkInside(ctx context.Context, sites map[string]map[string]probe.SiteCheck) {
	signsAll := map[string]bool{}
	for _, m := range sites {
		for ip, r := range m {
			if r != probe.SiteOK || compare.PublicUnicast(ip) {
				continue
			}
			bad, asked := signsAll[ip]
			if !asked {
				made := probe.NXName("com")
				bad = a.CheckSite(ctx, made[:len(made)-1], net.JoinHostPort(ip, "443")) == probe.SiteOK
				signsAll[ip] = bad
			}
			if bad {
				m[ip] = probe.SiteUnknown
			}
		}
	}
}

// pickAddresses returns public and private (not dead-end) addresses to check: first one from every server's
// last answer, because the verdict rests on those, then one from every other
// answer, then more until sitesPerName.
func pickAddresses(rs []probe.Result) []string {
	newest := map[string]int{}
	for i, o := range rs {
		if j, ok := newest[o.Vantage]; !ok || !o.ObservedAt.Before(rs[j].ObservedAt) {
			newest[o.Vantage] = i
		}
	}
	var last, older []probe.Result
	for i, o := range rs {
		if newest[o.Vantage] == i {
			last = append(last, o)
		} else {
			older = append(older, o)
		}
	}
	rs = append(last, older...)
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
			if !seen[as[i]] && (compare.PublicUnicast(as[i]) || compare.PrivateUnicast(as[i])) {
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
