package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"time"

	"dnsrel/internal/brand"
	"dnsrel/internal/compare"
	"dnsrel/internal/demo"
	"dnsrel/internal/gui"
	"dnsrel/internal/policy"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

// cmdSelftest checks that dnsrel works on this computer, for a first run on
// a new machine (dnsrel.exe selftest on Windows). It prints one PASS / WARN /
// FAIL line per check and returns an error if any check failed. WARN means
// the offline demo works but something optional (network, a port) does not.
func cmdSelftest(ctx context.Context, args []string, w io.Writer) error {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	fixture := fs.String("fixture", filepath.Join("fixtures", "demo.yaml"), "demo fixture")
	pol := fs.String("policy", filepath.Join("fixtures", "policy.yaml"), "demo policy")
	lookup := fs.String("lookup", "example.com", "name to look up through this computer's DNS server (empty = skip)")
	fs.Parse(args)

	fails := 0
	report := func(status, check, detail string, a ...any) {
		if status == "FAIL" {
			fails++
		}
		fmt.Fprintf(w, "%-4s  %-16s %s\n", status, check, fmt.Sprintf(detail, a...))
	}
	version := buildVersion()
	exe, _ := os.Executable()
	wd, _ := os.Getwd()
	fmt.Fprintf(w, "dnsrel self-test, %s\n", time.Now().UTC().Format(time.RFC3339))
	report("INFO", "system", "%s/%s, %s %s, built with %s", runtime.GOOS, runtime.GOARCH, brand.Name, brand.Version, version)
	report("INFO", "folder", "program %s, working folder %s", exe, wd)

	// 1. The folder must be writable: the demo writes out\ and the live page history.jsonl.
	if f, err := os.CreateTemp(".", ".dnsrel-selftest-*"); err != nil {
		report("FAIL", "write", "cannot write in this folder (%v). Extract the zip to a normal folder such as Desktop or Documents.", err)
	} else {
		name := f.Name()
		f.Close()
		os.Remove(name)
		report("PASS", "write", "this folder is writable")
	}

	// 2. The offline demo: simulated resolvers on 127.0.0.1, no real DNS.
	fx, err := sim.LoadFixture(*fixture)
	var p *policy.Policy
	if err == nil {
		p, err = policy.Load(*pol)
	}
	if err != nil {
		report("FAIL", "fixtures", "%v. Run this from the extracted folder that holds the fixtures folder.", err)
	} else {
		report("PASS", "fixtures", "%s and %s loaded", *fixture, *pol)
		dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		start := time.Now()
		obs, err := demo.Run(dctx, fx)
		cancel()
		if err != nil {
			report("FAIL", "demo", "the offline demo did not run: %v", err)
		} else {
			rep := compare.Run(obs, p)
			classes := map[compare.Class]bool{}
			for _, f := range rep.Findings {
				classes[f.Class] = true
			}
			want := []compare.Class{compare.ClassUnexpected, compare.ClassCNAMEOrderRisk, compare.ClassIntermittent,
				compare.ClassDeclared, compare.ClassMatch}
			missing := 0
			for _, c := range want {
				if !classes[c] {
					missing++
				}
			}
			if missing > 0 {
				report("FAIL", "demo", "the demo ran but found %d kinds of result, expected all of %v", len(classes), want)
			} else {
				report("PASS", "demo", "%d observations, %d findings, %d kinds, %.1fs", len(obs), len(rep.Findings), len(classes), time.Since(start).Seconds())
			}
		}
	}

	// 3. The page moves to another port by itself; the simulated resolvers of the
	// live demo cannot.
	if l, err := gui.Listen("127.0.0.1:9553"); err != nil {
		report("FAIL", "port", "the page cannot open any port on this computer: %v", err)
	} else {
		report("PASS", "port", "the page can open at http://%s/", l.Addr())
		l.Close()
	}
	for _, pt := range []struct{ netw, addr, use string }{
		{"udp", "127.0.0.1:5391", "simulated office resolver"}, {"udp", "127.0.0.1:5392", "simulated vpn resolver"}} {
		if err := portFree(pt.netw, pt.addr); err != nil {
			report("WARN", "port", "%s %s (%s) is not available: %v. Only the live demo needs it.", pt.netw, pt.addr, pt.use, err)
		} else {
			report("PASS", "port", "%s %s (%s) is free", pt.netw, pt.addr, pt.use)
		}
	}

	// 4. This computer's DNS servers, and one real lookup through the first
	// that replies (the same choice "dnsrel probe -resolver system" makes).
	if cands, err := probe.SystemResolvers(); err != nil {
		report("WARN", "system DNS", "could not find this computer's DNS server: %v", err)
	} else {
		for i, c := range cands {
			report("INFO", "system DNS", "%d. %s", i+1, c)
		}
		if *lookup == "" {
			report("PASS", "system DNS", "this computer asks %s first", cands[0].Addr)
		} else {
			base := probe.Prober{Vantage: "selftest", Timeout: 3 * time.Second}
			attempts, ok := probe.FirstResponding(ctx, base, cands, *lookup, "A")
			for _, a := range attempts {
				if !probe.Responded(a.Result) {
					report("WARN", "lookup", "%s via %s: %s %s; trying the next server", *lookup, a.Candidate.Addr, a.Result.Outcome, a.Result.Error)
				}
			}
			if ok {
				last := attempts[len(attempts)-1]
				res := last.Result
				report("PASS", "system DNS", "this computer's DNS works through %s", last.Candidate)
				report("PASS", "lookup", "%s via %s: %s, %d answer(s), %.0f ms", *lookup, last.Candidate.Addr, res.Outcome, len(res.Answers), res.LatencyMS)
			} else {
				report("WARN", "lookup", "none of the %d DNS server(s) replied for %s (offline, or a VPN or firewall blocks direct DNS; the offline demo still works)", len(attempts), *lookup)
			}
		}
	}
	if fails > 0 {
		fmt.Fprintf(w, "RESULT: %d check(s) failed\n", fails)
		return fmt.Errorf("self-test: %d check(s) failed", fails)
	}
	fmt.Fprintln(w, "RESULT: all required checks passed")
	return nil
}

func portFree(netw, addr string) error {
	if netw == "udp" {
		c, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		c.Close()
		l, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		return l.Close()
	}
	l, err := net.Listen(netw, addr)
	if err != nil {
		return err
	}
	return l.Close()
}

// cmdWaitHTTP waits until URL answers 200, for launchers that open a browser
// only once the live page is up.
func cmdWaitHTTP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("wait-http", flag.ExitOnError)
	url := fs.String("url", "http://127.0.0.1:9553/healthz", "URL to wait for")
	timeout := fs.Duration("timeout", 15*time.Second, "give up after this long")
	fs.Parse(args)
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	c := &http.Client{Timeout: time.Second}
	for {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, *url, nil)
		if resp, err := c.Do(req); err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s did not answer within %s", *url, *timeout)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// buildVersion names this build: Go version, commit and commit time, so a
// log shows which dnsrel.exe actually ran.
func buildVersion() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := bi.GoVersion
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			if len(s.Value) > 12 {
				s.Value = s.Value[:12]
			}
			v += " commit " + s.Value
		case "vcs.time":
			v += " (" + s.Value + ")"
		case "vcs.modified":
			if s.Value == "true" {
				v += " +local changes"
			}
		}
	}
	return v
}
