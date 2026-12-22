package gui

import (
	"context"
	"time"

	"dnsrel/internal/brand"
	"dnsrel/internal/probe"
	"dnsrel/internal/sim"
)

// The practice network: three simulated DNS servers on this computer with
// planted problems, so anyone can see what a broken network looks like without
// having one. Nothing leaves the computer.
const (
	practiceHome   = "Home router (practice)"
	practiceOffice = "Office server (practice)"
	practiceCafe   = "Café Wi-Fi (practice)"
)

func practiceRequest() CheckRequest {
	return CheckRequest{
		Names:  []string{"bank.example", "mail.example", "school.example", "shop.example", "news.example"},
		Rounds: 2, Practice: true,
		Servers: []Server{
			{Label: practiceOffice, Kind: "practice-office"},
			{Label: practiceHome, Kind: "practice-home"},
			{Label: practiceCafe, Kind: "practice-cafe"},
		},
	}
}

func practiceResolvers() []sim.ResolverDef {
	recs := func(bank string) []sim.RecordDef {
		return []sim.RecordDef{
			{Name: "bank.example", Type: "A", TTL: 300, Data: bank},
			{Name: "mail.example", Type: "A", TTL: 300, Data: "192.0.2.20"},
			{Name: "school.example", Type: "A", TTL: 300, Data: "192.0.2.30"},
			{Name: "shop.example", Type: "A", TTL: 300, Data: "192.0.2.40"},
			{Name: "news.example", Type: "A", TTL: 300, Data: "192.0.2.50"},
		}
	}
	return []sim.ResolverDef{
		{Vantage: practiceOffice, Records: recs("192.0.2.10")},
		// Answers everything except one name, which it never answers.
		{Vantage: practiceHome, Records: recs("192.0.2.10"), Drop: []string{"school.example"}},
		// Sends one name somewhere else, and typing mistakes to an ads page.
		{Vantage: practiceCafe, Records: recs("198.51.100.66"), NXRewrite: "198.51.100.99"},
	}
}

func (a *App) runPractice(ctx context.Context, j *job, req CheckRequest) {
	servers := append([]Server{}, req.Servers...) // the job already shows req.Servers
	for i, def := range practiceResolvers() {
		r, err := sim.NewResolver(def, "example.", probe.WallClock{})
		if err == nil {
			err = r.Start()
		}
		if err != nil {
			a.set(j, func() { j.State, j.Error = "failed", "The practice network could not start: "+err.Error() })
			return
		}
		defer r.Stop()
		servers[i].Addr = r.Addr()
	}
	req.Servers = servers
	a.set(j, func() { j.Servers = servers })
	a.run(ctx, j, req, runOptions{interval: 1200 * time.Millisecond, timeout: 400 * time.Millisecond, gap: 50 * time.Millisecond, tries: 1, nxZone: "example",
		intro: "This is a PRACTICE check from the " + brand.Name + " browser page. The three DNS servers are simulated on this computer and their problems were planted on purpose. It says nothing about your own network."})
}
