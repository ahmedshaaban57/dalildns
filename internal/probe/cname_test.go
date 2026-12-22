package probe

import "testing"

func TestGlibcVisibleAndCNAMEOrderRisk(t *testing.T) {
	cname := Record{Name: "app.corp.example.", Type: "CNAME", TTL: 60, Data: "app-lb.corp.example."}
	a1 := Record{Name: "app-lb.corp.example.", Type: "A", TTL: 60, Data: "10.10.0.80"}
	a2 := Record{Name: "app-lb.corp.example.", Type: "A", TTL: 60, Data: "10.10.0.81"}
	cases := []struct {
		name    string
		rs      []Record
		visible int
		risk    bool
	}{
		{"CNAME first (RFC 1034 owner order)", []Record{cname, a1, a2}, 2, false},
		{"CNAME last (1.1.1.1, 8 Jan 2026)", []Record{a1, a2, cname}, 0, true},
		{"CNAME between", []Record{a1, cname, a2}, 1, true},
		{"no CNAME, direct answer", []Record{{Name: "app.corp.example.", Type: "A", Data: "10.0.0.1"}}, 1, false},
		{"CNAME without data (NODATA)", []Record{cname}, 0, false},
		{"case and trailing dot ignored", []Record{{Name: "APP.corp.example", Type: "cname", Data: "App-LB.corp.example"}, a1}, 1, false},
	}
	for _, c := range cases {
		if got := GlibcVisible("app.corp.example", "A", c.rs); len(got) != c.visible {
			t.Errorf("%s: visible %v, want %d", c.name, got, c.visible)
		}
		if got := CNAMEOrderRisk("app.corp.example", "A", c.rs); got != c.risk {
			t.Errorf("%s: risk %v, want %v", c.name, got, c.risk)
		}
	}
}
