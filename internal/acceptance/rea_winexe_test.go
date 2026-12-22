package acceptance

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// REA read-only inspection of the Windows build (scripts/build-windows.sh,
// tools/rea_inspect_windows.py). Not an upstream product: this pins what a
// Windows laptop must provide before dnsrel.exe is ever run there.
//   - pure Go, CGO off, GOOS=windows/amd64: no C runtime DLL to install;
//   - the import table names only kernel32.dll (other DLLs, such as
//     iphlpapi.dll for -resolver system, are loaded from System32 at run time);
//   - ASLR (dynamic_base, high_entropy_va) and DEP (nx_compat) are declared;
//   - no Authenticode signature, so SmartScreen warns on first run (the
//     read-me tells the user what to click).
func TestREA_WindowsExeLoadsOnPlainWindows(t *testing.T) {
	var rea struct {
		Calls []struct {
			Tool    string `json:"tool"`
			IsError bool   `json:"is_error"`
		} `json:"calls"`
		Summary struct {
			Format, Architecture, GOOS, GOARCH string
			CGO                                string `json:"CGO_ENABLED"`
			Imports                            struct {
				Imports []struct {
					DLL string `json:"name"`
				} `json:"imports"`
				DelayImports []any `json:"delay_imports"`
			} `json:"imports"`
			Hardening struct {
				Images []struct {
					Rows []struct{ Property, State string } `json:"rows"`
				} `json:"images"`
			} `json:"hardening"`
		} `json:"summary"`
	}
	b, err := os.ReadFile("../../docs/evidence/rea-windows/windows-exe-findings.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &rea); err != nil {
		t.Fatal(err)
	}
	if len(rea.Calls) != 3 {
		t.Fatalf("REA calls: %+v", rea.Calls)
	}
	for _, c := range rea.Calls {
		if c.IsError {
			t.Fatalf("REA call failed: %+v", c)
		}
	}
	s := rea.Summary
	if s.Format != "pe" || s.Architecture != "amd64" || s.GOOS != "windows" || s.GOARCH != "amd64" || s.CGO != "0" {
		t.Fatalf("build: %+v", s)
	}
	if len(s.Imports.Imports) != 1 || !strings.EqualFold(s.Imports.Imports[0].DLL, "kernel32.dll") || len(s.Imports.DelayImports) != 0 {
		t.Fatalf("imports: %+v", s.Imports)
	}
	state := map[string]string{}
	for _, img := range s.Hardening.Images {
		for _, r := range img.Rows {
			state[r.Property] = r.State
		}
	}
	for _, p := range []string{"dynamic_base", "high_entropy_va", "nx_compat"} {
		if state[p] != "enabled" {
			t.Errorf("%s: %q", p, state[p])
		}
	}
	if state["authenticode_present"] != "disabled" {
		t.Errorf("signature state changed (%q): update 0-READ-ME-FIRST.txt about SmartScreen", state["authenticode_present"])
	}
}
