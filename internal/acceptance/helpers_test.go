package acceptance

import (
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"

	"dnsrel/internal/policy"
)

func compiled(t *testing.T, p *policy.Policy) *policy.Policy {
	t.Helper()
	b, err := yaml.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return out
}
