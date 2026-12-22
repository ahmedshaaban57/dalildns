//go:build hard

package hard

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestMain(m *testing.M) {
	_, file, _, _ := runtime.Caller(0)
	repoRoot = filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	tmp, err := os.MkdirTemp("", "dnsrel-hard-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	dnsrelBin = filepath.Join(tmp, "dnsrel")
	b := exec.Command("go", "build", "-o", dnsrelBin, "./cmd/dnsrel")
	b.Dir = repoRoot
	b.Stderr = os.Stderr
	if err := b.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "build dnsrel:", err)
		os.Exit(2)
	}
	code := m.Run()
	outDir := filepath.Join(repoRoot, "out", "hard")
	os.MkdirAll(outDir, 0o755)
	oracleStats.save(outDir)
	fmt.Printf("ORACLE_STATS dig=%d/%d kdig=%d/%d (compared/mismatch)\n", oracleStats.DigCompared, oracleStats.DigMismatch, oracleStats.KdigCompared, oracleStats.KdigMismatch)
	os.RemoveAll(tmp)
	os.Exit(code)
}
