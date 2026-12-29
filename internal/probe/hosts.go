package probe

import (
	"bufio"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// The hosts file is a list on the computer itself that programs read before they
// ask any DNS server. A forgotten or malicious line there sends one computer to
// the wrong place while every DNS server is right.

// HostsPath is where this computer keeps its hosts file.
func HostsPath() string {
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return filepath.Join(root, "System32", "drivers", "etc", "hosts")
	}
	return "/etc/hosts"
}

// HostsEntries returns the addresses that this computer's hosts file gives to
// names, keyed by canonical name. Names that are not in it are left out.
func HostsEntries(names []string) (map[string][]string, error) {
	f, err := os.Open(HostsPath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseHosts(f, names)
}

// ParseHosts reads hosts-file lines ("ADDRESS NAME [NAME...] # comment") and
// keeps the wanted names. Block lists make such files large, so nothing else is
// remembered. Lines that are not understood are skipped, as systems do.
func ParseHosts(r io.Reader, names []string) (map[string][]string, error) {
	want := map[string]bool{}
	for _, n := range names {
		want[CanonicalName(n)] = true
	}
	out := map[string][]string{}
	br := bufio.NewReaderSize(r, 64<<10)
	first := true
	for {
		b, cut, err := br.ReadLine()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return out, err
		}
		line := string(b)
		for cut && err == nil { // a line longer than the buffer: keep its start only
			_, cut, err = br.ReadLine()
		}
		if first {
			line, first = strings.TrimPrefix(line, "\ufeff"), false
		}
		line, _, _ = strings.Cut(line, "#")
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil {
			continue
		}
		addr := ip.Unmap().WithZone("").String()
		for _, n := range f[1:] {
			if n = CanonicalName(n); want[n] && !has(out[n], addr) {
				out[n] = append(out[n], addr)
			}
		}
	}
}

func has(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
