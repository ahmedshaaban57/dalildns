//go:build hard

package hard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Technitium DNS Server runs from the rootfs of its official Docker image
// (technitium/dns-server, pinned by digest in tools/fetch_technitium.sh),
// chrooted in a private mount namespace. Nothing is installed system-wide.

// Tech is a running Technitium DNS Server with an API session.
type Tech struct {
	Proc  *Proc
	Addr  string // DNS host:port
	web   string // http://ip:port
	token string
}

func technitiumRoot(t *testing.T) string {
	t.Helper()
	root := os.Getenv("DNSREL_TECHNITIUM_ROOT")
	if root == "" {
		root = filepath.Join(repoRoot, "tools", "technitium", "rootfs")
	}
	if _, err := os.Stat(filepath.Join(root, "opt", "technitium", "dns", "DnsServerApp.dll")); err != nil {
		t.Skipf("WAITING: Technitium rootfs not found at %s (run tools/fetch_technitium.sh)", root)
	}
	for _, x := range []string{"unshare", "chroot", "mount"} {
		need(t, x)
	}
	if os.Geteuid() != 0 {
		t.Skip("WAITING: Technitium lab needs root (chroot + mount namespace)")
	}
	return root
}

var techWebPort = 5380

// startTechnitium runs Technitium on b.IP(host):labPort, forwarding every
// query to upstream over UDP. settings are extra /api/settings/set values.
func startTechnitium(t *testing.T, b block, host int, upstream string, settings url.Values) *Tech {
	t.Helper()
	root := technitiumRoot(t)
	cfg, err := os.MkdirTemp(filepath.Join(root, "tmp"), "lab-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(cfg) })
	techWebPort++
	webPort := techWebPort
	inner := "/tmp/" + filepath.Base(cfg)
	script := fmt.Sprintf("mount --make-rprivate / && mount -t proc proc %[1]s/proc && mount --bind /dev %[1]s/dev && exec chroot %[1]s /usr/bin/dotnet /opt/technitium/dns/DnsServerApp.dll %[2]s", root, inner)
	p := start(t, tool(t, "env"),
		"DNS_SERVER_ADMIN_PASSWORD=lab-only-password",
		fmt.Sprintf("DNS_SERVER_WEB_SERVICE_HTTP_PORT=%d", webPort),
		"DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES="+b.IP(host),
		"DNS_SERVER_DOMAIN=lab", "DNS_SERVER_RECURSION=Allow", "DOTNET_EnableDiagnostics=0",
		tool(t, "unshare"), "-m", "sh", "-c", script)
	tc := &Tech{Proc: p, Addr: b.Addr(host), web: fmt.Sprintf("http://%s:%d", b.IP(host), webPort)}

	deadline := time.Now().Add(60 * time.Second)
	for {
		var r struct {
			Status string `json:"status"`
			Token  string `json:"token"`
		}
		if err := getJSON(tc.web+"/api/user/login?user=admin&pass=lab-only-password", &r); err == nil && r.Token != "" {
			tc.token = r.Token
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Technitium web API on %s did not come up within 60s", tc.web)
		}
		time.Sleep(500 * time.Millisecond)
	}
	v := url.Values{}
	v.Set("dnsServerLocalEndPoints", tc.Addr)
	v.Set("forwarders", upstream)
	v.Set("forwarderProtocol", "Udp")
	v.Set("recursion", "Allow")
	v.Set("cacheMinimumRecordTtl", "0") // default 10 would stretch the lab's short TTLs
	v.Set("enableBlocking", "true")
	v.Set("blockingType", "NxDomain")
	// The lab zone is unsigned and its parents are not reachable, so a
	// validating Technitium cannot prove it insecure and says SERVFAIL.
	// Off by default; TestH1_TechnitiumValidationFailure turns it on.
	v.Set("dnssecValidation", "false")
	for k, vs := range settings {
		v[k] = vs
	}
	tc.api(t, "settings/set", v)
	waitDNS(t, tc.Addr, "x.invalid")
	return tc
}

// api calls a Technitium HTTP API method and fails the test on an error.
func (tc *Tech) api(t *testing.T, method string, v url.Values) {
	t.Helper()
	if v == nil {
		v = url.Values{}
	}
	v.Set("token", tc.token)
	var r struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := getJSON(tc.web+"/api/"+method+"?"+v.Encode(), &r); err != nil {
		t.Fatalf("technitium %s: %v", method, err)
	}
	if r.Status != "ok" {
		t.Fatalf("technitium %s: %s %s", method, r.Status, r.ErrorMessage)
	}
}

func getJSON(u string, out any) error {
	c := &http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}
