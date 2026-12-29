#!/usr/bin/env python3
"""Builds the network of lab/vpn-lab.sh, runs the scenarios through the page's
own API with the servers the page ticks by itself, and compares the colour of
each verdict, and for some its words, with the expected ones. Exit code 1 when one differs."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

LAB = pathlib.Path(__file__).resolve().parent
OUT = pathlib.Path(os.environ["OUT"]).resolve()
COPIES = 4
COPY = os.environ.get("VPN_LAB_COPY", "")  # which copy of the network; empty in the parent
DNSREL = os.environ["DNSREL"]
WIREGUARD = os.environ["WIREGUARD"]
WORK = OUT / ("work" + COPY)
PC, HOME, INET, CORP = NS = [f"vl{COPY}-{x}" for x in ("pc", "home", "inet", "corp")]
# Unique per copy: userspace WireGuard keeps one control socket per device name.
TUN = {PC: f"vpn{COPY}-pc", CORP: f"vpn{COPY}-corp"}
ETC = pathlib.Path("/etc/netns", PC)
COMPANY_DNS, SLOW_DNS, ROUTER, TAILNET_DNS = "10.20.0.53", "10.20.0.54", "192.168.1.1", "100.100.100.100"

# name: (address from 1.1.1.1, address from 8.8.8.8). The company asks 8.8.8.8.
SITES = {
    "google.com": ("142.250.1.1", "142.250.2.1"),
    "github.com": ("140.82.1.1", "140.82.1.1"),
    "facebook.com": ("157.240.1.1", "157.240.1.1"),
    "news-site.com": ("151.101.1.1", "151.101.2.1"),  # not on the built-in list
    "bank-site.com": ("45.60.1.1", "45.60.1.1"),
    "portal.acme.example": ("81.10.0.2", "81.10.0.2"),   # split: 10.20.0.80 inside
    "files.acme.example": ("81.10.0.2", "81.10.0.2"),    # split, inside without HTTPS
    "careers.acme.example": ("81.10.0.3", "81.10.0.3"),  # forgotten in the inside zone
}
INSIDE = {"intranet.acme.example": "10.20.0.80", "portal.acme.example": "10.20.0.80", "files.acme.example": "10.20.0.81"}
PUBLIC = ["google.com", "github.com", "facebook.com", "news-site.com"]
procs = {}


def sh(cmd, ns=None, check=True):
    argv = ["ip", "netns", "exec", ns] if ns else []
    return subprocess.run(argv + ["sh", "-c", cmd], check=check, capture_output=True, text=True).stdout


def short(ns):
    return ns.split("-")[1]


def start(key, ns, *argv, env=None):
    stop(key)
    log = open(WORK / (key + ".log"), "w")
    procs[key] = subprocess.Popen(["ip", "netns", "exec", ns, *map(str, argv)], stdout=log, stderr=log, env=env)


def stop(key):
    p = procs.pop(key, None)
    if p:
        p.terminate()
        p.wait()


def certificates():
    ca = f"-CA {WORK}/ca.pem -CAkey {WORK}/ca.key"
    sh(f"openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=VPN lab CA' -keyout {WORK}/ca.key -out {WORK}/ca.pem")
    for name in [*SITES, "1.1.1.1", "intranet.acme.example", "block.acme.example"]:
        kind = "IP" if name == "1.1.1.1" else "DNS"
        sh(f"openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN={name}' {ca} -addext basicConstraints=critical,CA:FALSE "
           f"-addext subjectAltName={kind}:{name} -keyout {WORK}/{name}.key -out {WORK}/{name}.pem")


def link(a, b, ip_a, ip_b):
    left, right = f"to-{short(b)}", f"to-{short(a)}"
    sh(f"ip link add {left} netns {a} type veth peer name {right} netns {b}")
    sh(f"ip addr add {ip_a} dev {left}; ip link set {left} up", a)
    sh(f"ip addr add {ip_b} dev {right}; ip link set {right} up", b)


def network():
    for ns in NS:
        sh(f"ip netns add {ns}")
        sh("ip link set lo up; sysctl -qw net.ipv4.ip_forward=1", ns)
    link(PC, HOME, "192.168.1.10/24", "192.168.1.1/24")
    link(HOME, INET, "100.70.0.2/24", "100.70.0.1/24")
    link(CORP, INET, "81.10.0.2/24", "81.10.0.1/24")
    sh("ip route add default via 192.168.1.1", PC)
    sh("ip route add default via 100.70.0.1", HOME)
    sh("ip route add default via 81.10.0.1", CORP)
    public = {a for pair in SITES.values() for a in pair if not a.startswith("81.")} | {"1.1.1.1", "8.8.8.8"}
    for a in sorted(public):
        sh(f"ip addr add {a}/32 dev lo", INET)
    sh("ip addr add 81.10.0.3/24 dev to-inet", CORP)
    sh("ip addr add 192.168.1.66/24 dev to-pc; ip addr add 192.168.1.67/24 dev to-pc", HOME)
    for a in (COMPANY_DNS, SLOW_DNS, TAILNET_DNS, "10.20.0.80", "10.20.0.81", "10.20.0.99"):
        sh(f"ip addr add {a}/32 dev lo", CORP)
    for ns, dev in ((HOME, "to-inet"), (CORP, "to-inet")):
        sh(f"nft add table ip nat; nft 'add chain ip nat post {{ type nat hook postrouting priority 100; }}'; nft add rule ip nat post oifname {dev} masquerade", ns)


def unbound(name, ip, column, doh):
    lines = ["server:", f"  interface: {ip}@53", "  access-control: 0.0.0.0/0 allow", '  module-config: "iterator"', '  username: ""', '  chroot: ""',
             f'  directory: "{WORK}"', f'  pidfile: "{WORK}/{name}.pid"', "  use-syslog: no", '  local-zone: "." static',
             '  local-data: ". 60 IN SOA a.lab. b.lab. 1 3600 600 86400 60"']
    if doh:
        lines += [f"  interface: {ip}@853", "  tls-port: 853", f"  interface: {ip}@443", "  https-port: 443", f'  tls-service-key: "{WORK}/1.1.1.1.key"', f'  tls-service-pem: "{WORK}/1.1.1.1.pem"']
    lines += [f'  local-data: "{n}. 300 IN A {pair[column]}"' for n, pair in SITES.items()]
    (WORK / f"{name}.conf").write_text("\n".join(lines) + "\nremote-control:\n  control-enable: no\n")
    start(name, INET, "unbound", "-d", "-c", WORK / f"{name}.conf")


def dnsmasq(key, ns, listen, upstream, *extra):
    argv = ["dnsmasq", "--keep-in-foreground", "--no-resolv", "--no-hosts", "--port=53", f"--listen-address={listen}", "--bind-interfaces",
            "--user=root", f"--pid-file={WORK}/{key}.pid", *extra]
    if upstream:
        argv.append(f"--server={upstream}")
    start(key, ns, *argv)


def company_dns(*extra):
    inside = [f"--host-record={n},{a}" for n, a in INSIDE.items()]
    dnsmasq("company", CORP, COMPANY_DNS, "8.8.8.8", "--local=/acme.example/", *inside, *extra)


def services():
    unbound("cloudflare", "1.1.1.1", 0, True)
    unbound("google", "8.8.8.8", 1, False)
    dnsmasq("router", HOME, ROUTER, "1.1.1.1")
    pairs = sorted({f"{a}={n}" for n, p in SITES.items() for a in p if not a.startswith("81.")})
    start("sites", INET, "python3", "-I", LAB / "helpers.py", "sites", WORK, *pairs)
    start("company-sites", CORP, "python3", "-I", LAB / "helpers.py", "sites", WORK, "81.10.0.2=portal.acme.example",
          "81.10.0.3=careers.acme.example", "10.20.0.80=portal.acme.example", "10.20.0.99=block.acme.example")
    start("fake-site", HOME, "python3", "-I", LAB / "helpers.py", "sites", WORK, "192.168.1.66=block.acme.example")
    start("tailnet", CORP, "python3", "-I", LAB / "helpers.py", "own", TAILNET_DNS, "laptop.tailnet.example=100.90.1.2")
    start("slow", CORP, "python3", "-I", LAB / "helpers.py", "relay", SLOW_DNS, COMPANY_DNS, "0.9")


def wireguard():
    """The two ends of the VPN. The kernel module is used when there is one."""
    keys = {}
    for ns in (PC, CORP):
        if subprocess.run(["ip", "-n", ns, "link", "add", "wg0", "type", "wireguard"], capture_output=True).returncode:
            env = {**os.environ, "WG_PROCESS_FOREGROUND": "1"}
            start("wg-" + ns, ns, WIREGUARD, TUN[ns], env=env)
            for _ in range(50):
                if subprocess.run(["ip", "-n", ns, "link", "show", TUN[ns]], capture_output=True).returncode == 0:
                    break
                time.sleep(0.1)
        else:
            sh(f"ip link set wg0 name {TUN[ns]}", ns)
        key = WORK / (ns + ".wgkey")
        sh(f"umask 077; wg genkey > {key}")
        keys[ns] = (key, sh(f"wg pubkey < {key}").strip())
    sh(f"wg set {TUN[CORP]} listen-port 51820 private-key {keys[CORP][0]} peer {keys[PC][1]} allowed-ips 10.8.0.2/32; "
       f"ip addr add 10.8.0.1/24 dev {TUN[CORP]}; ip link set {TUN[CORP]} up", CORP)
    sh(f"wg set {TUN[PC]} private-key {keys[PC][0]} peer {keys[CORP][1]} endpoint 81.10.0.2:51820 allowed-ips 0.0.0.0/0", PC)
    sh(f"ip addr add 10.8.0.2/24 dev {TUN[PC]}", PC)


def resolv(*servers):
    # Written in place: the running programs see this very file.
    with open(ETC / "resolv.conf", "w") as f:
        f.writelines(f"nameserver {s}\n" for s in servers)


def hosts(*lines):
    """The laptop's own hosts file."""
    with open(ETC / "hosts", "w") as f:
        f.writelines(line + "\n" for line in ("127.0.0.1 localhost", *lines))


def vpn(full=False, dns=(COMPANY_DNS, ROUTER)):
    sh(f"ip link set {TUN[PC]} up; ip route add 10.20.0.0/16 dev {TUN[PC]}", PC)
    if full:  # the routes OpenVPN's "redirect-gateway def1" and many clients set
        sh(f"ip route add 81.10.0.2 via 192.168.1.1; ip route add 0.0.0.0/1 dev {TUN[PC]}; ip route add 128.0.0.0/1 dev {TUN[PC]}", PC)
    resolv(*dns)
    sh("ping -c1 -w20 10.20.0.53", PC)


def rules(ns, chain, *lines):
    sh(f"nft add table ip lab; nft 'add chain ip lab c {{ {chain} }}'", ns)
    for line in lines:
        sh(f"nft add rule ip lab c {line}", ns)


def reset():
    for ns in NS:
        sh("nft delete table ip lab", ns, check=False)
    sh(f"ip link set {TUN[PC]} down; ip route del 81.10.0.2", PC, check=False)
    resolv(ROUTER)
    hosts()
    company_dns()
    dnsmasq("router", HOME, ROUTER, "1.1.1.1")


def firewall():
    """The company lets only its own DNS server ask the outside."""
    rules(CORP, "type filter hook forward priority 0;", "udp dport 53 drop", "tcp dport 53 drop", "ip daddr 1.1.1.1 drop")


def redirect(where=CORP, dev=TUN[CORP], to=COMPANY_DNS):
    """Every DNS question goes to one server, whichever address was asked."""
    rules(where, "type nat hook prerouting priority -100;", f"iifname {dev} udp dport 53 dnat to {to}")


# --- scenarios: (what happens, names, expected colour, set up, during the check)
def full_strict():
    vpn(full=True, dns=(COMPANY_DNS,))
    firewall()
    rules(PC, "type filter hook output priority 0;", "ip daddr 192.168.1.0/24 drop")


def leftover():
    resolv(COMPANY_DNS)


def evil_router(address="192.168.1.66"):
    """192.168.1.66 answers with another site's certificate, 192.168.1.67 not at all."""
    dnsmasq("router", HOME, ROUTER, "1.1.1.1", f"--address=/bank-site.com/{address}")


def ipv6(address):
    """The router gives a bank the right IPv4 address and this IPv6 address."""
    dnsmasq("router", HOME, ROUTER, "1.1.1.1", f"--host-record=bank-site.com,45.60.1.1,{address}")


def slow_missing(delay="3"):
    """A home router that needs seconds to say "not found"; the rest is fast."""
    stop("router")
    start("router", HOME, "python3", "-I", LAB / "helpers.py", "late", ROUTER, "1.1.1.1", delay)


def tailnet():
    """A VPN such as Tailscale that leaves this computer's own DNS alone."""
    vpn(dns=(ROUTER,))
    sh(f"ip route add {TAILNET_DNS} dev {TUN[PC]}", PC)


def silent_router():
    """The router forwards everything but never answers a DNS question."""
    rules(HOME, "type filter hook input priority 0;", "udp dport 53 drop", "tcp dport 53 drop")


def provider_dns():
    """No VPN; the computer uses its provider's DNS server, not the router."""
    resolv("8.8.8.8")


def evil_internet():
    evil_router()
    redirect(HOME, "to-pc", ROUTER)


def dead_company_dns():
    vpn()
    stop("company")


TYPO = ["gogle-typo-12345.com"]
ACME = ["intranet.acme.example", "portal.acme.example"]
TAILSCALE = [{"label": "Tailscale", "addr": TAILNET_DNS, "kind": "custom"}]
OVER_TLS = [{"label": "Over TLS", "addr": "tls://1.1.1.1", "kind": "custom"}]
ADDED = {"tailnet": TAILSCALE, "tailnet-public": TAILSCALE, "tailnet-slow-router": TAILSCALE,
         "slow-tailnet-only": TAILSCALE, "silent-tailnet-only": TAILSCALE,
         "tls": OVER_TLS, "tls-changed": OVER_TLS}  # servers typed in by hand
SCENARIOS = {
    "home-slow-missing": ("No VPN: the router needs 3 s to say \"not found\"", PUBLIC, "green", slow_missing),
    "vpn-slow-missing": ("The same with the VPN on, company names too", PUBLIC + ACME, "green", lambda: (slow_missing(), vpn())),
    "tailnet": ("Tailscale-like VPN server added by hand, one of its names", ["laptop.tailnet.example"], "green", tailnet),
    "tailnet-public": ("The same, everyday sites too", PUBLIC + ["laptop.tailnet.example"], "green", tailnet),
    "tailnet-slow-router": ("The same, and the router is slow with \"not found\"", PUBLIC + ["laptop.tailnet.example"], "green", lambda: (tailnet(), slow_missing())),
    "slow-tailnet-only": ("The same, only the Tailscale-like name", ["laptop.tailnet.example"], "green", lambda: (tailnet(), provider_dns(), slow_missing())),
    "slow-company-only": ("VPN on, slow router, only a company name", ACME[:1], "green", lambda: (slow_missing(), vpn())),
    "slow-mixed": ("No VPN, slow router, real sites and a mistyped name", PUBLIC + TYPO, "yellow", slow_missing),
    "slow-mixed-vpn": ("The same with the VPN on, company names too", PUBLIC + ACME + TYPO, "yellow", lambda: (slow_missing(), vpn())),
    "slow-typo": ("No VPN, slow router, only a mistyped name", TYPO, "yellow", lambda: (provider_dns(), slow_missing())),
    "silent-public": ("No VPN: the router never answers, everyday sites", PUBLIC, "yellow", lambda: (provider_dns(), silent_router())),
    "silent-typo": ("The same, only a mistyped name", TYPO, "yellow", lambda: (provider_dns(), silent_router())),
    "silent-tailnet-only": ("The same, only a Tailscale-like name", ["laptop.tailnet.example"], "yellow", lambda: (tailnet(), provider_dns(), silent_router())),
    "off-public": ("VPN off, everyday sites", PUBLIC, "green", lambda: None),
    "off-company": ("VPN off, company names", ACME, "yellow", lambda: None),
    "split-public": ("Split tunnel, everyday sites", PUBLIC, "green", vpn),
    "split-internal": ("Split tunnel, a name that exists only inside", ACME[:1], "green", vpn),
    "split-portal": ("Split tunnel, split DNS: private address inside, public outside", ACME[1:], "green", vpn),
    "split-mixed": ("Split tunnel, everyday sites and company names together", PUBLIC + ACME, "green", vpn),
    "split-nohttps": ("Split tunnel, split DNS, the inside server has no HTTPS", ["files.acme.example"], "yellow", vpn),
    "split-forgotten": ("Company DNS lacks a name that exists outside", ["careers.acme.example"], "yellow", vpn),
    "full-public": ("Full tunnel, everyday sites", PUBLIC, "green", lambda: vpn(full=True)),
    "full-mixed": ("Full tunnel, everyday sites and company names", PUBLIC + ACME, "green", lambda: vpn(full=True)),
    "full-blocked": ("Full tunnel, company blocks outside DNS and DoH", PUBLIC + ACME, "yellow", lambda: (vpn(full=True), firewall())),
    "full-strict": ("The same, and the home network is cut off too", PUBLIC + ACME, "yellow", full_strict),
    "full-redirect-nohttps": ("The same, inside server without HTTPS", ["files.acme.example"], "yellow", lambda: (vpn(full=True), redirect())),
    "full-redirect": ("Full tunnel, company answers all DNS itself", PUBLIC + ACME, "green", lambda: (vpn(full=True), redirect())),
    "filter-zero": ("Company blocks facebook.com with 0.0.0.0", PUBLIC, "yellow", lambda: (vpn(), company_dns("--address=/facebook.com/0.0.0.0"))),
    "filter-page": ("Company sends facebook.com to its own block page", PUBLIC, "red", lambda: (vpn(), company_dns("--address=/facebook.com/10.20.0.99"))),
    "dropped": ("VPN drops during the check", PUBLIC + ACME, "yellow", vpn, lambda: sh(f"ip link set {TUN[PC]} down", PC)),
    "leftover": ("VPN closed, but the computer still uses the company DNS", PUBLIC, "yellow", leftover),
    "dead": ("VPN on, company DNS is down", PUBLIC + ACME, "yellow", dead_company_dns),
    "slow": ("Company DNS needs 0.9 s", PUBLIC, "yellow", lambda: vpn(dns=(SLOW_DNS, ROUTER))),
    "evil-router": ("No VPN: router sends a bank to a private address", ["bank-site.com"], "red", evil_router),
    "evil-silent": ("No VPN: the same, but nothing answers at that address", ["bank-site.com"], "yellow", lambda: evil_router("192.168.1.67")),
    "evil-router-vpn": ("The same with the VPN on", ["bank-site.com"], "red", lambda: (evil_router(), vpn())),
    "evil-company": ("Company DNS sends a bank to a private address", ["bank-site.com"], "red", lambda: (vpn(), company_dns("--address=/bank-site.com/10.20.0.99"))),
    "changed": ("No VPN: all DNS is changed on the way", ["bank-site.com", "github.com"], "red", evil_internet),
    "tls": ("No VPN, a DNS over TLS server added by hand", PUBLIC, "green", lambda: None),
    "tls-changed": ("The same, and all plain DNS is changed on the way", ["bank-site.com", "github.com"], "red", evil_internet),
    "hosts-fake": ("The hosts file sends a bank to another site", ["bank-site.com"], "red", lambda: hosts("192.168.1.66 bank-site.com")),
    "hosts-silent": ("The hosts file sends a bank where nothing answers", ["bank-site.com"], "yellow", lambda: hosts("192.168.1.67 bank-site.com")),
    "hosts-same": ("The hosts file has the real address", PUBLIC, "green", lambda: hosts("140.82.1.1 github.com")),
    "hosts-copy": ("The hosts file has another real address of the site", ["news-site.com"], "green", lambda: hosts("151.101.2.1 news-site.com")),
    "hosts-block": ("The hosts file blocks a site", PUBLIC, "yellow", lambda: hosts("0.0.0.0 facebook.com")),
    "ipv6-unproven": ("The router adds an IPv6 address that this computer cannot reach", ["bank-site.com"], "green", lambda: ipv6("2001:470:1::67")),
}

# Where the colour alone does not tell right from wrong: what the verdict must say, and must not.
SILENT, SLOW = "did not answer at all", "is slow with names that don't exist"
NOT_FOUND = "No server found an address for gogle-typo-12345.com"
WORDS = {
    "slow-tailnet-only": (SLOW, SILENT), "slow-company-only": (SLOW, SILENT), "slow-mixed": (NOT_FOUND, "did not answer"), "slow-mixed-vpn": (NOT_FOUND, "did not answer"),
    "slow-typo": (SLOW, SILENT),
    "silent-public": (SILENT, SLOW), "silent-typo": (SILENT, SLOW), "silent-tailnet-only": (SILENT, SLOW),
    "tls-changed": ("changed on the way", None), "hosts-fake": ("hosts file", "changed on the way"), "hosts-silent": ("hosts file", "not the real"),
    "hosts-same": ("fixed address for github.com", None), "hosts-copy": ("fixed address for news-site.com", None),
    "hosts-block": ("blocks facebook.com", None),
}


def as_expected(r):
    v = r["verdict"]
    said = " ".join(x["text"] for x in v["problems"] + (v.get("notes") or []))
    must, must_not = WORDS.get(r["scenario"], ("", None))
    return v["color"] == r["expected"] and must in said and (must_not is None or must_not not in said)


ASK = r"""
import json, re, sys, time, urllib.request
base = "http://127.0.0.1:9553"
def get(p): return json.load(urllib.request.urlopen(base + p))
page = urllib.request.urlopen(base + "/").read().decode()
token = re.search(r'[0-9a-f]{32}', page).group()
setup = get("/api/setup")
on = [s for s in setup["servers"] if s["id"] in setup["default"]]
body = {"names": json.loads(sys.argv[1]), "servers": [{k: s[k] for k in ("label", "addr", "kind")} for s in on] + json.loads(sys.argv[2]), "rounds": 2}
r = urllib.request.Request(base + "/api/check", json.dumps(body).encode(), {"X-Dnsrel-Token": token, "Content-Type": "application/json"})
job, t0 = json.load(urllib.request.urlopen(r))["job"], time.time()
print("started", flush=True)
while (j := get("/api/job/" + job))["state"] == "running": time.sleep(.2)
print(json.dumps({"seconds": round(time.time() - t0, 1), "servers": [s["label"] for s in on], "job": j}))
"""


def run(key):
    title, names, want, setup, *during = SCENARIOS[key]
    reset()
    setup()
    time.sleep(0.5)
    env = {"PATH": os.environ["PATH"], "SSL_CERT_FILE": str(WORK / "ca.pem"), "HOME": "/root"}
    if os.environ.get("CAPTURE"):  # what the company sees: inside the VPN and on its internet line
        for name, dev in (("vpn", TUN[CORP]), ("line", "to-inet")):
            start("tcpdump-" + name, CORP, "tcpdump", "-i", dev, "-U", "-n", "-Z", "root", "-w", OUT / f"{key}-{name}.pcap", "udp")
    start("gui", PC, DNSREL, "gui", "-open=false", env=env)
    time.sleep(0.5)
    if os.environ.get("PAGE"):  # another program that uses the page on this network, for example to take pictures
        subprocess.run(["ip", "netns", "exec", PC, "sh", "-c", os.environ["PAGE"]], check=True)
    p = subprocess.Popen(["ip", "netns", "exec", PC, "python3", "-I", "-c", ASK, json.dumps(names), json.dumps(ADDED.get(key, []))], stdout=subprocess.PIPE, text=True, env=env)
    p.stdout.readline()
    if during:
        time.sleep(2.5)  # between the two rounds, which are 5 s apart
        during[0]()
    r = json.loads(p.communicate()[0])
    for name in ("gui", "tcpdump-vpn", "tcpdump-line"):
        stop(name)
    job = r.pop("job")
    (OUT / f"{key}.json").write_text(json.dumps(job, indent=1, ensure_ascii=False))
    return {"scenario": key, "title": title, "names": names, "expected": want, **r, "verdict": job["verdict"],
            "rows": {f"{x['name']} @ {x['server']}": x["result"] for x in job["rows"]}}


def cleanup():
    for key in list(procs):
        stop(key)
    for ns in NS:
        subprocess.run(["ip", "netns", "del", ns], capture_output=True)
    shutil.rmtree(ETC, ignore_errors=True)


def one_copy(keys):
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    cleanup()  # what a stopped run left behind
    ETC.mkdir(parents=True)
    try:
        resolv(ROUTER)
        hosts()
        certificates()
        network()
        services()
        wireguard()
        return [run(key) for key in keys]
    finally:
        cleanup()


def main():
    keys = sys.argv[1:] or list(SCENARIOS)
    if COPY:
        (OUT / f"part{COPY}.json").write_text(json.dumps(one_copy(keys)))
        return 0
    parts = {str(i + 1): keys[i::COPIES] for i in range(COPIES) if keys[i::COPIES]}
    running = [subprocess.Popen([sys.executable, "-I", __file__, *ks], env={**os.environ, "VPN_LAB_COPY": c}) for c, ks in parts.items()]
    if any([p.wait() for p in running]):
        return 1
    results = [r for c in parts for r in json.loads((OUT / f"part{c}.json").read_text())]
    results.sort(key=lambda r: keys.index(r["scenario"]))
    (OUT / "results.json").write_text(json.dumps(results, indent=1, ensure_ascii=False))
    for r in results:
        v = r["verdict"]
        print(f"{'ok  ' if as_expected(r) else 'DIFF'} {r['scenario']} ({r['title']}): {v['color']}, expected {r['expected']}, {r['seconds']} s")
        print(f"     {v['headline']}\n     {v['headline_ar']}")
        for x in v["problems"] + (v.get("notes") or []):
            print(f"       {x['severity']}: {x['text']}\n          {x['advice']}\n          {x['text_ar']}\n          {x['advice_ar']}")
    return any(not as_expected(r) for r in results)


sys.exit(main())
