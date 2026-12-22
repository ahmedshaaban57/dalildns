# Laptop check (real router, real VPN)

This part needs a real laptop, a real router and a real VPN, so it cannot run in
a container. About 20 minutes. Everything runs from one terminal. Last done on
Windows on 21 Dec 2026 for v0.9.0-rc1.

## Before you start

1. Get the binary: `dnsrel.exe` (Windows zip from `scripts/build-windows.sh`) or
   `bin/dnsrel` (Linux/macOS: `go build -o bin/dnsrel ./cmd/dnsrel`).
2. Write down: the router's address (usually `192.168.1.1` or `192.168.0.1`;
   on Windows `ipconfig`, look for "Default Gateway"), and the VPN's DNS server
   if you know it (the VPN client's status page often shows it).
3. Make a folder `out` for the results.

## A. VPN off

```
dnsrel probe -vantage laptop-novpn -resolver system -nx-probe -nx-zone com -count 3 -interval 5s -out out/novpn.jsonl example.com www.wikipedia.org <an internal name if you have one>
dnsrel check -format text -out out/novpn-check.jsonl -vantage router=<ROUTER_IP>:53 -vantage cloudflare=1.1.1.1:53 -vantage google=8.8.8.8:53 -count 3 -interval 5s example.com www.wikipedia.org > out/novpn-report.txt
dnsrel gateway
```

(`dnsrel gateway` is the router check: it finds the default gateway and tests
whether it answers DNS. If your build does not have it, skip that line and say so.)

Note down: does the router answer? Does the report show MISSING_NAME_NO_ANSWER or
NXDOMAIN_REWRITING for the router? Any EDNS_DROPPED line?

## B. VPN on

Connect the VPN, wait until it says connected, then repeat with new file names:

```
dnsrel probe -vantage laptop-vpn -resolver system -nx-probe -nx-zone com -count 3 -interval 5s -out out/vpn.jsonl example.com www.wikipedia.org <the same internal name>
dnsrel check -format text -out out/vpn-check.jsonl -vantage router=<ROUTER_IP>:53 -vantage vpndns=<VPN_DNS_IP>:53 -vantage cloudflare=1.1.1.1:53 -count 3 -interval 5s example.com www.wikipedia.org <internal name> > out/vpn-report.txt
dnsrel compare -format text out/novpn.jsonl out/vpn.jsonl > out/novpn-vs-vpn.txt
```

Switching the VPN takes longer than the 60 seconds within which answers are
normally paired. `compare` therefore lines up the two runs by itself, and the
report says how far apart they were. If it says NOTHING WAS COMPARED, the runs
used the same `-vantage` name or asked different names.

The last line compares the same names with and without the VPN: a name that
changes address, or becomes NXDOMAIN, only with the VPN on is the split-horizon
case this tool is for.

## What to send back

- The whole `out` folder (zip it). It contains no passwords, but it does contain
  the names you asked about and your resolver addresses: remove names you do not
  want to share before sending.
- Answers to these, in two lines each:
  1. Which Windows/macOS/Linux version, and which VPN product?
  2. Did anything look wrong or confusing in the reports (a class that does not
     match what you know is happening)?
- If a command fails, copy the error text exactly.
