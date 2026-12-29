# dnsrel: DNS reliability platform, first version.
GO ?= go
BIN := bin/dnsrel
COREDNS ?= $(firstword $(wildcard tools/bin/coredns) coredns)

BLACKBOX ?= $(firstword $(wildcard tools/upstream/blackbox_exporter-0.30.0.linux-amd64/blackbox_exporter) $(HOME)/upstream/bbe/blackbox_exporter-0.30.0.linux-amd64/blackbox_exporter)
RESPDIFF ?= $(firstword $(wildcard tools/upstream/respdiff) $(HOME)/upstream/respdiff)

.PHONY: hard build test demo lab rea-verify rea-analyze lab-report serve-lab tools-compare rea-analyze-tools rea-analyze-serve cname-lab recheck-lab resolvers-lab rea-analyze-resolvers vpn-lab reasons-lab messages-test page-test

build:
	$(GO) build -o $(BIN) ./cmd/dnsrel

test:
	$(GO) test ./...

# Milestone 1: offline demo against simulated resolvers (no external DNS).
demo: build
	./$(BIN) demo -out out/demo

# Every button, tab and message of the page, in a real browser (Node with Playwright).
# Every message of the page for 25 kinds of made-up servers, with the real waits (about 45 s).
messages-test:
	REALTIME=1 $(GO) test ./internal/gui -count=1 -run 'EveryMessage|SlowRouter|RealFaults'

page-test: build
	node tests/page/page.js $(BIN) out/page

# Reference lab with real upstream resolvers (run scripts/fetch-upstream.sh first).
lab: build
	COREDNS=$(COREDNS) OUT=out/lab ./lab/run-lab.sh
	./$(BIN) compare -policy lab/lab-policy.yaml out/lab/observations.jsonl | tee out/lab/report.txt

# REA: verify the MCP connection with read-only calls.
rea-verify:
	python3 tools/rea_mcp.py list | wc -l
	python3 tools/rea_mcp.py call search_guidance '{"query":"packet capture DNS","limit":3}' > /dev/null && echo "search_guidance OK"

# REA: analyse the committed lab run (capture + upstream binaries).
rea-analyze:
	python3 tools/rea_analyze_lab.py docs/evidence/lab-run $(COREDNS) $$(command -v unbound) docs/evidence/rea

lab-report: build
	./$(BIN) compare -policy lab/lab-policy.yaml docs/evidence/lab-run/observations.jsonl docs/evidence/lab-run/snoop.jsonl > docs/evidence/lab-run/report.txt
	./$(BIN) compare -policy lab/lab-policy.yaml docs/evidence/lab-run/observations.jsonl docs/evidence/lab-run/upstream-down.jsonl > docs/evidence/lab-run/report-with-upstream-down.txt

# Live monitoring on the lab: dnsrel serve (+ blackbox_exporter side by side). Ctrl-C to stop.
serve-lab: build
	COREDNS=$(COREDNS) BLACKBOX=$(BLACKBOX) ./lab/serve-lab.sh

# Same task, three tools (dnsrel, respdiff, blackbox_exporter) under one capture.
tools-compare: build
	COREDNS=$(COREDNS) BLACKBOX=$(BLACKBOX) RESPDIFF=$(RESPDIFF) OUT=out/tools ./lab/compare-tools.sh

rea-analyze-tools:
	python3 tools/rea_analyze_tools.py docs/evidence/tools-run $(BLACKBOX) $(RESPDIFF) docs/evidence/rea-tools

rea-analyze-serve:
	python3 tools/rea_analyze_serve.py docs/evidence/serve-run docs/evidence/rea-serve

# CNAME answer-order lab (root: port 53 on loopback, tcpdump, private mount namespace). REA runs live.
cname-lab: build
	COREDNS=$(COREDNS) BLACKBOX=$(BLACKBOX) RESPDIFF=$(RESPDIFF) OUT=out/cname REA_OUT=out/rea-cname ./lab/cname-lab.sh

# The page on a laptop with a company VPN: WireGuard, split DNS, faults (root). See lab/vpn-lab.sh.
vpn-lab: build
	OUT=out/vpn ./lab/vpn-lab.sh

# Re-ask lab (root for tcpdump). REA runs live.
recheck-lab: build
	RESPDIFF=$(RESPDIFF) OUT=out/recheck REA_OUT=out/rea-recheck ./lab/recheck-lab.sh

# Resolvers lab (REA F17-F19): Pi-hole FTL, AdGuard Home, systemd-resolved, Knot Resolver, BIND.
# Needs root and scripts/fetch-upstream.sh. Writes out/resolvers.
resolvers-lab: build
	OUT=out/resolvers ./lab/resolvers-lab.sh

rea-analyze-resolvers:
	python3 tools/rea_analyze_resolvers.py docs/evidence/resolvers-run tools/upstream/adguardhome-v0.107.80/AdGuardHome \
	  tools/upstream/pihole-2026.11.0/pihole-FTL $$(command -v kresd) $$(command -v named) /lib/systemd/systemd-resolved docs/evidence/rea-resolvers

# Phase 3: hard test suite (real resolvers, dig/kdig oracle, fault proxy,
# hostile server). Needs root, CoreDNS in tools/bin, unbound, named, dnsmasq,
# pdns_recursor, dig, kdig. Log goes to out/hard/hard.log.
hard:
	mkdir -p out/hard
	$(GO) test -tags hard ./tests/hard/ -v -count=1 -timeout 30m 2>&1 | tee out/hard/hard.log

# Reasons lab (REA F25): block reasons, dead sources, IPv6 questions, DNS over TLS (root).
reasons-lab: build
	OUT=out/reasons ./lab/reasons-lab.sh
