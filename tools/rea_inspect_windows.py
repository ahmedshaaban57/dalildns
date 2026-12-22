#!/usr/bin/env python3
"""REA read-only inspection of the Windows build (dist/dnsrel-windows/dnsrel.exe).

This is dnsrel's own artifact, not an upstream product: it checks what a
Windows machine will load before anyone runs it there.
  - inspect_go_binary:        Go version, GOOS/GOARCH, CGO off, module path
  - inspect_pe_imports:       which DLLs and functions Windows must provide
  - inspect_binary_hardening: ASLR / DEP / CFG declarations

Usage: tools/rea_inspect_windows.py EXE OUT_DIR
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rea_mcp import Client  # noqa: E402
from rea_analyze_lab import call  # noqa: E402


def main(exe, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    exe = os.path.abspath(exe)
    out = {"calls": []}
    c = Client()
    out["rea_server"] = c.initialize().get("serverInfo")
    try:
        gb = call(c, out_dir, "300-dnsrel-exe-go-binary", "inspect_go_binary", {"path": exe}, out["calls"])
        im = call(c, out_dir, "301-dnsrel-exe-pe-imports", "inspect_pe_imports", {"path": exe}, out["calls"])
        hd = call(c, out_dir, "302-dnsrel-exe-hardening", "inspect_binary_hardening", {"path": exe}, out["calls"])
    finally:
        c.close()
    bi = gb["normalized_result"]["build_info"]
    builds = dict(l.split("\t", 1)[1].split("=", 1) for l in bi["module_text"].splitlines() if l.startswith("build\t") and "=" in l)
    out["summary"] = {
        "sha256": gb["normalized_result"]["artifact"]["sha256"],
        "format": gb["normalized_result"]["format"], "architecture": gb["normalized_result"]["architecture"],
        "go_version": bi["go_version"],
        "GOOS": builds.get("GOOS"), "GOARCH": builds.get("GOARCH"), "CGO_ENABLED": builds.get("CGO_ENABLED"),
        "imports": im["normalized_result"], "hardening": hd["normalized_result"],
    }
    with open(os.path.join(out_dir, "windows-exe-findings.json"), "w") as f:
        json.dump(out, f, indent=1, sort_keys=True)
    print(json.dumps({k: v for k, v in out["summary"].items() if k not in ("imports", "hardening")}, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
