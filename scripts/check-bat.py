#!/usr/bin/env python3
"""Static checks for the Windows .bat launchers (run by build-windows.sh).

There is no Windows in the build container, so these catch the mistakes that
break cmd.exe for a beginner: LF-only line ends, non-ASCII bytes, a launcher
run from inside the zip (dnsrel.exe missing), and %~dp0 expanded inside a
parenthesised block (a folder such as "dnsrel-windows (1)" closes the block
early).
"""
import re
import sys

bad = 0
for path in sys.argv[1:]:
    raw = open(path, "rb").read()
    errs = []
    if not raw.isascii():
        errs.append("non-ASCII bytes")
    if b"\n" in raw.replace(b"\r\n", b""):
        errs.append("line ends are not all CRLF")
    text = raw.decode("ascii", "replace")
    if "dnsrel.exe" in text and 'if not exist "%~dp0dnsrel.exe"' not in text:
        errs.append("no check for a missing dnsrel.exe")
    depth = 0
    for n, line in enumerate(text.split("\r\n"), 1):
        code = re.sub(r'"[^"]*"', '""', line) if not line.lstrip().lower().startswith("rem") else ""
        if depth > 0 and "%~dp0" in line and not re.search(r'"[^"]*%~dp0[^"]*"', line):
            errs.append(f"line {n}: unquoted %~dp0 inside ( ... )")
        depth += code.count("(") - code.count(")")
        if depth < 0:
            errs.append(f"line {n}: unbalanced )")
            depth = 0
    if depth != 0:
        errs.append("unbalanced (")
    for e in errs:
        print(f"{path}: {e}")
    bad += len(errs)
print(f"check-bat: {len(sys.argv) - 1} launcher(s), {bad} problem(s)")
sys.exit(1 if bad else 0)
