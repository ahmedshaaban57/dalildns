#!/usr/bin/env python3
"""Mutation test: put small bugs in the code, one at a time, and see whether the
tests notice. Works on copies in a temporary folder, never on this checkout.

  scripts/mutate.py PACKAGE_DIR FILE[,FILE...] COUNT [TEST_REGEX] [SEED]
  scripts/mutate.py internal/compare compare.go 40

TESTS="./internal/acceptance" in the environment runs those packages too.

A bug that no test notices is printed as SURVIVED with its line. Some survivors
are harmless (the changed code means the same), so read each one.
"""
import concurrent.futures
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SWAPS = [(r" == ", " != "), (r" != ", " == "), (r" && ", " || "), (r" \|\| ", " && "), (r" < ", " <= "), (r" <= ", " < "), (r" > ", " >= "),
         (r" >= ", " > "), (r" \+ 1\b", " - 1"), (r"\btrue\b", "false"), (r"\bfalse\b", "true"), (r"\bcontinue\b", "break"),
         (r"if !", "if "), (r"\breturn nil$", "panic(1)"), (r"\b0\b", "1"), (r"\b1\b", "2")]


def mutants(path):
    out = []
    for n, line in enumerate(path.read_text().split("\n")):
        code = line.split("//")[0]
        if not code.strip() or code.lstrip().startswith(("import", "package", "func ")):
            continue
        plain = re.sub(r'"(\\.|[^"\\])*"|`[^`]*`|\'[^\']*\'', lambda m: "\0" * len(m.group()), code)
        for a, b in SWAPS:
            out += [(path.name, n, m.start(), m.end(), b) for m in re.finditer(a, plain)]
    return out


def main(pkg, files, count, run="", seed="1"):
    todo = [m for f in files.split(",") for m in mutants(ROOT / pkg / f)]
    total = len(todo)
    random.Random(int(seed)).shuffle(todo)
    todo = todo[:int(count)]
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="dnsrel-mutate-"))
    workers = max(1, (os.cpu_count() or 2) - 1)
    trees = []
    for i in range(workers):
        t = tmp / str(i)
        shutil.copytree(ROOT, t, ignore=shutil.ignore_patterns(".git", "out", "bin", "tools", ".cache"))
        trees.append(t)

    def one(m):
        name, n, a, b, new = m
        tree = trees.pop()
        path = tree / pkg / name
        old = path.read_text()
        try:
            lines = old.split("\n")
            before = lines[n]
            lines[n] = before[:a] + new + before[b:]
            path.write_text("\n".join(lines))
            if subprocess.run(["go", "vet", "./" + pkg], cwd=tree, capture_output=True).returncode:
                return "invalid", f"{name}:{n + 1}"
            try:
                r = subprocess.run(["go", "test", "-count=1", "-failfast", "-timeout", "120s", *(["-run", run] if run else []),
                                    "./" + pkg, *os.environ.get("TESTS", "").split()],
                                   cwd=tree, capture_output=True, timeout=200)
                state = "caught" if r.returncode else "SURVIVED"
            except subprocess.TimeoutExpired:
                state = "caught"
            return state, f"{name}:{n + 1}: {before.strip()}\n          -> {lines[n].strip()}"
        finally:
            path.write_text(old)
            trees.append(tree)

    tally = {"caught": 0, "SURVIVED": 0, "invalid": 0}
    try:
        with concurrent.futures.ThreadPoolExecutor(workers) as ex:
            for state, text in ex.map(one, todo):
                tally[state] += 1
                if state == "SURVIVED":
                    print(state, text, flush=True)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print(f"{pkg} {files}: {tally['caught']} caught, {tally['SURVIVED']} survived, {tally['invalid']} did not compile, "
          f"{len(todo)} of {total} possible bugs tried")


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
