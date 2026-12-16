#!/usr/bin/env python3
"""End-to-end self-test: run pqproof against every example and compare.

Builds the reference, legacy and example images, runs checks/pqproof.py
on each example and compares every check status and the exit code with
tests/expected.json. Any difference fails the run. Every directory under
examples/ must have an entry, so a new example cannot be added untested.
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "checks" / "pqproof.py"
REF = "pqproof/reference:openssl-3.5"
LEGACY = "pqproof/legacy:openssl-3.0"


def build(tag, context):
    subprocess.run(["docker", "build", "--quiet", "--tag", tag, str(context)],
                   check=True, stdout=subprocess.DEVNULL)


def main():
    expected = {k: v for k, v in json.loads((ROOT / "tests" / "expected.json").read_text()).items()
                if not k.startswith("_")}
    examples = sorted(p.name for p in (ROOT / "examples").iterdir() if p.is_dir())
    missing = set(examples) ^ set(expected)
    if missing:
        print(f"examples and tests/expected.json disagree on: {sorted(missing)}")
        return 1

    started = time.monotonic()
    build(REF, ROOT / "reference" / "openssl-3.5")
    build(LEGACY, ROOT / "reference" / "legacy")
    for name in examples:
        build(f"pqproof-example/{name}", ROOT / "examples" / name)
    print(f"images built in {time.monotonic() - started:.0f}s")

    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for name in examples:
            out = Path(tmp) / f"{name}.json"
            proc = subprocess.run(
                [sys.executable, str(RUNNER), "--no-build",
                 "--config", str(ROOT / "examples" / name / "pqproof.yml"),
                 "--ref-image", REF, "--legacy-image", LEGACY,
                 "--app-image", f"pqproof-example/{name}", "--json-out", str(out)],
                capture_output=True, text=True)
            result = json.loads(out.read_text())
            got = {c["id"]: c["status"] for c in result["checks"]}
            want = expected[name]
            ok = proc.returncode == want["exit"] and got == want["checks"]
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}: exit={proc.returncode} {got}")
            if not ok:
                print(f"     expected exit={want['exit']} {want['checks']}")
                print(result.get("error", ""))
    print(f"total {time.monotonic() - started:.0f}s, {failures} mismatch(es)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
