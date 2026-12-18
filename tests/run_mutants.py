#!/usr/bin/env python3
"""Mutation corpus: does pqassay catch every TLS misconfiguration?

Builds one image per mutant in tests/mutants/<corpus>/mutants.json and runs
the TLS checks on it. The server corpus is the server of
examples/good-migration with one key exchange setting changed; the client
corpus is the client of examples/client-good-migration, changed the same way.
Each result is compared with what the mutant is expected to break.
The expectations come from how the real clients behave, written down per
mutant, not from pqassay's own output.

Prints a confusion matrix:
  caught       expected to fail, failed
  missed       expected to fail, passed      (a false negative)
  false alarm  expected to pass, failed      (a false positive)
  passed       expected to pass, passed
and fails if anything was missed or falsely alarmed, or if a check named in
must_fail, must_warn or must_not_warn disagrees.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MUTANTS_ROOT = ROOT / "tests" / "mutants"
CORPORA = ("server", "client")
sys.path.insert(0, str(ROOT / "checks"))
import pqassay  # noqa: E402

REF = "pqassay/reference:openssl-3.5"
LEGACY = "pqassay/legacy:openssl-3.0"
JOBS = int(os.environ.get("PQASSAY_TEST_JOBS", "4"))
SETTINGS = {"groups": "TLS_GROUPS", "server_preference": "SERVER_PREFERENCE",
            "min_proto": "MIN_PROTO", "max_proto": "MAX_PROTO",
            "always_exit_zero": "ALWAYS_EXIT_ZERO"}


def say(message: str) -> None:
    print(message, flush=True)


def load_mutants(mutants_dir: Path) -> list[dict]:
    mutants = json.loads((mutants_dir / "mutants.json").read_text())["mutants"]
    names = [m["name"] for m in mutants]
    if len(names) != len(set(names)):
        raise SystemExit("mutant names must be unique")
    for m in mutants:
        unknown = set(m) - set(SETTINGS) - {"name", "breaks", "expect", "must_fail",
                                            "must_warn", "must_not_warn"}
        if unknown or m.get("expect") not in ("pass", "fail") or not m.get("breaks"):
            raise SystemExit(f"invalid mutant {m.get('name')}: {sorted(unknown)}")
        if m["expect"] == "fail" and not m.get("must_fail"):
            raise SystemExit(f"mutant {m['name']} expects fail but names no must_fail check")
    return mutants


def judge(mutant: dict, statuses: dict[str, str], allow_missing: bool) -> tuple[str, list[str]]:
    """The confusion-matrix cell and any disagreements with must_* lists."""
    failed = any(s == "fail" for s in statuses.values())
    if mutant["expect"] == "fail":
        cell = "caught" if failed else "missed"
    else:
        cell = "false alarm" if failed else "passed"
    problems = []
    for key, wanted in (("must_fail", "fail"), ("must_warn", "warn")):
        for cid in mutant.get(key, []):
            if cid not in statuses:
                if not allow_missing:
                    problems.append(f"{cid} was not run")
            elif statuses[cid] != wanted:
                problems.append(f"{cid} is {statuses[cid]}, expected {wanted}")
    for cid in mutant.get("must_not_warn", []):
        if statuses.get(cid) == "warn":
            problems.append(f"{cid} warned")
    return cell, problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--corpus", choices=CORPORA, default="server",
                    help="which role's corpus to run (default: server)")
    ap.add_argument("--only", nargs="*", help="run only these mutants")
    ap.add_argument("--runner", default=str(ROOT / "checks" / "pqassay.py"),
                    help=argparse.SUPPRESS)  # local experiments with a patched runner
    ap.add_argument("--allow-missing-checks", action="store_true",
                    help="do not require every must_* check to have run (partial peer sets)")
    ap.add_argument("--markdown-out", type=Path, help="write the confusion matrix here")
    args = ap.parse_args(argv)

    mutants_dir = MUTANTS_ROOT / args.corpus
    mutants = load_mutants(mutants_dir)
    if args.only:
        mutants = [m for m in mutants if m["name"] in args.only]
    started = time.monotonic()
    cfg = pqassay.load_config(mutants_dir / "pqassay.yml")
    for name in pqassay.required_reference_images(cfg):
        tag = {"reference": REF, "legacy": LEGACY}.get(name) or pqassay.peer_image_tag(name)
        pqassay.ensure_reference_image(name, tag, allow_pull=True)

    def image(m):
        return f"pqassay-mutant/{args.corpus}-{m['name']}"

    def build(m):
        build_args = {SETTINGS[k]: str(v) for k, v in m.items() if k in SETTINGS}
        pqassay.build_image(image(m), mutants_dir, build_args=build_args)

    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(build, mutants))
    say(f"{len(mutants)} mutants built in {time.monotonic() - started:.0f}s")

    with tempfile.TemporaryDirectory() as tmp:
        def run(m):
            out = Path(tmp) / f"{m['name']}.json"
            subprocess.run([sys.executable, args.runner, "--no-build",
                            "--config", str(mutants_dir / "pqassay.yml"),
                            "--ref-image", REF, "--legacy-image", LEGACY,
                            "--app-image", image(m),
                            "--json-out", str(out)], capture_output=True, text=True)
            result = json.loads(out.read_text())
            if result["overall"] == "error":
                # The whole error: a cut one hid which control failed and why.
                return m, "error", [result.get("error", "")], {}
            statuses = {c["id"]: c["status"] for c in result["checks"]}
            cell, problems = judge(m, statuses, args.allow_missing_checks)
            return m, cell, problems, statuses

        with ThreadPoolExecutor(max_workers=JOBS) as pool:
            rows = list(pool.map(run, mutants))

    counts: dict[str, int] = {}
    lines = ["| Mutant | Breaks | Expected | Result | Failing checks |",
             "| --- | --- | --- | --- | --- |"]
    bad = 0
    for m, cell, problems, statuses in rows:
        counts[cell] = counts.get(cell, 0) + 1
        failing = ", ".join(sorted(c.removeprefix(args.corpus + ".") for c, s in statuses.items()
                                   if s == "fail")) or "none"
        lines.append(f"| `{m['name']}` | {m['breaks']} | {m['expect']} | {cell} | {failing} |")
        if cell in ("missed", "false alarm", "error") or problems:
            bad += 1
            say(f"PROBLEM {m['name']}: {cell}; " + "; ".join(problems))
        else:
            say(f"ok      {m['name']}: {cell}")
    summary = ", ".join(f"{counts.get(k, 0)} {k}"
                        for k in ("caught", "missed", "false alarm", "passed", "error"))
    say(f"{len(rows)} mutants: {summary}; {time.monotonic() - started:.0f}s")
    if args.markdown_out:
        args.markdown_out.write_text(f"## Mutation corpus ({args.corpus})\n\n" + summary + "\n\n"
                                     + "\n".join(lines) + "\n", encoding="utf-8")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
