#!/usr/bin/env python3
"""Field study: run pqlitmus on key exchange settings found in public configs.

Reads a data file from tools/field-study/ (aggregated settings, no
repository names), builds one image per distinct setting from the
mutation-corpus server (tests/mutants/server: the server of
examples/good-migration, OpenSSL 3.5, with the group list, server
preference and protocol versions as build arguments; nginx's
ssl_ecdh_curve and ssl_prefer_server_ciphers set exactly these), runs
the TLS server checks on each and writes a Markdown summary and the
per-setting results as JSON.

The verdicts are pqlitmus's own; this measures what pqlitmus reports on
real-world settings, so the summary says which peers were in the run.

Usage: python3 tools/field_study.py tools/field-study/nginx-ssl-ecdh-curve.json \
           [--markdown-out FILE] [--json-out FILE] [--runner checks/pqlitmus.py]
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_DIR = ROOT / "tests" / "mutants" / "server"
sys.path.insert(0, str(ROOT / "checks"))
import pqlitmus  # noqa: E402

REF = "pqlitmus/reference:openssl-3.5"
LEGACY = "pqlitmus/legacy:openssl-3.0"
JOBS = int(os.environ.get("PQLITMUS_TEST_JOBS", "4"))
PROTOCOLS = {"tls1.3-only": ("TLS1_3_VERSION", "0"), "tls1.2+": ("TLS1_2_VERSION", "0"),
             "no-tls1.3": ("TLS1_2_VERSION", "TLS1_2_VERSION")}

# Findings, in report order: (key, label, test on the statuses by check id).
FINDINGS = [
    ("no-fallback", "a client without post-quantum support cannot connect (OpenSSL 3.0)",
     lambda s: s.get("server.fallback") == "fail"),
    ("no-hybrid", "a hybrid-capable client does not get X25519MLKEM768",
     lambda s: s.get("server.interop") == "fail" or s.get("server.downgrade") == "fail"),
    ("keyshare", "a client that sends an X25519 key share first is not moved to the "
                 "hybrid group (keyshare-preference)",
     lambda s: s.get("server.keyshare-preference") in ("warn", "fail")),
    ("nist-only", "a client with only NIST curves (P-256, P-384) cannot connect",
     lambda s: s.get("server.peer.go-nist-only") == "fail"),
    ("peer-failure", "at least one peer of the matrix fails",
     lambda s: any(v == "fail" for k, v in s.items() if ".peer." in k)),
]


def say(message: str) -> None:
    print(message, flush=True)


def build_args(cfg: dict) -> dict[str, str]:
    min_proto, max_proto = PROTOCOLS[cfg["protocols"]]
    return {"TLS_GROUPS": cfg["groups"], "SERVER_PREFERENCE": "1" if cfg["prefer_server"] else "0",
            "MIN_PROTO": min_proto, "MAX_PROTO": max_proto}


def classify(result: dict) -> tuple[str, dict[str, str], list[str]]:
    """(verdict, statuses, finding keys) for one pqlitmus result."""
    if result["overall"] == "error":
        return "error", {}, []
    statuses = {c["id"]: c["status"] for c in result["checks"]}
    return result["overall"], statuses, [key for key, _, test in FINDINGS if test(statuses)]


def summarize(data: dict, rows: list[dict], peers: list[str], seconds: float) -> str:
    total = sum(r["count"] for r in rows)
    weighted = Counter()
    for r in rows:
        weighted[r["verdict"]] += r["count"]
        for key in r["findings"]:
            weighted[key] += r["count"]

    def share(n: int) -> str:
        return f"{n} ({100 * n / total:.0f}%)" if total else "0"

    out = [f"## Field study: {data['source']}", "",
           f"{total} configurations ({len(rows)} distinct settings) collected "
           f"{data['collected']} from public repositories; peers in this run: "
           f"{', '.join(peers)}. Run time {seconds:.0f}s.", "",
           "| Result | Configurations |", "| --- | --- |",
           f"| pass | {share(weighted['pass'])} |",
           f"| fail | {share(weighted['fail'])} |",
           f"| error: OpenSSL 3.5 rejects the setting (oqs-provider names, `auto`) | "
           f"{share(weighted['error'])} |", "",
           "| Finding | Configurations |", "| --- | --- |"]
    out += [f"| {label} | {share(weighted[key])} |" for key, label, _ in FINDINGS]
    out += ["", "| Count | ssl_ecdh_curve | Server preference | Protocols | Result | "
            "Failing checks | Warnings |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for r in sorted(rows, key=lambda r: -r["count"]):
        fails = ", ".join(sorted(k for k, v in r["statuses"].items() if v == "fail")) or "-"
        warns = ", ".join(sorted(k for k, v in r["statuses"].items() if v == "warn")) or "-"
        out.append(f"| {r['count']} | `{r['groups']}` | {'on' if r['prefer_server'] else 'off'} "
                   f"| {r['protocols']} | {r['verdict']} | {fails} | {warns} |")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("data", type=Path)
    ap.add_argument("--markdown-out", type=Path)
    ap.add_argument("--json-out", type=Path)
    ap.add_argument("--runner", default=str(ROOT / "checks" / "pqlitmus.py"),
                    help=argparse.SUPPRESS)  # local runs with a restricted peer set
    args = ap.parse_args(argv)

    data = json.loads(args.data.read_text(encoding="utf-8"))
    configs = data["configs"]
    started = time.monotonic()
    cfg = pqlitmus.load_config(SERVER_DIR / "pqlitmus.yml")
    for name in pqlitmus.required_reference_images(cfg):
        tag = {"reference": REF, "legacy": LEGACY}.get(name) or pqlitmus.peer_image_tag(name)
        pqlitmus.ensure_reference_image(name, tag, allow_pull=True)

    def image(i: int) -> str:
        return f"pqlitmus-field/setting-{i}"

    def build(item):
        i, c = item
        pqlitmus.build_image(image(i), SERVER_DIR, build_args=build_args(c))

    with ThreadPoolExecutor(max_workers=JOBS) as pool:
        list(pool.map(build, enumerate(configs)))
    say(f"{len(configs)} images built in {time.monotonic() - started:.0f}s")

    with tempfile.TemporaryDirectory() as tmp:
        def run(item):
            i, c = item
            out = Path(tmp) / f"{i}.json"
            subprocess.run([sys.executable, args.runner, "--no-build",
                            "--config", str(SERVER_DIR / "pqlitmus.yml"),
                            "--ref-image", REF, "--legacy-image", LEGACY,
                            "--app-image", image(i), "--json-out", str(out)],
                           capture_output=True, text=True)
            result = json.loads(out.read_text())
            verdict, statuses, findings = classify(result)
            say(f"{verdict:5} x{c['count']:<3} {c['groups']}")
            return {**c, "verdict": verdict, "statuses": statuses, "findings": findings,
                    "error": result.get("error", "")[:300]}

        with ThreadPoolExecutor(max_workers=JOBS) as pool:
            rows = list(pool.map(run, enumerate(configs)))

    peers = ["OpenSSL 3.5", "OpenSSL 3.0"] + [p.id for p in pqlitmus.SERVER_PEER_PROFILES]
    markdown = summarize(data, rows, peers, time.monotonic() - started)
    say(markdown)
    if args.markdown_out:
        args.markdown_out.write_text(markdown, encoding="utf-8")
    if args.json_out:
        args.json_out.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
