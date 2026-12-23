"""The performance budget (pqassay.yml max-handshake-bytes and
max-handshake-ms): full handshakes from the Go peer, timed and counted,
and the check against the budget, with a classical run for comparison.

Moved out of pqassay.py unchanged. pqassay.py re-exports every name; tests
patch run_bench_probe as pq_perf.run_bench_probe.
"""

from __future__ import annotations

import json
from dataclasses import asdict

import dockerops
from pq_constants import PROBE_TIMEOUT_S
from pq_probes import Probe, peer_image_tag
from pq_result import CheckResult, _join
from pq_text import _clean_line

__all__ = [
    "BENCH_HANDSHAKES",
    "INITCWND_BYTES",
    "run_bench_probe",
    "measure_handshake_time",
    "_fmt_bytes",
    "check_performance",
]


# Full handshakes per timing run of the performance budget (bench.go).
BENCH_HANDSHAKES = 50
# TCP initial congestion window of most servers (RFC 6928: 10 segments of
# about 1460 bytes). A server flight larger than this needs an extra round
# trip before the client can finish the handshake.
INITCWND_BYTES = 14600


def run_bench_probe(network: str, host: str, port: int, groups: str | None = None) -> dict:
    """BENCH_HANDSHAKES full handshakes from the Go peer (reference/go-tls/
    bench.go): median and p95 time, group and byte counts, as a dict."""
    extra = ["-groups", groups] if groups else []
    proc = dockerops.docker_run_probe("--network", network, "--cap-drop", "ALL",
                                      "--security-opt", "no-new-privileges", "--read-only",
                                      peer_image_tag("go-tls"), "-connect", f"{host}:{port}",
                                      "-servername", host, "-bench", str(BENCH_HANDSHAKES), *extra,
                                      timeout=PROBE_TIMEOUT_S + BENCH_HANDSHAKES)
    out = proc.stdout + proc.stderr
    line = next((ln for ln in reversed(out.splitlines()) if ln.startswith("{")), "")
    try:
        data = json.loads(line) if line else {}
    except json.JSONDecodeError:
        data = {}
    if not isinstance(data, dict) or "ok" not in data:
        data = {"ok": False, "error": _clean_line(out.strip().splitlines()[-1]) if out.strip()
                else "the Go probe printed no result"}
    return data


def measure_handshake_time(network: str, host: str, port: int,
                           budget_ms: float) -> tuple[dict, dict | None]:
    """Timing for the performance budget: the default (hybrid) handshake,
    measured a second time when the first run is over budget, so that one
    noisy moment on a shared CI machine does not fail the check (the faster
    run counts), and a classical X25519 run for comparison."""
    timing = run_bench_probe(network, host, port)
    if not timing.get("ok"):
        return timing, None
    if timing.get("median_ms", 0) > budget_ms:
        again = run_bench_probe(network, host, port)
        if again.get("ok") and again.get("median_ms", float("inf")) < timing["median_ms"]:
            timing = again
        timing = dict(timing, runs=2)
    classical = run_bench_probe(network, host, port, "X25519")
    return timing, classical if classical.get("ok") else None


def _fmt_bytes(n: int) -> str:
    return f"{n:,} bytes"


def check_performance(downgrade: Probe, max_bytes: int | None, max_ms: float | None,
                      timing: dict | None, classical: dict | None) -> CheckResult:
    """The application's handshake against the budget in pqassay.yml.

    Size: what an OpenSSL 3.5 client with default settings (hybrid key
    exchange, ML-DSA accepted) reads during the handshake, i.e. the server's
    whole flight: ServerHello with the 1,120-byte hybrid share, certificate
    chain and CertificateVerify. Time: median of full handshakes from a Go
    client, TCP connect included, on the test machine.
    """
    title = "Server: Handshake size and time within the budget"
    facts, problems, unmeasured = [], [], []
    perf: dict = {"max_handshake_bytes": max_bytes, "max_handshake_ms": max_ms,
                  "handshake_bytes": downgrade.handshake_bytes_read}
    if max_bytes is not None:
        size = downgrade.handshake_bytes_read
        if size is None:
            unmeasured.append("the handshake size (the OpenSSL 3.5 client did not complete "
                              "a handshake)")
        else:
            sig = f", signed with {downgrade.signature}" if downgrade.signature else ""
            facts.append(f"The server sent {_fmt_bytes(size)} during the handshake "
                         f"({downgrade.group or 'unknown group'}{sig}); budget "
                         f"{_fmt_bytes(max_bytes)}.")
            if size > max_bytes:
                problems.append(f"handshake size {_fmt_bytes(size)} is over the budget of "
                                f"{_fmt_bytes(max_bytes)}")
            if size > INITCWND_BYTES:
                facts.append(f"That is more than a typical TCP initial congestion window "
                             f"(about {_fmt_bytes(INITCWND_BYTES)}), so clients wait an extra "
                             "round trip before they can finish the handshake.")
    if max_ms is not None:
        if not timing or not timing.get("ok"):
            reason = (timing or {}).get("error") or "no result"
            unmeasured.append(f"the handshake time (the Go client could not connect: {reason})")
        else:
            perf.update({k: timing.get(k) for k in ("median_ms", "p95_ms", "handshakes", "group")})
            line = (f"Median full handshake {timing['median_ms']:.1f} ms (95th percentile "
                    f"{timing['p95_ms']:.1f} ms) over {timing['handshakes']} handshakes with "
                    f"{timing.get('group') or 'the default group'}; budget {max_ms:g} ms.")
            if classical:
                perf["classical_median_ms"] = classical.get("median_ms")
                line += (f" With classical X25519 only: {classical['median_ms']:.1f} ms.")
            facts.append(line)
            if timing["median_ms"] > max_ms:
                problems.append(f"median handshake time {timing['median_ms']:.1f} ms is over "
                                f"the budget of {max_ms:g} ms")
    probe = asdict(downgrade)
    probe["performance"] = perf
    note = ("Times are measured on the machine that runs pqassay, over a local Docker "
            "network, so compare them between runs, not with production latency.")
    if problems:
        summary = "Over budget: " + "; ".join(problems) + "."
        details = " ".join(facts)
        if any("size" in p for p in problems):
            details += (" Large handshakes usually come from the certificate chain: ML-DSA "
                        "public keys and signatures are kilobytes each. Consider an ML-DSA-44 "
                        "or classical chain for the parts clients do not need to be "
                        "post-quantum yet, or fewer intermediate certificates (certificate "
                        "compression does not help much: ML-DSA keys and signatures look "
                        "random).")
        if any("time" in p for p in problems):
            details += " " + note
        return CheckResult("server.performance", title, "fail", summary, details.strip(), probe)
    if unmeasured:
        summary = "Could not measure " + _join(unmeasured) + "."
        return CheckResult("server.performance", title, "warn", summary,
                           " ".join(facts + [note if max_ms is not None else ""]).strip(), probe)
    return CheckResult("server.performance", title, "pass", "Within the budget.",
                       " ".join(facts + ([note] if max_ms is not None else [])), probe)
