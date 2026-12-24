#!/usr/bin/env python3
"""End-to-end self-test: run pqassay against every example and compare.

Builds the reference, legacy and example images, runs checks/pqassay.py
on each example and compares every check status and the exit code with
tests/expected.json. Any difference fails the run. Every pqassay*.yml under
examples/ must have an entry (keyed "<example>" for pqassay.yml and
"<example>/<file>" for other configs), so nothing can be added untested.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "checks" / "pqassay.py"
sys.path.insert(0, str(ROOT / "checks"))
import pqassay  # noqa: E402
import schema_check  # noqa: E402  (tests/ is on sys.path as the script directory)
import cbom_check  # noqa: E402
import sarif_check  # noqa: E402
REF = "pqassay/reference:openssl-3.5"
LEGACY = "pqassay/legacy:openssl-3.0"
SSH_PREFIX = "pqassay/ssh"
# Pulls, builds and example runs are independent (every run uses its own
# containers and networks), so they run a few at a time. GitHub's standard
# Linux runners have 4 CPUs.
JOBS = int(os.environ.get("PQASSAY_TEST_JOBS", "4"))


def say(message):
    print(message, flush=True)


def parallel(func, items):
    """Run func over items JOBS at a time; results in input order."""
    with ThreadPoolExecutor(max_workers=max(1, JOBS)) as pool:
        return list(pool.map(func, items))


def build_then_run(builds, runs, workers=None, on_builds_done=None):
    """Run every build, and each run as soon as the builds it needs are done.

    builds: {key: fn() -> error message or None}, started in this order.
    runs: [(keys of the builds it needs, fn() -> result)].
    Everything shares one pool of `workers` threads (default JOBS), so the
    machine never does more at once than before; a worker that would sit
    idle while the slowest builds finish runs the examples that are ready.
    A run whose build failed is not started. on_builds_done() is called
    once the last build has finished.

    Returns ({key: error message} of the failed builds, [result of each run,
    or None when it was not started], in the order of runs)."""
    errors = {}
    waiting = [set(needs) for needs, _ in runs]
    started = {}
    with ThreadPoolExecutor(max_workers=max(1, workers or JOBS)) as pool:
        building = {pool.submit(fn): key for key, fn in builds.items()}

        def start_ready():
            for i, (needs, fn) in enumerate(runs):
                if i not in started and not waiting[i] and not set(needs) & errors.keys():
                    started[i] = pool.submit(fn)

        start_ready()
        for future in as_completed(building):
            key = building[future]
            error = future.result()
            if error:
                errors[key] = error
            for needs in waiting:
                needs.discard(key)
            start_ready()
        if on_builds_done:
            on_builds_done()
        results = [started[i].result() if i in started else None for i in range(len(runs))]
    return errors, results


# A local Maven repository for the examples with a maven-repo stage
# (tests/maven_repo.py); the self-test keeps it in the Actions cache.
MAVEN_REPO = os.environ.get("PQASSAY_TEST_MAVEN_REPO", "")


def build_contexts():
    """Named build contexts for the example builds. A context that a
    Dockerfile does not use is ignored."""
    return {"maven-repo": Path(MAVEN_REPO)} if MAVEN_REPO else {}


def build(tag, context, target=None):
    # Same build path as the runner: retries other base-image registries on
    # registry errors and prints the build log on failure.
    try:
        pqassay.build_image(tag, context, target=target, build_contexts=build_contexts())
        return None
    except pqassay.InfraError as exc:
        return f"docker build failed for {tag}:\n{exc}"


def example_target(config):
    """The build stage (target:) of the config's application role, None for
    the last stage. An example's configs share its Dockerfile, but each may
    build another stage of it."""
    cfg = pqassay.load_config(config)
    roles = [r for r in (cfg.server, cfg.client, cfg.ssh_server, cfg.ssh_client, cfg.kat)
             if r is not None]
    return roles[0].target if roles else None


def example_image(config):
    """The image tag of the config's application: one per example and stage."""
    target = example_target(config)
    return f"pqassay-example/{config.parent.name}" + (f":{target}" if target else "")


def config_key(config):
    """'<example>' for pqassay.yml, '<example>/<file>' for other configs."""
    if config.name == "pqassay.yml":
        return config.parent.name
    return f"{config.parent.name}/{config.name}"


# CI runs one job per group so they run in parallel; an example belongs to
# every group whose role its configuration has.
GROUPS = {"tls-server": "server", "tls-client": "client",
          "ssh-server": "ssh-server", "ssh-client": "ssh-client", "kat": "kat",
          "load-balancers": "load-balancers"}


def upstream_tag(config):
    return f"pqassay-example/{config_key(config).replace('/', '-').lower()}-upstream"


def parse_shard(text):
    """'I/N' -> (I, N), with 1 <= I <= N."""
    try:
        index, count = (int(part) for part in text.split("/"))
    except ValueError:
        raise ValueError(f"--shard must look like 2/3, not {text!r}") from None
    if not 1 <= index <= count:
        raise ValueError(f"--shard {text}: need 1 <= I <= N")
    return index, count


def select_shard(configs, index, count):
    """The configs of the index-th of count shards. Shards split by example
    directory, so an example's image is built in one job only, and go round
    robin over the sorted names, which spreads examples of one stack (and
    their slow builds, such as rust-* or swift-*) over different jobs.
    Every config is in exactly one shard."""
    examples = sorted({c.parent.name for c in configs})
    mine = set(examples[index - 1::count])
    return [c for c in configs if c.parent.name in mine]


MISMATCH_DETAIL_CHARS = 2000
# Lines of the application's output shown for a mismatched check.
MISMATCH_APP_LINES = 10


# Lines of pqassay's stderr shown when it wrote no result.
NO_RESULT_LINES = 40


def tail_lines(text, n):
    """The last n lines of text."""
    return (text or "").rstrip("\n").splitlines()[-n:]


def mismatch_details(result, want):
    """What pqassay said about each check whose status differs from the
    expected one, with the probe's errors, the application's exit code and
    the end of its output, so a red CI log shows why without rerunning the
    example."""
    lines = []
    for check in result.get("checks", []):
        if want.get(check["id"]) == check["status"]:
            continue
        probe = check.get("probe") or {}
        evidence = []
        if probe.get("errors"):
            evidence.append("errors: " + "; ".join(probe["errors"][:5]))
        if probe.get("app_exit") is not None:
            evidence.append(f"application exit code: {probe['app_exit']}")
        if probe.get("app_output"):
            evidence.append("application output:\n"
                            + "\n".join(probe["app_output"].splitlines()[-MISMATCH_APP_LINES:]))
        text = "\n".join(part for part in (check.get("summary", ""), check.get("details", ""),
                                            *evidence) if part).strip()
        if len(text) > MISMATCH_DETAIL_CHARS:
            text = text[:MISMATCH_DETAIL_CHARS] + " ..."
        lines.append(f"     {check['id']} is {check['status']}, expected "
                     f"{want.get(check['id'], 'absent')}:")
        lines += [f"       {line}" for line in text.splitlines()]
    return lines


def fix_details(fixes: dict) -> list[str]:
    """Why suggest-fixes ended with an unexpected status: its message, the
    checks that were not "pass" after the change, and the end of the
    changed application's output, so a red CI log shows why without
    rerunning the example."""
    lines = []
    if fixes.get("message"):
        lines.append(f"fix message: {fixes['message']}")
    verification = fixes.get("verification") or {}
    if verification:
        lines.append(f"fix verification: overall {verification.get('overall')} "
                     f"after {verification.get('seconds')}s")
    for outcome in verification.get("checks", []):
        if outcome.get("after") != "pass":
            lines.append(f"  {outcome['id']}: {outcome.get('before')} -> {outcome.get('after')}")
    if fixes.get("error_output"):
        lines.append("changed application output:")
        lines += [f"  {line}" for line in fixes["error_output"][-MISMATCH_APP_LINES:]]
    return [f"     {line}" for line in lines]


def junit_errors(text: str, result: dict) -> list[str]:
    """The JUnit report must parse and hold one test case per check (plus
    pqassay.run with an error for a run that could not run), with a
    failure exactly for the failed checks."""
    import xml.etree.ElementTree as ET
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        return [f"does not parse: {exc}"]
    got = {case.get("name"): ("fail" if case.find("failure") is not None else
                              "error" if case.find("error") is not None else "ok")
           for case in root.iter("testcase")}
    want = {c["id"]: "fail" if c["status"] == "fail" else "ok" for c in result["checks"]}
    if result["overall"] == "error":
        want["pqassay.run"] = "error"
    return [] if got == want else [f"test cases {got} != {want}"]


def duplicate_check_ids(result):
    """Check ids that appear more than once in a result. Every check id must
    be unique: the comparison with tests/expected.json keys on it, so a
    check that runs twice would otherwise go unnoticed."""
    seen, duplicates = set(), []
    for check in result.get("checks", []):
        if check["id"] in seen and check["id"] not in duplicates:
            duplicates.append(check["id"])
        seen.add(check["id"])
    return duplicates


def config_sections(config):
    return set(pqassay.parse_config_text(config.read_text()))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--group", choices=["all", *GROUPS], default="all",
                    help="run only the examples of one role (default: all)")
    ap.add_argument("--shard", default="1/1", metavar="I/N",
                    help="run only the I-th of N equal parts of the selected examples, "
                         "so a large group can be split across CI jobs (default: 1/1)")
    ap.add_argument("--only", default="", metavar="NAME[,NAME...]",
                    help="run only these examples (directory names under examples/); "
                         "the self-test uses it on pull requests that change only examples")
    args = ap.parse_args(argv)
    only = {name for name in args.only.split(",") if name}
    try:
        shard, shards = parse_shard(args.shard)
    except ValueError as exc:
        ap.error(str(exc))
    expected = {k: v for k, v in json.loads((ROOT / "tests" / "expected.json").read_text()).items()
                if not k.startswith("_")}
    # Examples whose fix (checks/autofix.py) is verified end to end here.
    fix_expected = json.loads((ROOT / "tests" / "autofix_expected.json").read_text())["verify"]
    configs = sorted((ROOT / "examples").glob("*/pqassay*.yml"))
    # These checks cover the whole set in every group, so no job can miss
    # an example that no group would run.
    missing = {config_key(c) for c in configs} ^ set(expected)
    if missing:
        print(f"example configs and tests/expected.json disagree on: {sorted(missing)}")
        return 1
    orphans = [config_key(c) for c in configs if not config_sections(c) & set(GROUPS.values())]
    if orphans:
        print(f"examples that no group runs: {orphans}")
        return 1
    if args.group != "all":
        configs = [c for c in configs if GROUPS[args.group] in config_sections(c)]
    if only:
        unknown = only - {c.parent.name for c in configs}
        if unknown:
            print(f"--only names examples with no config in group {args.group}: {sorted(unknown)}")
            return 1
        configs = [c for c in configs if c.parent.name in only]
    configs = select_shard(configs, shard, shards)
    examples = sorted({c.parent.name for c in configs})
    say(f"group {args.group}, shard {shard}/{shards}"
        f"{', only ' + ','.join(sorted(only)) if only else ''}: {len(configs)} configs, "
        f"{len(examples)} example images")

    started = time.monotonic()
    # Reference peers: pulled from GHCR when an image built from exactly
    # these files is published there, built locally otherwise.
    tags = {"reference": REF, "legacy": LEGACY, **pqassay.ssh_peer_images(SSH_PREFIX)}

    def reference(name):
        try:
            pqassay.ensure_reference_image(name, tags.get(name, pqassay.peer_image_tag(name)),
                                            allow_pull=True)
            return None
        except pqassay.InfraError as exc:
            return f"could not pull or build the reference image {name}:\n{exc}"

    # Only the peers that the selected examples use.
    needed = []
    for config in configs:
        for name in pqassay.required_reference_images(pqassay.load_config(config)):
            if name not in needed:
                needed.append(name)
    errors = [e for e in parallel(reference, needed) if e]
    if errors:
        # Every run needs the reference peers.
        for err in errors:
            say(err)
        return 1
    say(f"reference images ready in {time.monotonic() - started:.0f}s")
    # Examples that only read files (load-balancers:) have no image.
    with_image = {c for c in configs
                  if (config_sections(c) & set(GROUPS.values())) - {"load-balancers"}}
    # The application behind a reverse proxy (upstream:), one image per config.
    upstreams = {config: pqassay.load_config(config).upstream for config in configs}
    upstreams = {c: u for c, u in upstreams.items() if u is not None}

    def build_upstream(config, upstream):
        try:
            pqassay.build_image(upstream_tag(config), upstream.role.context,
                                upstream.role.dockerfile, upstream.role.target)
            return None
        except pqassay.InfraError as exc:
            return f"docker build failed for {upstream_tag(config)}:\n{exc}"

    builds = {example_image(c): (lambda c=c: build(example_image(c), c.parent,
                                                   example_target(c)))
              for c in sorted(with_image)}
    builds.update({upstream_tag(config): (lambda c=config, u=upstream: build_upstream(c, u))
                   for config, upstream in upstreams.items()})

    def needs(config):
        """The images a config's run needs: its example's and its upstream's."""
        keys = {example_image(config)} & builds.keys()
        if config in upstreams:
            keys.add(upstream_tag(config))
        return keys

    with tempfile.TemporaryDirectory() as tmp:
        def run(config):
            name = config_key(config)
            out = Path(tmp) / f"{name.replace('/', '_')}.json"
            cbom_out = out.with_suffix(".cbom.json")
            sarif_out = out.with_suffix(".sarif")
            junit_out = out.with_suffix(".junit.xml")
            run_started = time.monotonic()
            fix_args = []
            if name in fix_expected:
                # The fix verification builds the changed application itself,
                # so it needs the same build contexts as the builds above.
                fix_args = ["--suggest-fixes", *(f"--build-context={key}={path}"
                                                 for key, path in build_contexts().items())]
            proc = subprocess.run(
                [sys.executable, str(RUNNER), "--no-build",
                 "--config", str(config),
                 "--ref-image", REF, "--legacy-image", LEGACY,
                 "--ssh-image-prefix", SSH_PREFIX,
                 "--app-image", example_image(config),
                 "--json-out", str(out), "--cbom-out", str(cbom_out),
                 "--sarif-out", str(sarif_out), "--junit-out", str(junit_out), *fix_args,
                 *(["--upstream-app-image", upstream_tag(config)]
                   if config in upstreams else [])],
                capture_output=True, text=True)
            if not out.is_file():
                # pqassay ended without writing its result (a crash or a
                # kill): report this example and keep running the others.
                say("\n".join([
                    f"FAIL {name} ({time.monotonic() - run_started:.0f}s): exit={proc.returncode}, "
                    "no result file written",
                    *(f"     {line}" for line in tail_lines(proc.stderr, NO_RESULT_LINES))]))
                return False
            result = json.loads(out.read_text())
            got = {c["id"]: c["status"] for c in result["checks"]}
            want = expected[name]
            schema_errors = schema_check.validate(result)
            schema_errors += [f"CBOM {e}" for e in cbom_check.validate(
                json.loads(cbom_out.read_text()))]
            schema_errors += [f"SARIF {e}" for e in sarif_check.validate(
                json.loads(sarif_out.read_text()))]
            schema_errors += [f"JUnit {e}" for e in junit_errors(junit_out.read_text(), result)]
            schema_errors += [f"check id {check_id} appears more than once"
                              for check_id in duplicate_check_ids(result)]
            # An example that must not run names a part of the error it
            # must end with (for example the hint that says how to allow it).
            error_ok = want.get("error", "") in result.get("error", "")
            if not error_ok:
                schema_errors.append(f"error does not contain {want['error']!r}")
            # Optional "root_causes": {check id: probe.root_cause} rows pin
            # the cause suggest-fixes relies on (tests/update_autofix_expected.py).
            got_causes = {c["id"]: c["probe"].get("root_cause") for c in result["checks"]
                          if c["id"] in want.get("root_causes", {})}
            schema_errors += [f"{cid} root_cause {got_causes.get(cid)!r}, expected {cause!r}"
                              for cid, cause in want.get("root_causes", {}).items()
                              if got_causes.get(cid) != cause]
            ok = proc.returncode == want["exit"] and got == want["checks"] and not schema_errors
            fix_note = ""
            fix_mismatch = False
            if name in fix_expected:
                fix_status = (result.get("fixes") or {}).get("status")
                fix_note = f" fix={fix_status}"
                if fix_status != fix_expected[name]:
                    ok = False
                    fix_mismatch = True
                    fix_note += f" (expected {fix_expected[name]})"
            lines = [f"{'ok  ' if ok else 'FAIL'} {name} ({time.monotonic() - run_started:.0f}s): "
                     f"exit={proc.returncode}{fix_note} {got}"]
            lines += [f"     schema: {err}" for err in schema_errors]
            if not ok:
                lines += [f"     expected exit={want['exit']} {want['checks']}",
                          result.get("error", "")]
                lines += mismatch_details(result, want["checks"])
                if fix_mismatch:
                    lines += fix_details(result.get("fixes") or {})
            say("\n".join(lines))
            return ok

        # Each example runs as soon as its images are built, instead of
        # after every build of the shard: the slowest builds (Haskell,
        # Swift, Rust) no longer hold up the examples that are ready.
        build_errors, results = build_then_run(
            builds, [(needs(config), lambda config=config: run(config)) for config in configs],
            on_builds_done=lambda: say(f"images built in {time.monotonic() - started:.0f}s"))
        for error in build_errors.values():
            say(error)
        for config, ok in zip(configs, results):
            if ok is None:
                say(f"FAIL {config_key(config)}: not run, an image it needs did not build")
        failures = sum(ok is not True for ok in results)
    say(f"total {time.monotonic() - started:.0f}s, {failures} mismatch(es)")
    return 1 if failures or build_errors else 0


if __name__ == "__main__":
    sys.exit(main())
