#!/usr/bin/env python3
"""End-to-end self-test: run pqlitmus against every example and compare.

Builds the reference, legacy and example images, runs checks/pqlitmus.py
on each example and compares every check status and the exit code with
tests/expected.json. Any difference fails the run. Every pqlitmus*.yml under
examples/ must have an entry (keyed "<example>" for pqlitmus.yml and
"<example>/<file>" for other configs), so nothing can be added untested.
"""

import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "checks" / "pqlitmus.py"
sys.path.insert(0, str(ROOT / "checks"))
import pqlitmus  # noqa: E402
import schema_check  # noqa: E402  (tests/ is on sys.path as the script directory)
REF = "pqlitmus/reference:openssl-3.5"
LEGACY = "pqlitmus/legacy:openssl-3.0"
SSH_PREFIX = "pqlitmus/ssh"


def build(tag, context):
    # Same build path as the runner: retries other base-image registries on
    # registry errors and prints the build log on failure.
    try:
        pqlitmus.build_image(tag, context)
    except pqlitmus.InfraError as exc:
        print(exc)
        raise SystemExit(f"docker build failed for {tag}") from None


def config_key(config):
    """'<example>' for pqlitmus.yml, '<example>/<file>' for other configs."""
    if config.name == "pqlitmus.yml":
        return config.parent.name
    return f"{config.parent.name}/{config.name}"


def main():
    expected = {k: v for k, v in json.loads((ROOT / "tests" / "expected.json").read_text()).items()
                if not k.startswith("_")}
    examples = sorted(p.name for p in (ROOT / "examples").iterdir() if p.is_dir())
    configs = sorted((ROOT / "examples").glob("*/pqlitmus*.yml"))
    missing = {config_key(c) for c in configs} ^ set(expected)
    if missing:
        print(f"example configs and tests/expected.json disagree on: {sorted(missing)}")
        return 1

    started = time.monotonic()
    # Reference peers: pulled from GHCR when an image built from exactly
    # these files is published there, built locally otherwise.
    tags = {"reference": REF, "legacy": LEGACY, **pqlitmus.ssh_peer_images(SSH_PREFIX)}
    for name in pqlitmus.REFERENCE_IMAGES:
        try:
            pqlitmus.ensure_reference_image(name, tags.get(name, pqlitmus.peer_image_tag(name)),
                                            allow_pull=True)
        except pqlitmus.InfraError as exc:
            print(exc)
            raise SystemExit(f"could not pull or build the reference image {name}") from None
    for name in examples:
        build(f"pqlitmus-example/{name}", ROOT / "examples" / name)
    print(f"images built in {time.monotonic() - started:.0f}s")

    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        for config in configs:
            name = config_key(config)
            out = Path(tmp) / f"{name.replace('/', '_')}.json"
            proc = subprocess.run(
                [sys.executable, str(RUNNER), "--no-build",
                 "--config", str(config),
                 "--ref-image", REF, "--legacy-image", LEGACY,
                 "--ssh-image-prefix", SSH_PREFIX,
                 "--app-image", f"pqlitmus-example/{config.parent.name}",
                 "--json-out", str(out)],
                capture_output=True, text=True)
            result = json.loads(out.read_text())
            got = {c["id"]: c["status"] for c in result["checks"]}
            want = expected[name]
            schema_errors = schema_check.validate(result)
            ok = proc.returncode == want["exit"] and got == want["checks"] and not schema_errors
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}: exit={proc.returncode} {got}")
            for err in schema_errors:
                print(f"     schema: {err}")
            if not ok:
                print(f"     expected exit={want['exit']} {want['checks']}")
                print(result.get("error", ""))
    print(f"total {time.monotonic() - started:.0f}s, {failures} mismatch(es)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
