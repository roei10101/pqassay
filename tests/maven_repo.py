#!/usr/bin/env python3
"""Fill a local Maven repository with what the Maven examples need.

Examples whose Dockerfile has a `maven-repo` stage (see
examples/kotlin-spring-boot-good/Dockerfile) start their Maven build from
that stage's files, and a build can replace the stage with a local
directory (docker build --build-context maven-repo=DIR). The self-test
keeps such a directory in the Actions cache, as one cache entry, so that
runs do not download the same dependencies from Maven Central again:
Central answers 429 when many runs share an address.

This script runs `mvn dependency:go-offline` for each such example, in the
same image and with the same MAVEN_ARGS as the example's build stage, with
DIR mounted as the local repository. What is already in DIR is not
downloaded again. tests/run_examples.py passes DIR to the example builds
when PQASSAY_TEST_MAVEN_REPO is set.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
STAGE_RE = re.compile(r"(?mi)^FROM\s+scratch\s+AS\s+maven-repo\s*$")
REGISTRY_RE = re.compile(r"(?m)^ARG PQASSAY_BASE_REGISTRY=(\S+)\s*$")
BUILD_FROM_RE = re.compile(r"(?mi)^FROM\s+(\S+)\s+AS\s+build\s*$")
MAVEN_ARGS_RE = re.compile(r'(?m)^ENV MAVEN_ARGS="([^"]*)"\s*$')


def maven_examples(root=ROOT):
    """Example directories whose Dockerfile has a maven-repo stage."""
    return sorted(d for d in (root / "examples").iterdir()
                  if (d / "Dockerfile").is_file() and (d / "pom.xml").is_file()
                  and STAGE_RE.search((d / "Dockerfile").read_text()))


def build_stage(dockerfile_text):
    """(image, MAVEN_ARGS) of a Maven example's build stage."""
    registry = REGISTRY_RE.search(dockerfile_text)
    image = BUILD_FROM_RE.search(dockerfile_text)
    if not registry or not image:
        raise ValueError("no ARG PQASSAY_BASE_REGISTRY or no FROM ... AS build stage")
    maven_args = MAVEN_ARGS_RE.search(dockerfile_text)
    return (image.group(1).replace("${PQASSAY_BASE_REGISTRY}", registry.group(1)),
            maven_args.group(1) if maven_args else "")


def go_offline_command(example, dest, image, maven_args):
    return ["docker", "run", "--rm",
            "--volume", f"{dest}:/root/.m2/repository",
            "--volume", f"{example / 'pom.xml'}:/src/pom.xml:ro",
            "--workdir", "/src", "--env", f"MAVEN_ARGS={maven_args}",
            image, "mvn", "-q", "-B", "dependency:go-offline"]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("dest", type=Path, help="the local Maven repository to fill")
    args = ap.parse_args(argv)
    dest = args.dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    # One example at a time: Maven's local repository is not meant for
    # concurrent writers.
    for example in maven_examples():
        image, maven_args = build_stage((example / "Dockerfile").read_text())
        print(f"resolving the Maven dependencies of {example.name}", flush=True)
        if subprocess.run(go_offline_command(example, dest, image, maven_args)).returncode:
            print(f"could not resolve the Maven dependencies of {example.name}")
            return 1
    files = sum(1 for p in dest.rglob("*") if p.is_file())
    print(f"{dest}: {files} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
