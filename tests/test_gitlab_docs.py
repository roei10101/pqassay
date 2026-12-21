"""The GitLab CI job in docs/gitlab.md must keep matching pqassay: every
option it passes exists, every report it writes is collected, and the image
tag is one the release workflow publishes."""

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import pqassay  # noqa: E402

DOC = ROOT / "docs" / "gitlab.md"


def job_yaml() -> str:
    blocks = re.findall(r"```yaml\n(.*?)```", DOC.read_text(encoding="utf-8"), re.S)
    assert len(blocks) == 1, "docs/gitlab.md must hold exactly one yaml block"
    return blocks[0]


def option_value(command: str, option: str) -> str:
    match = re.search(rf"{re.escape(option)} (\S+)", command)
    assert match, option
    return match.group(1)


class GitlabJobTest(unittest.TestCase):
    def setUp(self):
        self.job = job_yaml()
        script = self.job.split("script:", 1)[1].split("artifacts:", 1)[0]
        self.command = " ".join(line.strip() for line in script.splitlines()
                                if line.strip() and not line.strip().startswith("- mkdir"))

    def test_every_option_exists(self):
        help_text = subprocess.run([sys.executable, str(ROOT / "checks" / "pqassay.py"),
                                    "--help"], capture_output=True, text=True, check=True).stdout
        options = set(re.findall(r"(--[a-z][a-z-]+)", self.command))
        self.assertGreater(len(options), 4)
        for option in options:
            self.assertRegex(help_text, rf"(?m)^\s+{re.escape(option)}\b", option)

    def test_every_output_is_collected(self):
        artifacts = self.job.split("artifacts:", 1)[1]
        for option in ("--markdown-out", "--json-out", "--cbom-out"):
            self.assertIn(f"- {option_value(self.command, option)}\n", artifacts)
        self.assertIn(f"junit: {option_value(self.command, '--junit-out')}\n", artifacts)
        self.assertIn("when: always", artifacts)

    def test_image_is_a_published_major_tag(self):
        major = pqassay.TOOL_VERSION.split(".")[0]
        self.assertIn(f"name: ghcr.io/roei10101/pqassay:{major}\n", self.job)
        self.assertIn('entrypoint: [""]', self.job)
        self.assertIn("python3 /opt/pqassay/checks/pqassay.py", self.command)

    def test_docker_daemon_and_shared_temporary_directory(self):
        self.assertRegex(self.job, r"- name: docker:\d+-dind\n\s+alias: docker\n")
        self.assertIn("DOCKER_HOST: tcp://docker:2376", self.job)
        self.assertIn('TMPDIR: "$CI_PROJECT_DIR/', self.job)
        self.assertIn('- mkdir -p "$TMPDIR"', self.job)

    def test_runner_image_uses_the_same_paths(self):
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY checks /opt/pqassay/checks", dockerfile)
        self.assertIn('ENTRYPOINT ["python3", "/opt/pqassay/checks/pqassay.py"]', dockerfile)


if __name__ == "__main__":
    unittest.main()
