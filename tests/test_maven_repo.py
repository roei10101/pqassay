"""The shared Maven repository of the Maven examples (tests/maven_repo.py)."""

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import maven_repo  # noqa: E402
import run_examples  # noqa: E402


class MavenRepoTest(unittest.TestCase):
    def test_every_maven_example_takes_the_repository(self):
        with_pom = sorted(d.name for d in (ROOT / "examples").iterdir()
                          if (d / "pom.xml").is_file())
        self.assertTrue(with_pom)
        self.assertEqual([d.name for d in maven_repo.maven_examples()], with_pom)

    def test_the_workflow_restores_the_repository_for_their_groups(self):
        # The self-test restores the repository only in the example groups
        # named on the restore step; every Maven example must be in one.
        text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()
        m = re.search(r"(?m)^\s+- id: maven-repo\n\s+if: \$\{\{ contains\(fromJSON\('(\[.*?\])'\), "
                      r"matrix\.group\) \}\}$", text)
        self.assertTrue(m, "restore step condition not found")
        restored = set(json.loads(m.group(1)))
        for example in maven_repo.maven_examples():
            for config in example.glob("pqassay*.yml"):
                with self.subTest(config=str(config.relative_to(ROOT))):
                    groups = {group for group, section in run_examples.GROUPS.items()
                              if section in run_examples.config_sections(config)}
                    self.assertTrue(groups)
                    self.assertLessEqual(groups, restored)

    def test_build_stage_of_each_example(self):
        for example in maven_repo.maven_examples():
            with self.subTest(example=example.name):
                image, maven_args = maven_repo.build_stage((example / "Dockerfile").read_text())
                self.assertRegex(image, r"^mirror\.gcr\.io/library/maven:[^$]+@sha256:[0-9a-f]{64}$")
                self.assertIn("retryHandler.count", maven_args)

    def test_build_stage_rejects_an_unknown_layout(self):
        with self.assertRaises(ValueError):
            maven_repo.build_stage("FROM maven:3 AS build\n")

    def test_go_offline_command(self):
        example = ROOT / "examples" / "kotlin-spring-boot-good"
        cmd = maven_repo.go_offline_command(example, Path("/r"), "img@sha256:x", "-Da=b")
        self.assertIn("/r:/root/.m2/repository", cmd)
        self.assertIn(f"{example / 'pom.xml'}:/src/pom.xml:ro", cmd)
        self.assertIn("MAVEN_ARGS=-Da=b", cmd)
        self.assertEqual(cmd[-5:], ["img@sha256:x", "mvn", "-q", "-B", "dependency:go-offline"])

    def test_build_contexts_only_when_a_repository_is_given(self):
        saved = run_examples.MAVEN_REPO
        try:
            run_examples.MAVEN_REPO = ""
            self.assertEqual(run_examples.build_contexts(), {})
            run_examples.MAVEN_REPO = "/r"
            self.assertEqual(run_examples.build_contexts(), {"maven-repo": Path("/r")})
        finally:
            run_examples.MAVEN_REPO = saved


class WorkflowTest(unittest.TestCase):
    def test_every_step_uses_the_same_path_and_key(self):
        text = (ROOT / ".github" / "workflows" / "self-test.yml").read_text()
        paths = set(re.findall(r"(?m)^\s+path: (.*maven-repo.*)$", text))
        keys = set(re.findall(r"(?m)^\s+key: (maven-repo-.*)$", text))
        self.assertEqual(paths, {"${{ runner.temp }}/maven-repo"})
        self.assertEqual(keys, {"maven-repo-v1-${{ hashFiles('examples/*/pom.xml') }}"})
        self.assertEqual(text.count("cache/save@"), 1)


if __name__ == "__main__":
    unittest.main()
