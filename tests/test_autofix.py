"""Tests for checks/autofix.py and checks/suggest.py that do not need Docker.

The end-to-end verification of the fixes (rebuild and re-run every check)
runs in tests/run_examples.py for the examples listed under "verify" in
tests/autofix_expected.json.
"""

import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402
import autofix  # noqa: E402
import suggest  # noqa: E402
import fork_comment  # noqa: E402

EXPECTED = json.loads((ROOT / "tests" / "autofix_expected.json").read_text())
EXAMPLES = {k: v for k, v in json.loads((ROOT / "tests" / "expected.json").read_text()).items()
            if not k.startswith("_")}


def failed_result(checks: dict) -> dict:
    """A result with these check statuses; the role is the id's prefix."""
    return {"overall": "fail" if "fail" in checks.values() else "pass",
            "checks": [{"id": cid, "status": status, "probe": {"role": cid.split(".")[0]}}
                       for cid, status in checks.items()]}


def example_config(key: str) -> "pqassay.Config":
    example, _, name = key.partition("/")
    return pqassay.load_config(Path("examples") / example / (name or "pqassay.yml"))


class InRepo(unittest.TestCase):
    """Runs with the repository root as working directory, as the action does,
    so example paths are relative to it."""

    def setUp(self):
        self._cwd = os.getcwd()
        os.chdir(ROOT)

    def tearDown(self):
        os.chdir(self._cwd)


class ExampleChangesTest(InRepo):
    def test_every_failing_example_gets_exactly_the_expected_change(self):
        for key, want in EXAMPLES.items():
            if want["exit"] != 1:
                continue
            with self.subTest(example=key):
                changes = autofix.find_changes(example_config(key),
                                               failed_result(want["checks"]))
                got = [{"path": c.path, "line": c.start_line, "template": c.template,
                        "new": c.new} for c in changes]
                self.assertEqual(got, EXPECTED["changes"].get(key, []))

    def test_every_template_has_a_verified_example(self):
        verified_templates = set()
        for key, status in EXPECTED["verify"].items():
            self.assertIn(key, EXAMPLES, key)
            if status == "verified":
                self.assertIn(key, EXPECTED["changes"], key)
                verified_templates |= {c["template"] for c in EXPECTED["changes"][key]}
        templates = set(autofix.TLS_TEMPLATES) | set(autofix.SSH_TEMPLATES)
        self.assertEqual(templates - verified_templates, set())

    def test_fixes_are_stable(self):
        # A fixed line is left alone when pqassay looks at it again.
        templates = {**autofix.TLS_TEMPLATES, **autofix.SSH_TEMPLATES}
        for key, changes in EXPECTED["changes"].items():
            cfg = example_config(key)
            roles = [r for r in (cfg.server, cfg.client) if r is not None]
            prefer = next((r.require_group for r in roles if r.require_group), autofix.HYBRID)
            for change in changes:
                with self.subTest(example=key, line=change["line"]), \
                        tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / Path(change["path"]).name
                    path.write_text("\n".join(change["new"]) + "\n")
                    self.assertEqual(autofix.find_changes_in_file(path, path.name, templates,
                                                                  prefer), [])

    def test_patch_applies_and_matches_changes(self):
        cfg = example_config("nginx-broken-old-curves")
        changes = autofix.find_changes(cfg, failed_result(
            EXAMPLES["nginx-broken-old-curves"]["checks"]))
        patch = autofix.unified_diff(cfg.source_root, changes)
        self.assertIn("-        ssl_ecdh_curve X25519:secp384r1;", patch)
        self.assertIn('+        ssl_ecdh_curve "X25519MLKEM768 / X25519:secp384r1:P-256";', patch)
        self.assertTrue(patch.startswith("--- a/examples/nginx-broken-old-curves/nginx.conf\n"
                                         "+++ b/examples/nginx-broken-old-curves/nginx.conf\n"))


class GroupListTest(unittest.TestCase):
    def test_openssl_lists(self):
        f = autofix.fix_openssl_groups
        self.assertEqual(f("X25519:P-256"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("X25519MLKEM768"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("prime256v1"), "X25519MLKEM768 / X25519:prime256v1")
        self.assertEqual(f("X25519MLKEM768:X25519:P-256"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("x25519:secp384r1", spaced=False),
                         "X25519MLKEM768/x25519:secp384r1:P-256")
        self.assertIsNone(f("X25519MLKEM768 / X25519:P-256"))
        self.assertIsNone(f("x25519mlkem768 / x25519 : p-256"))

    def test_openssl_lists_with_a_policy_group(self):
        f = autofix.fix_openssl_groups
        self.assertEqual(f("X25519MLKEM768 / SecP384r1MLKEM1024 / X25519:P-256",
                           prefer="SecP384r1MLKEM1024"),
                         "SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256")
        self.assertIsNone(f("SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256",
                            prefer="SecP384r1MLKEM1024"))

    def test_unknown_or_advanced_syntax_is_left_alone(self):
        for value in ("DEFAULT", "?X25519:P-256", "*X25519MLKEM768 / X25519", "-X448:X25519",
                      "X25519:brainpool-something", "X25519::P-256", ""):
            with self.subTest(value=value):
                self.assertIsNone(autofix.fix_openssl_groups(value))

    def test_flat_name_lists(self):
        go = (autofix.GO_PQ, autofix.GO_CLASSICAL, "X25519MLKEM768", "X25519", "CurveP256")
        self.assertEqual(autofix.fix_name_list(["CurveP256"], *go),
                         ["X25519MLKEM768", "X25519", "CurveP256"])
        self.assertIsNone(autofix.fix_name_list(["X25519MLKEM768", "X25519", "CurveP256"], *go))
        self.assertIsNone(autofix.fix_name_list(["CurveP256", "Bogus"], *go))

    def test_ssh_kex(self):
        f = autofix.fix_ssh_kex
        self.assertEqual(f("curve25519-sha256"),
                         "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                         "curve25519-sha256")
        self.assertEqual(f("mlkem768x25519-sha256"),
                         "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                         "curve25519-sha256,curve25519-sha256@libssh.org")
        self.assertIsNone(f("mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"))
        for relative in ("+mlkem768x25519-sha256", "-diffie-hellman-group1-sha1", "^x"):
            self.assertIsNone(f(relative))
        self.assertIsNone(f("curve25519-sha256,BAD NAME"))


class TemplateTest(unittest.TestCase):
    def changes(self, name: str, text: str, prefer: str = autofix.HYBRID):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text)
            templates = {**autofix.TLS_TEMPLATES, **autofix.SSH_TEMPLATES}
            return autofix.find_changes_in_file(path, name, templates, prefer)

    def test_comments_are_skipped(self):
        for name, line in (("nginx.conf", "# ssl_ecdh_curve X25519;"),
                           ("server.py", "# ctx.set_ecdh_curve('prime256v1')"),
                           ("server.js", "// ecdhCurve: 'X25519',"),
                           ("sshd_config", "#KexAlgorithms curve25519-sha256")):
            with self.subTest(name=name):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_c_preprocessor_is_not_a_comment(self):
        [c] = self.changes("server.c", '#define TLS_GROUPS "X25519:P-256"\n')
        self.assertEqual(c.new, ['#define TLS_GROUPS "X25519MLKEM768 / X25519:P-256"'])

    def test_go_mod_old_go_line_gets_godebug(self):
        [c] = self.changes("go.mod", "module x\n\ngo 1.23.4\n\nrequire a v1\n")
        self.assertEqual((c.template, c.start_line, c.end_line), ("go-mod-tlsmlkem", 3, 3))
        self.assertEqual(c.new[0], "go 1.23.4")
        self.assertEqual(c.new[-1], "godebug tlsmlkem=1")

    def test_go_mod_new_go_line_is_left_alone(self):
        for line in ("go 1.24", "go 1.24.0", "go 1.27.5", "go 2.0"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("go.mod", f"module x\n{line}\n"), [])

    def test_go_mod_explicit_setting_wins_over_the_go_line(self):
        [c] = self.changes("go.mod", "module x\ngo 1.21\ngodebug tlsmlkem=0\n")
        self.assertEqual((c.start_line, c.new), (3, ["godebug tlsmlkem=1"]))
        [c] = self.changes("go.mod", "module x\ngo 1.21\ngodebug (\n\tdefault=go1.21\n"
                                     "\ttlsmlkem=0\n)\n")
        self.assertEqual((c.start_line, c.new), (5, ["\ttlsmlkem=1"]))
        # Already turned on: nothing to do.
        self.assertEqual(self.changes("go.mod", "go 1.21\ngodebug tlsmlkem=1\n"), [])

    def test_go_mod_comments_do_not_count_as_settings(self):
        [c] = self.changes("go.mod", "// we used to set tlsmlkem=0 here\ngo 1.22\n")
        self.assertEqual(c.start_line, 2)
        self.assertEqual(self.changes("go.mod", "go 1.24\n// godebug tlsmlkem=0\n"), [])

    def test_go_debug_directive(self):
        [c] = self.changes("main.go", "//go:debug x509sha1=1,tlsmlkem=0\npackage main\n")
        self.assertEqual(c.new, ["//go:debug x509sha1=1,tlsmlkem=1"])
        # Only the directive: the same text in a string or a comment is left alone.
        self.assertEqual(self.changes("main.go", 'package main\nvar s = "tlsmlkem=0"\n'
                                                 "// tlsmlkem=0\n"), [])

    def test_dockerfile_godebug(self):
        for old, new in (("ENV GODEBUG=tlsmlkem=0", "ENV GODEBUG=tlsmlkem=1"),
                         ("ENV GODEBUG=x509sha1=1,tlsmlkem=0,http2client=0",
                          "ENV GODEBUG=x509sha1=1,tlsmlkem=1,http2client=0"),
                         ('ENV PORT=8443 GODEBUG="tlsmlkem=0"', 'ENV PORT=8443 GODEBUG="tlsmlkem=1"'),
                         ("ENV GODEBUG tlsmlkem=0", "ENV GODEBUG tlsmlkem=1")):
            with self.subTest(line=old):
                [c] = self.changes("Dockerfile", old + "\n")
                self.assertEqual((c.template, c.new), ("dockerfile-godebug-tlsmlkem", [new]))
        # Already on, a variable, a RUN line, a comment, or not a Dockerfile: left alone.
        for name, line in (("Dockerfile", "ENV GODEBUG=tlsmlkem=1"), ("Dockerfile", "ENV GODEBUG=$X"),
                           ("Dockerfile", "RUN GODEBUG=tlsmlkem=0 go test ./..."),
                           ("Dockerfile", "# ENV GODEBUG=tlsmlkem=0"),
                           ("notes.yml", "ENV GODEBUG=tlsmlkem=0")):
            with self.subTest(name=name, line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_go_mod_is_searched(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "go.mod").write_text("go 1.23\n")
            self.assertEqual([p.name for p in autofix._source_files(Path(tmp))], ["go.mod"])

    def test_haproxy_bind_line(self):
        [c] = self.changes("haproxy.cfg", "    bind :443 ssl crt /x.pem curves X25519:P-256 alpn h2\n")
        self.assertEqual(c.new, ["    bind :443 ssl crt /x.pem curves X25519MLKEM768/X25519:P-256 alpn h2"])

    def test_yaml_flow_and_toml_lists(self):
        [c] = self.changes("dynamic.toml", 'curvePreferences = ["CurveP256"]\n')
        self.assertEqual(c.new, ['curvePreferences = ["X25519MLKEM768", "X25519", "CurveP256"]'])
        [c] = self.changes("envoy.yaml", '  ecdh_curves: ["P-256"]\n')
        self.assertEqual(c.new, ['  ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]'])

    def test_java_system_property_and_erlang_tuple(self):
        [c] = self.changes("Main.java",
                           '    System.setProperty("jdk.tls.namedGroups", "secp256r1");\n')
        self.assertEqual(c.new, ['    System.setProperty("jdk.tls.namedGroups", '
                                 '"X25519MLKEM768,x25519,secp256r1");'])
        [c] = self.changes("sys.config", "  {supported_groups, [x25519, secp256r1]},\n")
        self.assertEqual(c.new, ["  {supported_groups, [x25519mlkem768, x25519, secp256r1]},"])

    def test_policy_restricts_to_openssl_lists(self):
        self.assertEqual(self.changes("main.go", "\tCurvePreferences: []tls.CurveID{tls.X25519},\n",
                                      prefer="SecP384r1MLKEM1024"), [])
        [c] = self.changes("nginx.conf", "ssl_ecdh_curve X25519;\n", prefer="SecP384r1MLKEM1024")
        self.assertEqual(c.new, ['ssl_ecdh_curve "SecP384r1MLKEM1024:X25519MLKEM768 / '
                                 'X25519:P-256";'])

    def test_multi_line_change_keeps_line_numbers(self):
        text = "a: 1\ncurvePreferences:\n  - CurveP256\nb: 2\n"
        [c] = self.changes("dynamic.yml", text)
        self.assertEqual((c.start_line, c.end_line), (2, 3))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "dynamic.yml").write_text(text)
            autofix.apply_changes(Path(tmp), [c])
            self.assertEqual((Path(tmp) / "dynamic.yml").read_text(),
                             "a: 1\ncurvePreferences:\n  - X25519MLKEM768\n  - X25519\n"
                             "  - CurveP256\nb: 2\n")

    def test_apply_refuses_a_changed_file(self):
        [c] = self.changes("nginx.conf", "ssl_ecdh_curve X25519;\n")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "nginx.conf").write_text("ssl_ecdh_curve P-256;\n")
            with self.assertRaises(ValueError):
                autofix.apply_changes(Path(tmp), [c])


class ProposeTest(InRepo):
    KEY = "nginx-broken-old-curves"

    def setUp(self):
        super().setUp()
        self.cfg = example_config(self.KEY)
        self.result = failed_result(EXAMPLES[self.KEY]["checks"])

    def passing(self, cfg, suffix):
        # The relocated copy has the fix applied and lives elsewhere.
        self.assertNotEqual(cfg.source_root, self.cfg.source_root)
        fixed = (cfg.server.context / "nginx.conf").read_text()
        self.assertIn('ssl_ecdh_curve "X25519MLKEM768 / X25519:secp384r1:P-256";', fixed)
        return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})

    def test_verified(self):
        fixes = autofix.propose(self.cfg, self.result, self.passing)
        self.assertEqual(fixes["status"], "verified")
        self.assertEqual(fixes["changes"][0]["template"], "nginx-ssl-ecdh-curve")
        report = "\n".join(autofix.render(fixes))
        self.assertIn("### 🔧 Verified fix", report)
        self.assertIn("```diff", report)

    def test_not_verified_when_still_failing_or_worse(self):
        def still_failing(cfg, suffix):
            checks = dict(EXAMPLES[self.KEY]["checks"])
            checks["server.fallback"] = "fail"  # passed before
            return failed_result(checks)
        fixes = autofix.propose(self.cfg, self.result, still_failing)
        self.assertEqual(fixes["status"], "not-verified")
        report = "\n".join(autofix.render(fixes))
        self.assertIn("### No verified fix", report)
        self.assertIn("got worse: `server.fallback`", report)
        self.assertIn("not verified as a fix; do not apply blindly", report)

    def test_flat_list_is_the_second_attempt(self):
        seen = []

        def tuples_rejected(cfg, suffix):
            fixed = (cfg.server.context / "nginx.conf").read_text()
            seen.append(fixed)
            if " / " in fixed:
                raise pqassay.InfraError("the application container exited during start-up")
            return self.passing_flat()
        fixes = autofix.propose(self.cfg, self.result, tuples_rejected)
        self.assertEqual(len(seen), 2)
        self.assertEqual((fixes["status"], fixes["attempt"]), ("verified", 2))
        self.assertEqual(fixes["changes"][0]["new"],
                         ['        ssl_ecdh_curve "X25519MLKEM768:X25519:secp384r1:P-256";'])
        self.assertIn("one plain list", fixes["changes"][0]["explanation"])
        self.assertNotIn("alternative", fixes["changes"][0])

    def passing_flat(self):
        return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})

    def test_infrastructure_error_is_not_verified(self):
        def broken(cfg, suffix):
            raise pqassay.InfraError("docker build failed:\nlog")
        fixes = autofix.propose(self.cfg, self.result, broken)
        self.assertEqual(fixes["status"], "not-verified")
        self.assertIn("docker build failed", fixes["message"])

    def test_skipped_without_enough_time(self):
        fixes = autofix.propose(self.cfg, self.result, self.fail_if_called,
                                time_left=lambda: 60.0, estimated_run_s=100.0)
        self.assertEqual(fixes["status"], "skipped")
        self.assertIn("timeout-minutes", fixes["message"])

    def fail_if_called(self, cfg, suffix):
        self.fail("verification must not run")

    def test_nothing_to_change_and_not_needed(self):
        cfg = example_config("broken-tls12-only")
        fixes = autofix.propose(cfg, failed_result(EXAMPLES["broken-tls12-only"]["checks"]),
                                self.fail_if_called)
        self.assertEqual(fixes["status"], "none")
        self.assertEqual(autofix.propose(self.cfg, {"overall": "pass", "checks": []},
                                         self.fail_if_called), {"status": "not-needed"})

    def test_checks_that_stop_applying(self):
        before = failed_result({"client.policy-group": "fail",
                                "client.hybrid-share-validation": "pass"})
        verified, outcome = autofix.judge(before, failed_result({"client.policy-group": "pass"}))
        self.assertTrue(verified)
        self.assertIn({"id": "client.hybrid-share-validation", "before": "pass", "after": None},
                      outcome)
        before["checks"][1]["status"] = "warn"
        self.assertFalse(autofix.judge(before, failed_result({"client.policy-group": "pass"}))[0])

    def test_report_cannot_be_broken_out_of(self):
        fixes = {"status": "verified", "patch": "+x ``````` y\n",
                 "changes": [{"path": "a`b/c", "start_line": 1, "explanation": "e"}],
                 "verification": {"overall": "pass", "checks": []}}
        report = autofix.render(fixes)
        self.assertIn("````````diff", report)
        self.assertIn("`a?b/c`", "\n".join(report))


class SuggestTest(unittest.TestCase):
    CHANGE = {"path": "conf/nginx.conf", "start_line": 3, "end_line": 3,
              "old": ["ssl_ecdh_curve X25519;"], "new": ['ssl_ecdh_curve "x ``` y";'],
              "template": "nginx-ssl-ecdh-curve", "explanation": "why"}

    def result(self, **change):
        return {"overall": "fail", "fixes": {"status": "verified",
                                             "changes": [{**self.CHANGE, **change}]}}

    def test_only_verified_fixes_with_safe_paths(self):
        self.assertEqual(len(suggest.valid_changes(self.result())), 1)
        for bad in ({"path": "/etc/passwd"}, {"path": "a/../../b"}, {"path": "a\\b"},
                    {"start_line": 0}, {"end_line": 1}, {"new": "text"}):
            with self.subTest(bad=bad):
                self.assertEqual(suggest.valid_changes(self.result(**bad)), [])
        unverified = self.result()
        unverified["fixes"]["status"] = "not-verified"
        self.assertEqual(suggest.valid_changes(unverified), [])

    def test_suggestion_fence_is_longer_than_any_backtick_run(self):
        body = suggest.suggestion_body(self.CHANGE)
        self.assertTrue(body.startswith(suggest.MARKER_PREFIX))
        self.assertIn("\n````suggestion\nssl_ecdh_curve \"x ``` y\";\n````\n", body)

    def run_main(self, result, api):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps(result))
            env = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "5",
                   "HEAD_SHA": "a" * 40}
            with mock.patch.dict(os.environ, env), mock.patch.object(suggest.comment, "api", api), \
                    mock.patch("builtins.print") as printed:
                self.assertEqual(suggest.main(["suggest.py", str(path)]), 0)
            return [" ".join(map(str, c.args)) for c in printed.call_args_list]

    def test_posts_once_and_skips_duplicates(self):
        posted = []

        def api(method, url, token, body=None):
            if method == "GET":
                return [] if "page=2" in url else [{"body": marker + "\nold"} for marker in seen]
            posted.append((url, body))
            return {}
        seen = []
        self.run_main(self.result(), api)
        self.assertEqual(len(posted), 1)
        url, body = posted[0]
        self.assertTrue(url.endswith("/repos/o/r/pulls/5/comments"))
        self.assertEqual((body["path"], body["line"], body["side"], body["commit_id"]),
                         ("conf/nginx.conf", 3, "RIGHT", "a" * 40))
        self.assertNotIn("start_line", body)
        seen.append(suggest.marker(self.CHANGE))
        self.run_main(self.result(), api)
        self.assertEqual(len(posted), 1)

    def test_line_outside_the_diff_is_a_notice(self):
        def api(method, url, token, body=None):
            if method == "GET":
                return []
            raise urllib.error.HTTPError(url, 422, "Unprocessable", {}, None)
        out = self.run_main(self.result(path="x\n::set-output name=a::b"), api)
        self.assertTrue(any("not part of this pull request's diff" in line for line in out))
        self.assertFalse(any("\n::" in line for line in out))

    def test_multi_line_range(self):
        posted = []

        def api(method, url, token, body=None):
            if method == "GET":
                return []
            posted.append(body)
            return {}
        self.run_main(self.result(start_line=2, end_line=4), api)
        self.assertEqual((posted[0]["start_line"], posted[0]["line"]), (2, 4))


class ForkCommentTest(unittest.TestCase):
    def test_verified_fix_is_mentioned_without_any_text_from_the_artifact(self):
        result = {"overall": "fail", "checks": [{"id": "server.interop", "status": "fail"}],
                  "fixes": {"status": "verified", "patch": "@someone evil"}}
        status = fork_comment.fix_status(result)
        overall, pairs = fork_comment.checked_values(result)
        body = fork_comment.render(overall, pairs, "https://example.invalid/run", status)
        self.assertIn("verified it by rebuilding", body)
        self.assertNotIn("evil", body)
        result["fixes"]["status"] = "bogus"
        self.assertIsNone(fork_comment.fix_status(result))


if __name__ == "__main__":
    unittest.main()
