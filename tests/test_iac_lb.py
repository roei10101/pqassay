"""Tests for checks/iac_lb.py and the load-balancer.tls-policy check. No Docker."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import iac_lb  # noqa: E402
import pqassay  # noqa: E402

PQ = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"


class ScanTest(unittest.TestCase):
    def scan(self, files: dict[str, str]):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_text(text, encoding="utf-8")
            return [(l.path, l.line, l.policy, l.explicit, l.status)
                    for l in iac_lb.scan(root)]

    def test_policy_names(self):
        for name, status in ((PQ, "pq"),
                             ("ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09", "pq"),
                             ("ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07", "pq"),
                             ("ELBSecurityPolicy-TLS13-1-2-2021-06", "classical"),
                             ("ELBSecurityPolicy-2016-08", "classical"),
                             ("ELBSecurityPolicy-FS-1-2-Res-2020-10", "classical"),
                             ("not-a-policy", "unknown")):
            with self.subTest(name=name):
                self.assertEqual(iac_lb.Listener("a", 1, "k", name, True).status, status)

    def test_terraform(self):
        tf = (
            'resource "aws_lb_listener" "a" {\n'
            '  protocol = "HTTPS"\n'
            '  default_action {\n'
            '    type = "forward"\n'
            '    ssl_policy = "ignored: nested block"\n'
            '  }\n'
            '}\n'
            'resource "aws_alb_listener" "b" {\n'
            '  protocol   = "TLS" # NLB\n'
            f'  ssl_policy = "{PQ}"\n'
            '}\n'
            'resource "aws_lb_listener" "c" {\n'
            '  protocol   = var.protocol\n'
            '  ssl_policy = local.policy\n'
            '}\n'
            'resource "aws_lb_listener" "d" {\n'
            '  protocol = "HTTP"\n'
            '}\n'
            'resource "aws_lb_listener" "e" {\n'
            '  description = "has a { brace"\n'
            '  protocol = "HTTPS"\n'
            '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
            '}\n')
        self.assertEqual(self.scan({"main.tf": tf}), [
            ("main.tf", 1, iac_lb.DEFAULT_POLICY, False, "classical"),
            ("main.tf", 8, PQ, True, "pq"),
            ("main.tf", 12, None, True, "unknown"),
            ("main.tf", 19, "ELBSecurityPolicy-TLS13-1-2-2021-06", True, "classical")])

    def test_cloudformation_yaml_and_json(self):
        yaml_text = (
            "Resources:\n"
            "  Front:\n"
            "    Type: AWS::ElasticLoadBalancingV2::LoadBalancer\n"
            "  Https:\n"
            "    Properties:\n"
            "      Protocol: HTTPS\n"
            "    Type: 'AWS::ElasticLoadBalancingV2::Listener'\n"
            "  Tls:\n"
            "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
            "    Properties:\n"
            "      Protocol: TLS\n"
            f"      SslPolicy: {PQ}  # recommended\n"
            "  Ref:\n"
            "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
            "    Properties:\n"
            "      Protocol: HTTPS\n"
            "      SslPolicy: !Ref Policy\n"
            "  Http:\n"
            "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
            "    Properties:\n"
            "      Protocol: HTTP\n")
        json_text = json.dumps({"Resources": {"L": {
            "Type": "AWS::ElasticLoadBalancingV2::Listener",
            "Properties": {"Protocol": "HTTPS", "SslPolicy": {"Ref": "Policy"}}}}}, indent=1)
        self.assertEqual(self.scan({"stack.yaml": yaml_text, "stack.json": json_text}), [
            ("stack.json", 3, None, True, "unknown"),
            ("stack.yaml", 4, iac_lb.DEFAULT_POLICY, False, "classical"),
            ("stack.yaml", 8, PQ, True, "pq"),
            ("stack.yaml", 13, None, True, "unknown")])

    def test_kubernetes_annotations(self):
        text = ("kind: Ingress\nmetadata:\n  name: plain\n---\n"
                "kind: Ingress\nmetadata:\n  name: tls\n  annotations:\n"
                "    alb.ingress.kubernetes.io/certificate-arn: arn:x\n---\n"
                "kind: Service\nmetadata:\n  name: nlb\n  annotations:\n"
                f"    service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy: \"{PQ}\"\n")
        self.assertEqual(self.scan({"k8s/app.yaml": text}), [
            ("k8s/app.yaml", 9, iac_lb.DEFAULT_POLICY, False, "classical"),
            ("k8s/app.yaml", 15, PQ, True, "pq")])

    def test_google_cloud_ssl_policies(self):
        tf = (
            'resource "google_compute_ssl_policy" "unset" {\n'
            '  name    = "unset"\n'
            '  profile = "MODERN"\n'
            '}\n'
            'resource "google_compute_ssl_policy" "deferred" {\n'
            '  post_quantum_key_exchange = "DEFERRED"\n'
            '}\n'
            'resource "google_compute_region_ssl_policy" "enabled" {\n'
            '  region                    = "europe-west1"\n'
            '  post_quantum_key_exchange = "ENABLED" # explicit\n'
            '}\n'
            'resource "google_compute_ssl_policy" "variable" {\n'
            '  post_quantum_key_exchange = var.pq\n'
            '}\n'
            'resource "google_compute_target_https_proxy" "no_policy" {\n'
            '  name = "p"\n'
            '}\n')
        self.assertEqual(self.scan({"lb.tf": tf}), [
            ("lb.tf", 1, "DEFAULT", False, "pq"),
            ("lb.tf", 5, "DEFERRED", True, "classical"),
            ("lb.tf", 8, "ENABLED", True, "pq"),
            ("lb.tf", 12, None, True, "unknown"),
        ])
        deferred = iac_lb.Listener("a", 1, "k", "DEFERRED", True, "", "gcp")
        self.assertIn("until October 2027", deferred.describe())
        self.assertIn("on by default since October 2026",
                      iac_lb.Listener("a", 1, "k", "DEFAULT", False, "", "gcp").describe())

    def test_skipped_files(self):
        tf = 'resource "aws_lb_listener" "a" {\n  protocol = "HTTPS"\n}\n'
        self.assertEqual(self.scan({".terraform/modules/x/main.tf": tf,
                                    "node_modules/m/main.tf": tf,
                                    "notes.txt": tf,
                                    "broken.json": "{not json"}), [])

    def test_repository_text_is_made_safe(self):
        tf = ('resource "aws_lb_listener" "x<img src=y>" {\n'
              '  protocol = "HTTPS"\n'
              '  ssl_policy = "<b>bad</b>"\n'
              '}\n')
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "a.tf").write_text(tf)
            [listener] = iac_lb.scan(Path(tmp))
        self.assertNotIn("<", listener.kind + (listener.policy or ""))
        self.assertEqual(listener.status, "unknown")


class CheckTest(unittest.TestCase):
    def run_pqassay(self, files: dict[str, str], strict=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config = "version: 0\n" + ("strict: true\n" if strict else "") + \
                     "load-balancers:\n  path: infra\n"
            files = {"pqassay.yml": config, **files}
            (root / "infra").mkdir()
            for name, text in files.items():
                (root / name).write_text(text)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = pqassay.main(["--config", str(root / "pqassay.yml"),
                                     "--json-out", str(root / "r.json")])
            return code, json.loads((root / "r.json").read_text())

    def test_default_policy_fails_without_docker(self):
        tf = 'resource "aws_lb_listener" "a" {\n  protocol = "HTTPS"\n}\n'
        code, result = self.run_pqassay({"infra/a.tf": tf})
        self.assertEqual(code, 1)
        [check] = result["checks"]
        self.assertEqual((check["id"], check["status"]), ("load-balancer.tls-policy", "fail"))
        self.assertIn("default ELBSecurityPolicy-2016-08", check["details"])
        self.assertEqual(check["probe"]["listeners"][0]["path"], "infra/a.tf")

    def test_google_cloud_deferred_fails_with_its_own_advice(self):
        tf = ('resource "google_compute_ssl_policy" "a" {\n'
              '  post_quantum_key_exchange = "DEFERRED"\n}\n'
              'resource "aws_lb_listener" "b" {\n'
              '  protocol   = "HTTPS"\n'
              '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n')
        code, result = self.run_pqassay({"infra/a.tf": tf})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (1, "fail"))
        self.assertIn("1 of 2 load balancer TLS setting(s)", check["summary"])
        self.assertIn('set it to "ENABLED"', check["details"])
        self.assertNotIn("-PQ-<date>", check["details"])  # no AWS advice for a PQ AWS policy
        self.assertEqual([l["provider"] for l in check["probe"]["listeners"]], ["gcp", "aws"])

    def test_nothing_found_warns_and_strict_fails(self):
        self.assertEqual(self.run_pqassay({})[1]["checks"][0]["status"], "warn")
        code, result = self.run_pqassay({}, strict=True)
        self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))

    def test_config_errors(self):
        for section, message in (("load-balancers:\n  path: missing\n", "not a directory"),
                                 ("load-balancers:\n  path: ..\n", "must be inside"),
                                 ("load-balancers:\n  paht: .\n", "did you mean 'path'")):
            with self.subTest(section=section), tempfile.TemporaryDirectory() as tmp:
                sub = Path(tmp) / "repo"
                sub.mkdir()
                (sub / "pqassay.yml").write_text("version: 0\n" + section)
                with self.assertRaisesRegex(pqassay.ConfigError, message):
                    pqassay.load_config(sub / "pqassay.yml")


if __name__ == "__main__":
    unittest.main()
