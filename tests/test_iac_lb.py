"""Tests for checks/iac_lb.py and the load-balancer.tls-policy check. No Docker."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
import unittest.mock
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

    def test_listener_with_a_variable_protocol_and_a_certificate(self):
        # Only HTTPS and TLS listeners take a certificate, so a listener whose
        # protocol is a variable but that has one ends TLS: without a policy,
        # the default applies. Without a certificate it is left out.
        tf = ('resource "aws_lb_listener" "https" {\n'
              '  protocol        = var.listener_protocol\n'
              '  certificate_arn = aws_acm_certificate.site.arn\n'
              '}\n'
              'resource "aws_lb_listener" "plain" {\n'
              '  protocol = var.listener_protocol\n'
              '}\n')
        cfn = ("Resources:\n"
               "  Https:\n"
               "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
               "    Properties:\n"
               "      Protocol: !Ref Protocol\n"
               "      Certificates:\n"
               "        - CertificateArn: !Ref Certificate\n")
        cfn_json = json.dumps({"Resources": {"L": {
            "Type": "AWS::ElasticLoadBalancingV2::Listener",
            "Properties": {"Protocol": {"Ref": "Protocol"},
                           "Certificates": [{"CertificateArn": {"Ref": "C"}}]}}}}, indent=1)
        self.assertEqual(self.scan({"main.tf": tf, "stack.yaml": cfn, "stack.json": cfn_json}), [
            ("main.tf", 1, iac_lb.DEFAULT_POLICY, False, "classical"),
            ("stack.json", 3, iac_lb.DEFAULT_POLICY, False, "classical"),
            ("stack.yaml", 2, iac_lb.DEFAULT_POLICY, False, "classical")])

    def test_kubernetes_https_by_listen_ports(self):
        # Certificate discovery: no certificate-arn annotation, an HTTPS
        # listener from listen-ports, so the default policy applies.
        text = ("apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n"
                "  annotations:\n"
                "    alb.ingress.kubernetes.io/scheme: internet-facing\n"
                "    alb.ingress.kubernetes.io/listen-ports: '[{\"HTTP\": 80}, {\"HTTPS\": 443}]'\n"
                "spec:\n  ingressClassName: alb\n  tls:\n    - hosts:\n        - www.example.com\n"
                "---\n"
                "kind: Ingress\nmetadata:\n  name: http-only\n  annotations:\n"
                "    alb.ingress.kubernetes.io/listen-ports: '[{\"HTTP\": 80}]'\n")
        self.assertEqual(self.scan({"ingress.yaml": text}), [
            ("ingress.yaml", 7, iac_lb.DEFAULT_POLICY, False, "classical")])

    def test_kubernetes_ingress_class_params_policy_wins(self):
        # spec.sslPolicy of IngressClassParams overrides the ssl-policy
        # annotation of every Ingress of its class, also across files.
        classes = ("apiVersion: elbv2.k8s.aws/v1beta1\nkind: IngressClassParams\n"
                   "metadata:\n  name: shared\nspec:\n"
                   "  sslPolicy: ELBSecurityPolicy-TLS13-1-2-2021-06\n"
                   "---\n"
                   "apiVersion: networking.k8s.io/v1\nkind: IngressClass\nmetadata:\n"
                   "  name: alb-shared\nspec:\n  controller: ingress.k8s.aws/alb\n"
                   "  parameters:\n    apiGroup: elbv2.k8s.aws\n    kind: IngressClassParams\n"
                   "    name: shared\n")
        ingress = ("kind: Ingress\nmetadata:\n  name: web\n  annotations:\n"
                   f"    alb.ingress.kubernetes.io/ssl-policy: {PQ}\n"
                   "    alb.ingress.kubernetes.io/certificate-arn: arn:x\n"
                   "spec:\n  ingressClassName: alb-shared\n"
                   "---\n"
                   "kind: Ingress\nmetadata:\n  name: other\n  annotations:\n"
                   f"    alb.ingress.kubernetes.io/ssl-policy: {PQ}\n"
                   "spec:\n  ingressClassName: alb\n")
        self.assertEqual(self.scan({"classes.yaml": classes, "web/ingress.yaml": ingress}), [
            ("classes.yaml", 6, "ELBSecurityPolicy-TLS13-1-2-2021-06", True, "classical"),
            ("web/ingress.yaml", 5, "ELBSecurityPolicy-TLS13-1-2-2021-06", True, "classical"),
            ("web/ingress.yaml", 14, PQ, True, "pq")])

    def test_terraform_alb_module_listeners(self):
        tf = ('module "alb" {\n'
              '  source  = "terraform-aws-modules/alb/aws"\n'
              '  version = "~> 10.0"\n'
              '  listeners = {\n'
              '    http-redirect = {\n'
              '      port     = 80\n'
              '      protocol = "HTTP"\n'
              '      redirect = {\n'
              '        port        = "443"\n'
              '        protocol    = "HTTPS"  # where it redirects, not a listener\n'
              '        status_code = "HTTP_301"\n'
              '      }\n'
              '    }\n'
              '    https = {\n'
              '      port            = 443\n'
              '      protocol        = "HTTPS"\n'
              '      certificate_arn = "arn:x"\n'
              '      forward = {\n'
              '        target_group_key = "app"\n'
              '      }\n'
              '    }\n'
              '    tls-pq = {\n'
              '      protocol   = "TLS"\n'
              f'      ssl_policy = "{PQ}"\n'
              '    }\n'
              '  }\n'
              '}\n'
              'module "other" {\n'
              '  source    = "terraform-aws-modules/alb/aws"\n'
              '  listeners = var.listeners\n'
              '}\n'
              'module "unrelated" {\n'
              '  source    = "./modules/web"\n'
              '  listeners = { https = { protocol = "HTTPS" } }\n'
              '}\n')
        self.assertEqual(self.scan({"alb.tf": tf}), [
            ("alb.tf", 14, iac_lb.ALB_MODULE_DEFAULT_POLICY, False, "classical"),
            ("alb.tf", 22, PQ, True, "pq"),
            ("alb.tf", 28, None, True, "unknown")])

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

    def azure(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                (root / name).write_text(text, encoding="utf-8")
            return [(l.path, l.line, l.policy, l.groups, l.explicit, l.status, l.raw)
                    for l in iac_lb.scan(root) if l.provider == "azure"]

    def test_azure_policies_and_groups(self):
        def status(policy, groups=None):
            return iac_lb.Listener("a", 1, "k", policy, True, "", "azure", groups).status
        self.assertEqual(status("Standard"), "pq")
        self.assertEqual(status("Enhanced"), "pq")
        self.assertEqual(status("Custom", ("X25519MLKEM768", "X25519")), "pq")
        self.assertEqual(status("Custom", ("SecP384r1MLKEM1024",)), "pq")
        self.assertEqual(status("Custom", ("X25519", "prime256v1")), "classical")
        self.assertEqual(status("Custom", ()), "classical")
        self.assertEqual(status("Custom", None), "unknown")
        self.assertEqual(status(None), "unknown")
        enhanced = iac_lb.Listener("a", 1, "k", "Enhanced", True, "", "azure").describe()
        self.assertIn("SecP256r1MLKEM768 only", enhanced)
        no_x25519 = iac_lb.Listener("a", 1, "k", "Custom", True, "", "azure",
                                    ("SecP384r1MLKEM1024",)).describe()
        self.assertIn("without X25519MLKEM768", no_x25519)
        self.assertIn("Standard applies", iac_lb.Listener(
            "a", 1, "k", "Standard", False, "", "azure").describe())

    def test_azure_bicep(self):
        bicep = (
            "param groupPolicy string = 'Standard'\n"
            "resource profile 'Microsoft.Cdn/profiles@2026-07-01' = {\n"          # 2
            "  name: 'fd'\n"
            "  resource child 'customDomains@2026-07-01' = {\n"                    # 4
            "    name: 'www'\n"
            "    properties: {\n"
            "      tlsSettings: {\n"
            "        serverTlsGroupPolicy: 'Custom'\n"
            "        serverTlsGroups: [\n"
            "          'X25519'\n"
            "          'prime256v1' // classical only\n"
            "        ]\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
            "resource api 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = {\n"  # 17
            "  name: 'api-${uniqueString(resourceGroup().id)}'\n"
            "  properties: { tlsSettings: { serverTlsGroupPolicy: groupPolicy } }\n"
            "}\n"
            "resource plain 'microsoft.cdn/profiles/customdomains@2025-04-15' = {\n"  # 21
            "  properties: { hostName: 'plain.example.com' }\n"
            "}\n"
            "resource old 'Microsoft.Cdn/profiles/customDomains@2026-07-01' existing = {\n"
            "  name: 'old'\n"
            "}\n"
            "resource enh 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = [for d in ds: {\n"
            "  properties: { tlsSettings: { serverTlsGroupPolicy: 'Enhanced' } }\n"  # 27
            "}]\n"
            "resource store 'Microsoft.Storage/storageAccounts@2023-01-01' = {\n"
            "  properties: { serverTlsGroupPolicy: 'Custom' }\n"
            "}\n")
        self.assertEqual(self.azure({"main.bicep": bicep}), [
            ("main.bicep", 4, "Custom", ("X25519", "prime256v1"), True, "classical", ""),
            ("main.bicep", 17, None, None, True, "unknown", "groupPolicy"),
            ("main.bicep", 21, "Standard", None, False, "pq", ""),
            ("main.bicep", 27, "Enhanced", None, True, "pq", ""),
        ])

    def test_azure_arm_template(self):
        arm = json.dumps({
            "$schema": "https://schema.management.azure.com/schemas/2019-04-01/"
                       "deploymentTemplate.json#",
            "resources": [
                {"type": "Microsoft.Cdn/profiles", "name": "fd", "resources": [
                    {"type": "customDomains", "name": "www", "properties": {"tlsSettings": {
                        "serverTlsGroupPolicy": "custom", "serverTlsGroups": ["x25519"]}}}]},
                {"type": "Microsoft.Cdn/profiles/customDomains",
                 "name": "[format('{0}/api', 'fd')]",
                 "properties": {"tlsSettings": {"serverTlsGroupPolicy": "[parameters('p')]"}}},
                {"type": "Microsoft.Cdn/profiles/customDomains", "name": "fd/groups",
                 "properties": {"tlsSettings": {"serverTlsGroupPolicy": "Custom",
                                                "serverTlsGroups": "[variables('g')]"}}},
                {"type": "Microsoft.Cdn/profiles/customDomains", "name": "fd/plain",
                 "properties": {"hostName": "plain.example.com"}},
            ]}, indent=2)
        found = self.azure({"azuredeploy.json": arm})
        self.assertEqual([f[2:] for f in found], [
            ("Custom", ("X25519",), True, "classical", ""),
            (None, None, True, "unknown", "parameters(?p?)?"),
            ("Custom", None, True, "unknown", "variables(?g?)?"),
            ("Standard", None, False, "pq", ""),
        ])
        lines = arm.splitlines()
        for f in found:
            self.assertIn("customDomains", lines[f[1] - 1])
        # languageVersion 2.0: resources by symbolic name
        arm2 = json.dumps({"languageVersion": "2.0", "resources": {"d": {
            "type": "Microsoft.Cdn/profiles/customDomains", "name": "fd/d",
            "properties": {"tlsSettings": {"serverTlsGroupPolicy": "Enhanced"}}}}})
        self.assertEqual([f[5] for f in self.azure({"main.json": arm2})], ["pq"])

    def test_azure_terraform(self):
        tf = (
            'resource "azurerm_cdn_frontdoor_custom_domain" "www" {\n'
            '  host_name = "www.example.com"\n'
            '}\n'
            'resource "azapi_resource" "api" {\n'
            '  type      = "Microsoft.Cdn/profiles/customDomains@2026-10-01"\n'
            '  body = {\n'
            '    properties = {\n'
            '      tlsSettings = {\n'
            '        serverTlsGroupPolicy = "Custom"\n'
            '        serverTlsGroups      = ["SecP384r1MLKEM1024", "secp384r1"]\n'
            '      }\n'
            '    }\n'
            '  }\n'
            '}\n'
            'resource "azapi_resource" "var" {\n'
            '  type = "Microsoft.Cdn/profiles/customDomains@2026-10-01"\n'
            '  body = { properties = { tlsSettings = { serverTlsGroupPolicy = var.p } } }\n'
            '}\n'
            'resource "azapi_resource" "storage" {\n'
            '  type = "Microsoft.Storage/storageAccounts@2023-01-01"\n'
            '}\n')
        self.assertEqual(self.azure({"fd.tf": tf}), [
            ("fd.tf", 1, "Standard", None, False, "pq", ""),
            ("fd.tf", 4, "Custom", ("SecP384r1MLKEM1024", "secp384r1"), True, "pq", ""),
            ("fd.tf", 15, None, None, True, "unknown", "var.p"),
        ])

    def kubernetes(self, files):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                (root / name).write_text(text, encoding="utf-8")
            return [(l.path, l.line, l.provider, l.groups, l.status)
                    for l in iac_lb.scan(root) if l.provider in iac_lb.K8S_SETTINGS]

    def test_kubernetes_ingress_and_gateways(self):
        manifests = (
            "apiVersion: v1\n"
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: ingress-nginx-controller\n"
            "data:\n"
            "  ssl-ecdh-curve: \"X25519:prime256v1\"\n"          # 6
            "---\n"
            "apiVersion: gateway.envoyproxy.io/v1alpha1\n"
            "kind: ClientTrafficPolicy\n"
            "metadata:\n"
            "  name: client-tls\n"
            "spec:\n"
            "  tls:\n"
            "    ecdhCurves:\n"                                   # 14
            "      - X25519\n"
            "      - P-256  # classical\n"
            "---\n"
            "apiVersion: traefik.io/v1alpha1\n"
            "kind: TLSOption\n"
            "metadata:\n"
            "  name: default\n"
            "spec:\n"
            "  curvePreferences: [X25519MLKEM768, CurveP256]\n"   # 23
            "---\n"
            "kind: IstioOperator\n"
            "spec:\n"
            "  meshConfig:\n"
            "    tlsDefaults:\n"
            "      ecdhCurves:\n"                                 # 29
            "      - \"{{ .Values.curves }}\"\n")
        values = ("controller:\n"
                  "  config:\n"
                  "    ssl-ecdh-curve: auto\n"                    # the default: not reported
                  "meshConfig:\n"
                  "  tlsDefaults:\n"
                  "    ecdhCurves: ['X25519MLKEM768', X25519]\n"  # 6
                  "cluster:\n"
                  "  ecdhCurves: [X25519]\n")                     # unknown owner: skipped
        self.assertEqual(self.kubernetes({"all.yaml": manifests, "values.yaml": values}), [
            ("all.yaml", 6, "ingress-nginx", ("X25519", "prime256v1"), "classical"),
            ("all.yaml", 14, "envoy-gateway", ("X25519", "P-256"), "classical"),
            ("all.yaml", 23, "traefik", ("X25519MLKEM768", "CurveP256"), "pq"),
            ("all.yaml", 29, "istio", None, "unknown"),
            ("values.yaml", 6, "istio", ("X25519MLKEM768", "X25519"), "pq"),
        ])

    def test_kubernetes_tls12_caps_fail_whatever_the_list(self):
        # Post-quantum key exchange needs TLS 1.3: a hybrid group list next to
        # a TLS 1.2 maximum gives classical key exchange only.
        manifests = (
            "kind: ConfigMap\n"
            "metadata:\n"
            "  name: ingress-nginx-controller\n"
            "data:\n"
            "  ssl-ecdh-curve: \"X25519MLKEM768:X25519\"\n"   # 5
            "  ssl-protocols: \"TLSv1.2\"\n"                  # 6
            "---\n"
            "kind: TLSOption\n"
            "metadata:\n"
            "  name: default\n"
            "spec:\n"
            "  maxVersion: VersionTLS12\n"                      # 12
            "  curvePreferences: [X25519MLKEM768, X25519]\n"    # 13
            "---\n"
            "kind: ClientTrafficPolicy\n"
            "metadata:\n"
            "  name: client-tls\n"
            "spec:\n"
            "  tls:\n"
            "    maxVersion: \"1.2\"\n"                       # 20
            "---\n"
            "kind: Gateway\n"
            "metadata:\n"
            "  name: public\n"
            "spec:\n"
            "  servers:\n"
            "  - tls:\n"
            "      mode: SIMPLE\n"
            "      maxProtocolVersion: TLSV1_2\n")              # 29
        allowed = ("data:\n"
                   "  ssl-protocols: \"TLSv1.2 TLSv1.3\"\n"
                   "spec:\n"
                   "  maxVersion: VersionTLS13\n"
                   "  tls:\n"
                   "    maxVersion: \"{{ .Values.max }}\"\n"
                   "  maxProtocolVersion: TLS_AUTO\n"
                   "other:\n"
                   "  maxVersion: \"1.2\"\n")  # not a ClientTrafficPolicy: not Envoy Gateway
        self.assertEqual(self.kubernetes({"caps.yaml": manifests, "ok.yaml": allowed}), [
            ("caps.yaml", 5, "ingress-nginx", ("X25519MLKEM768", "X25519"), "pq"),
            ("caps.yaml", 6, "ingress-nginx", None, "classical"),
            ("caps.yaml", 12, "traefik", None, "classical"),
            ("caps.yaml", 13, "traefik", ("X25519MLKEM768", "X25519"), "pq"),
            ("caps.yaml", 20, "envoy-gateway", None, "classical"),
            ("caps.yaml", 29, "istio", None, "classical"),
        ])
        capped = [l for l in iac_lb._k8s_gateways(manifests, "caps.yaml") if l.version_cap]
        self.assertIn("nothing newer than TLS 1.2", capped[0].describe())
        self.assertEqual(capped[0].kind, "Kubernetes ConfigMap ingress-nginx-controller "
                                         "(ssl-protocols TLSv1.2)")

    def test_kubernetes_hybrid_names_and_templates(self):
        def status(provider, groups):
            return iac_lb.Listener("a", 1, "k", None, True, "", provider, groups).status
        self.assertEqual(status("ingress-nginx", ("SecP256r1MLKEM768", "prime256v1")), "pq")
        self.assertEqual(status("envoy-gateway", ("X25519",)), "classical")
        self.assertEqual(status("traefik", None), "unknown")
        found = self.kubernetes({"a.yaml": "data:\n  ssl-ecdh-curve: {{ .Values.curve }}\n",
                                 "b.yaml": "data:\n  ssl-ecdh-curve: $CURVES\n"})
        self.assertEqual([f[4] for f in found], ["unknown", "unknown"])
        broken = iac_lb.Listener("a", 1, "k", None, True, "", "envoy-gateway", ("X25519",))
        self.assertEqual(broken.describe(), "ClientTrafficPolicy tls.ecdhCurves X25519: no "
                         "post-quantum key exchange")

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


    def test_commented_out_settings_are_not_read(self):
        # A policy in a block comment is not in force: the one before it is.
        tf = ('resource "aws_lb_listener" "a" {\n'
              '  protocol   = "HTTPS"\n'
              '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n'
              '  /*\n'
              f'  ssl_policy = "{PQ}"\n'
              '  */\n'
              '}\n'
              '/* resource "aws_lb_listener" "old" {\n'
              '  protocol = "HTTPS"\n'
              '} */\n'
              'resource "aws_lb_listener" "b" { // HTTPS\n'
              '  protocol   = "HTTPS"\n'
              f'  ssl_policy = "{PQ}" /* was 2016-08 */\n'
              '  certificate_arn = "arn:aws:acm:x:1:certificate/a#b//c"\n'
              '}\n')
        self.assertEqual(self.scan({"lb.tf": tf}),
                         [("lb.tf", 1, "ELBSecurityPolicy-TLS13-1-2-2021-06", True, "classical"),
                          ("lb.tf", 11, PQ, True, "pq")])
        bicep = ("resource fd 'Microsoft.Cdn/profiles/customDomains@2025-06-01' = {\n"
                 "  properties: {\n"
                 "    tlsSettings: {\n"
                 "      // serverTlsGroupPolicy: 'Standard'\n"
                 "      /* serverTlsGroupPolicy: 'Standard' */\n"
                 "      serverTlsGroupPolicy: 'Custom'\n"
                 "      serverTlsGroups: [ 'X25519', 'prime256v1' ]\n"
                 "    }\n"
                 "  }\n"
                 "}\n")
        self.assertEqual([s[4] for s in self.scan({"fd.bicep": bicep})], ["classical"])

    def test_terraform_json(self):
        # CDK for Terraform writes cdk.tf.json: the same resources as .tf
        # files, in either the object or the array form.
        tf_json = json.dumps({
            "resource": {
                "aws_lb_listener": {
                    "https": {"protocol": "HTTPS", "ssl_policy": "ELBSecurityPolicy-2016-08"},
                    "pq": [{"protocol": "TLS", "ssl_policy": PQ}],
                    "plain": {"protocol": "HTTP"},
                    "var": {"protocol": "HTTPS", "ssl_policy": "${var.policy}"},
                    "nopolicy": {"protocol": "HTTPS", "certificate_arn": "arn:x"}},
                "google_compute_ssl_policy": {"deferred": {"post_quantum_key_exchange": "DEFERRED"}}},
            "module": {"alb": {"source": "terraform-aws-modules/alb/aws",
                               "listeners": {"web": {"protocol": "HTTPS"}, "http": {"port": 80}}}},
        }, indent=2)
        listeners = self.scan({"cdktf.out/stacks/app/cdk.tf.json": tf_json,
                               "array.tf.json": json.dumps(
                                   [{"resource": [{"aws_alb_listener": [{"a": [
                                       {"protocol": "HTTPS"}]}]}]}])})
        self.assertEqual(sorted(((p, pol, status) for p, _, pol, _, status in listeners),
                                key=str), sorted([
            ("array.tf.json", "ELBSecurityPolicy-2016-08", "classical"),
            ("cdktf.out/stacks/app/cdk.tf.json", None, "unknown"),
            ("cdktf.out/stacks/app/cdk.tf.json", "DEFERRED", "classical"),
            ("cdktf.out/stacks/app/cdk.tf.json", "ELBSecurityPolicy-2016-08", "classical"),
            ("cdktf.out/stacks/app/cdk.tf.json", "ELBSecurityPolicy-2016-08", "classical"),
            ("cdktf.out/stacks/app/cdk.tf.json", "ELBSecurityPolicy-TLS13-1-3-2021-06", "classical"),
            ("cdktf.out/stacks/app/cdk.tf.json", PQ, "pq")], key=str))
        # Not read as CloudFormation or ARM templates.
        self.assertEqual(self.scan({"x.tf.json": "{\"Resources\": {}}"}), [])


    def test_cloudformation_yaml_flow_mapping(self):
        yaml = ("Resources:\n"
                "  Flow:\n"
                "    Type: \"AWS::ElasticLoadBalancingV2::Listener\"\n"
                "    Properties: {Protocol: HTTPS, Port: 443, SslPolicy: ELBSecurityPolicy-2016-08,\n"
                "                 Certificates: [{CertificateArn: \"arn:x,y\"}]}\n"
                "  Pq:\n"
                "    Properties: {Protocol: TLS, SslPolicy: '" + PQ + "'}\n"
                "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
                "  Http:\n"
                "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
                "    Properties: {Protocol: HTTP, Port: 80}\n"
                "  Expression:\n"
                "    Type: AWS::ElasticLoadBalancingV2::Listener\n"
                "    Properties:\n"
                "      Protocol: HTTPS\n"
                "      SslPolicy:\n"
                "        Fn::If: [IsProd, " + PQ + ", ELBSecurityPolicy-2016-08]\n")
        self.assertEqual(self.scan({"t.yaml": yaml}),
                         [("t.yaml", 2, "ELBSecurityPolicy-2016-08", True, "classical"),
                          ("t.yaml", 6, PQ, True, "pq"),
                          ("t.yaml", 12, None, True, "unknown")])
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "t.yaml").write_text(yaml)
            unknown = iac_lb.scan(Path(tmp))[-1]
        self.assertIn("Fn::If", unknown.describe())


    def test_blank_comments_keeps_strings_and_lines(self):
        text = 'a = "x#y//z/*w*/" # c\n/* q\n r */ b // d\nc = "e\\"#" # f\n'
        blanked = iac_lb._blank_comments(text, '"', hash_comments=True)
        self.assertEqual(blanked.splitlines(),
                         ['a = "x#y//z/*w*/"    ', '    ', '      b     ', 'c = "e\\"#"    '])
        self.assertEqual(len(blanked), len(text))

    def test_comment_markers_inside_heredocs_and_templates_are_kept(self):
        # A glob in a user_data script or an ARN in a policy heredoc must not
        # open a comment that hides the listener after it.
        listener = ('resource "aws_lb_listener" "https" {\n  protocol = "HTTPS"\n'
                    '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n')
        tf = ('resource "aws_instance" "web" {\n  user_data = <<-EOT\n    #!/bin/bash\n'
              '    cp /opt/app/* /srv/   # copy\n  EOT\n}\n'
              'resource "aws_iam_policy" "p" {\n  policy = <<EOF\n'
              '{"Resource": "arn:aws:s3:::b/*"}\nEOF\n}\n'
              'locals {\n  a = "${lookup(var.m, "k/*")}"\n}\n' + listener + '/* x */\n')
        self.assertEqual(self.scan({"a.tf": tf}),
                         [("a.tf", 15, "ELBSecurityPolicy-TLS13-1-2-2021-06", True,
                           "classical")])
        multiline = "'" * 3
        bicep = (f"var script = {multiline}\ncp /a/* /b\n{multiline}\n"
                 "resource d 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = {\n"
                 "  properties: { tlsSettings: { serverTlsGroupPolicy: 'Custom', "
                 "serverTlsGroups: [ 'X25519' ] } }\n}\n// */\n")
        self.assertEqual([s[-1] for s in self.scan({"fd.bicep": bicep})], ["classical"])


class ClassicLoadBalancerTest(unittest.TestCase):
    """AWS Classic Load Balancers: TLS 1.2 at most, whatever the policy."""

    def scan(self, files: dict[str, str]):
        with tempfile.TemporaryDirectory() as tmp:
            for name, text in files.items():
                (Path(tmp) / name).write_text(text, encoding="utf-8")
            return [(l.path, l.line, l.kind, l.status) for l in iac_lb.scan(Path(tmp))
                    if l.provider == "aws-classic"]

    def test_terraform(self):
        tf = ('resource "aws_elb" "legacy" {\n'
              '  name = "legacy"\n'
              '  listener {\n'
              '    instance_port     = 8000\n'
              '    instance_protocol = "http"\n'
              '    lb_port           = 80\n'
              '    lb_protocol       = "http"\n'
              '  }\n'
              '  listener {\n'
              '    instance_port      = 8000\n'
              '    instance_protocol  = "http"\n'
              '    lb_port            = 443\n'
              '    lb_protocol        = "HTTPS"\n'
              '    ssl_certificate_id = var.cert\n'
              '  }\n'
              '  listener {\n'
              '    instance_port      = 25\n'
              '    instance_protocol  = "tcp"\n'
              '    lb_port            = 465\n'
              '    lb_protocol        = var.protocol  # with a certificate: TLS\n'
              '    ssl_certificate_id = var.cert\n'
              '  }\n'
              '}\n'
              'resource "aws_elb" "plain" {\n'
              '  listener {\n'
              '    instance_port     = 80\n'
              '    instance_protocol = "http"\n'
              '    lb_port           = 80\n'
              '    lb_protocol       = var.protocol\n'
              '  }\n'
              '}\n')
        self.assertEqual(self.scan({"main.tf": tf}), [
            ("main.tf", 9, "Terraform aws_elb.legacy port 443", "classical"),
            ("main.tf", 16, "Terraform aws_elb.legacy port 465", "classical")])
        tf_json = json.dumps({"resource": {"aws_elb": {"j": {"listener": {
            "lb_port": 443, "lb_protocol": "ssl", "instance_port": 80,
            "instance_protocol": "tcp", "ssl_certificate_id": "arn"}}}}})
        self.assertEqual(self.scan({"main.tf.json": tf_json}),
                         [("main.tf.json", 1, "Terraform aws_elb.j port 443", "classical")])

    def test_cloudformation(self):
        yaml_text = (
            "Resources:\n"
            "  Legacy:\n"
            "    Type: AWS::ElasticLoadBalancing::LoadBalancer\n"
            "    Properties:\n"
            "      Listeners:\n"
            '        - LoadBalancerPort: "80"\n'
            "          InstancePort: \"80\"\n"
            "          Protocol: HTTP\n"
            "        - LoadBalancerPort: \"443\"\n"
            "          InstancePort: \"80\"\n"
            "          InstanceProtocol: HTTPS  # not the front end\n"
            "          Protocol: HTTPS\n"
            "          SSLCertificateId: !Ref Cert\n"
            "  Back:\n"
            "    Type: AWS::ElasticLoadBalancing::LoadBalancer\n"
            "    Properties:\n"
            "      Listeners:\n"
            "        - {LoadBalancerPort: 80, InstancePort: 443, InstanceProtocol: HTTPS, "
            "Protocol: HTTP}\n"
            "  Flow:\n"
            "    Type: AWS::ElasticLoadBalancing::LoadBalancer\n"
            "    Properties:\n"
            "      Listeners: [{LoadBalancerPort: 80, Protocol: HTTP}, "
            "{LoadBalancerPort: 465, Protocol: SSL, InstanceProtocol: TCP}]\n")
        self.assertEqual(self.scan({"t.yaml": yaml_text}), [
            ("t.yaml", 9, "CloudFormation Classic Load Balancer Legacy port 443", "classical"),
            ("t.yaml", 22, "CloudFormation Classic Load Balancer Flow port 465", "classical")])
        template = json.dumps({"Resources": {"J": {
            "Type": "AWS::ElasticLoadBalancing::LoadBalancer", "Properties": {"Listeners": [
                {"LoadBalancerPort": "443", "Protocol": "HTTPS", "SSLCertificateId": "arn"},
                {"LoadBalancerPort": "80", "Protocol": "HTTP"}]}}}})
        self.assertEqual(self.scan({"t.json": template}), [
            ("t.json", 1, "CloudFormation Classic Load Balancer J port 443", "classical")])

    def test_dynamic_listener_blocks(self):
        tf = ('resource "aws_elb" "a" {\n'
              '  dynamic "listener" {\n'
              '    for_each = { for l in var.listeners : l.port => l }\n'
              '    content {\n'
              '      lb_port            = listener.value.port\n'
              '      lb_protocol        = listener.value.protocol\n'
              '      ssl_certificate_id = lookup(listener.value, "cert", null)\n'
              '    }\n'
              '  }\n'
              '}\n'
              'resource "aws_elb" "b" {\n'
              '  dynamic "listener" {\n'
              '    for_each = var.ports\n'
              '    content {\n'
              '      lb_port     = listener.value\n'
              '      lb_protocol = "https"\n'
              '    }\n'
              '  }\n'
              '  dynamic "listener" {\n'
              '    for_each = var.http_ports\n'
              '    content {\n'
              '      lb_port     = listener.value\n'
              '      lb_protocol = "http"\n'
              '    }\n'
              '  }\n'
              '}\n')
        self.assertEqual(self.scan({"main.tf": tf}), [
            ("main.tf", 2, "Terraform aws_elb.a dynamic listener", "unknown"),
            ("main.tf", 12, "Terraform aws_elb.b dynamic listener", "classical")])
        tf_json = json.dumps({"resource": {"aws_elb": {"j": {"dynamic": {"listener": {
            "for_each": "${var.l}", "content": {"lb_protocol": "SSL"}}}}}}})
        self.assertEqual(self.scan({"main.tf.json": tf_json}), [
            ("main.tf.json", 1, "Terraform aws_elb.j dynamic listener", "classical")])

    def test_elb_module(self):
        tf = ('module "elb" {\n'
              '  source  = "terraform-aws-modules/elb/aws"\n'
              '  version = "~> 4.0"\n'
              '  listener = [\n'
              '    {\n'
              '      instance_port     = 80\n'
              '      instance_protocol = "HTTP"\n'
              '      lb_port           = 80\n'
              '      lb_protocol       = "HTTP"\n'
              '    },\n'
              '    { lb_port = 443, lb_protocol = "https", instance_port = 80,'
              ' instance_protocol = "http", ssl_certificate_id = var.cert },\n'
              '    {\n'
              '      lb_port     = 8443\n'
              '      lb_protocol = local.protocol\n'
              '    },\n'
              '  ]\n'
              '}\n'
              'module "elb2" {\n'
              '  source   = "terraform-aws-modules/elb/aws"\n'
              '  listener = var.listeners\n'
              '}\n'
              'module "other" {\n'
              '  source   = "./modules/elb"\n'
              '  listener = var.listeners\n'
              '}\n')
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "main.tf").write_text(tf)
            found = [(l.line, l.kind, l.status, l.raw) for l in iac_lb.scan(Path(tmp))]
        self.assertEqual(found, [
            (11, "Terraform module.elb listener port 443", "classical", ""),
            (12, "Terraform module.elb listener port 8443", "unknown", "local.protocol"),
            (20, "Terraform module.elb2 listener", "unknown", "var.listeners")])
        tf_json = json.dumps({"module": {"m": {"source": "terraform-aws-modules/elb/aws",
                                               "listener": [{"lb_protocol": "HTTPS"},
                                                            {"lb_protocol": "HTTP"}]}}})
        self.assertEqual(self.scan({"main.tf.json": tf_json}), [
            ("main.tf.json", 1, "Terraform module.m listener", "classical")])

    def test_cloudformation_json_fn_if(self):
        template = json.dumps({"Resources": {"I": {
            "Type": "AWS::ElasticLoadBalancing::LoadBalancer", "Properties": {"Listeners": {
                "Fn::If": ["UseTls",
                           [{"LoadBalancerPort": "443", "Protocol": "HTTPS",
                             "SSLCertificateId": "arn"}],
                           [{"LoadBalancerPort": "80", "Protocol": "HTTP"}]]}}},
            "P": {"Type": "AWS::ElasticLoadBalancing::LoadBalancer", "Properties": {
                "Listeners": [{"LoadBalancerPort": "80", "Protocol": "HTTP"},
                              {"Fn::If": ["Tls", {"LoadBalancerPort": "465",
                                                  "Protocol": "SSL"},
                                          {"Ref": "AWS::NoValue"}]}]}}}})
        self.assertEqual([kind for _, _, kind, _ in self.scan({"t.json": template})], [
            "CloudFormation Classic Load Balancer I port 443",
            "CloudFormation Classic Load Balancer P port 465"])

    def test_report_and_advice(self):
        listener = iac_lb.Listener("a.tf", 1, "k", None, True, "", "aws-classic")
        self.assertEqual(listener.status, "classical")
        self.assertIn("nothing newer than TLS 1.2", listener.describe())
        self.assertIn(iac_lb.RECOMMENDED_POLICY, iac_lb.ADVICE["aws-classic"])


class ApiGatewayTest(unittest.TestCase):
    """Amazon API Gateway REST APIs and custom domain names."""

    def scan(self, files: dict[str, str]):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, text in files.items():
                (root / name).write_text(text, encoding="utf-8")
            return [(l.line, l.kind.rsplit(" ", 1)[-1] if "implicit" not in l.kind
                     else "implicit", l.policy, l.explicit, l.status, l.endpoint)
                    for l in iac_lb.scan(root)]

    def test_policy_names(self):
        for name, status in (("SecurityPolicy_TLS13_1_2_PQ_2025_09", "pq"),
                             ("SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09", "pq"),
                             ("SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09", "pq"),
                             ("SecurityPolicy_TLS13_1_3_2025_09", "classical"),
                             ("SecurityPolicy_TLS13_2025_EDGE", "classical"),
                             ("TLS_1_2", "classical"), ("TLS_1_0", "classical"),
                             ("ELBSecurityPolicy-2016-08", "unknown")):
            with self.subTest(name=name):
                self.assertEqual(iac_lb.Listener("a", 1, "k", name, True, "",
                                                 "apigateway").status, status)

    def test_terraform(self):
        tf = (
            'resource "aws_api_gateway_rest_api" "default" {\n'
            '  name = "default"\n'
            '}\n'
            'resource "aws_api_gateway_rest_api" "pq" {\n'
            '  security_policy      = "SecurityPolicy_TLS13_1_2_PQ_2025_09"\n'
            '  endpoint_access_mode = "BASIC"\n'
            '  endpoint_configuration {\n'
            '    types = ["REGIONAL"]\n'
            '  }\n'
            '}\n'
            'resource "aws_api_gateway_rest_api" "private" {\n'
            '  endpoint_configuration {\n'
            '    types = ["PRIVATE"]\n'
            '  }\n'
            '}\n'
            'resource "aws_api_gateway_rest_api" "off" {\n'
            '  disable_execute_api_endpoint = true\n'
            '}\n'
            'resource "aws_api_gateway_domain_name" "api" {\n'
            '  domain_name              = "api.example.com"\n'
            '  regional_certificate_arn = var.cert\n'
            '  security_policy          = var.policy\n'
            '  endpoint_configuration {\n'
            '    types = ["REGIONAL"]\n'
            '  }\n'
            '}\n'
            'resource "aws_api_gateway_domain_name" "edge" {\n'
            '  certificate_arn = var.cert\n'
            '  security_policy = "TLS_1_2"\n'
            '}\n')
        self.assertEqual(self.scan({"main.tf": tf}), [
            (1, "aws_api_gateway_rest_api.default", "TLS_1_0", False, "classical", "EDGE"),
            (4, "aws_api_gateway_rest_api.pq", "SecurityPolicy_TLS13_1_2_PQ_2025_09", True,
             "pq", "REGIONAL"),
            # A private API defaults to TLS_1_2; an API whose execute-api
            # endpoint is off is not reported.
            (11, "aws_api_gateway_rest_api.private", "TLS_1_2", False, "classical", "PRIVATE"),
            (19, "aws_api_gateway_domain_name.api", None, True, "unknown", "REGIONAL"),
            (27, "aws_api_gateway_domain_name.edge", "TLS_1_2", True, "classical", "EDGE")])
        tf_json = json.dumps({"resource": {"aws_api_gateway_rest_api": {"j": {
            "security_policy": "SecurityPolicy_TLS13_1_2_PQ_2025_09",
            "endpoint_configuration": {"types": ["REGIONAL"]}}}}}, indent=1)
        [(_, _, policy, _, status, endpoint)] = self.scan({"main.tf.json": tf_json})
        self.assertEqual((policy, status, endpoint),
                         ("SecurityPolicy_TLS13_1_2_PQ_2025_09", "pq", "REGIONAL"))

    def test_cloudformation_and_sam_yaml(self):
        yaml_text = (
            "Transform: AWS::Serverless-2016-10-31\n"
            "Resources:\n"
            "  Api:\n"
            "    Type: AWS::Serverless::Api\n"
            "    Properties:\n"
            "      StageName: prod\n"
            "      EndpointConfiguration: REGIONAL\n"
            "      SecurityPolicy: SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09  # PQ\n"
            "      EndpointAccessMode: STRICT\n"
            "      Domain:\n"
            "        DomainName: api.example.com\n"
            "        CertificateArn: !Ref Cert\n"
            "  Rest:\n"
            "    Type: AWS::ApiGateway::RestApi\n"
            "    Properties: {Name: rest, SecurityPolicy: TLS_1_2}\n"
            "  Dom:\n"
            '    Type: "AWS::ApiGateway::DomainName"\n'
            "    Properties:\n"
            "      SecurityPolicy: !If [UsePq, SecurityPolicy_TLS13_1_2_PQ_2025_09, TLS_1_2]\n"
            "      EndpointConfiguration:\n"
            "        Types:\n"
            "          - REGIONAL\n"
            "  Off:\n"
            "    Type: AWS::ApiGateway::RestApi\n"
            "    Properties:\n"
            "      DisableExecuteApiEndpoint: true\n")
        self.assertEqual(self.scan({"template.yaml": yaml_text}), [
            (3, "Api", "SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09", True, "pq", "REGIONAL"),
            # SAM makes a Domain Regional when it names no endpoint type.
            (3, "Domain", "TLS_1_2", False, "classical", "REGIONAL"),
            (13, "Rest", "TLS_1_2", True, "classical", "EDGE"),
            (16, "Dom", None, True, "unknown", "REGIONAL")])

    def test_sam_globals_and_implicit_api(self):
        template = (
            "Transform: AWS::Serverless-2016-10-31\n"
            "Globals:\n"
            "  Api:\n"
            "    EndpointConfiguration: REGIONAL\n"
            "    SecurityPolicy: SecurityPolicy_TLS13_1_2_PQ_2025_09\n"
            "    EndpointAccessMode: BASIC\n"
            "Resources:\n"
            "  Fn:\n"
            "    Type: AWS::Serverless::Function\n"
            "    Properties:\n"
            "      Events:\n"
            "        Get:\n"
            "          Type: Api\n"
            "          Properties:\n"
            "            Path: /\n"
            "            Method: get\n"
            "  Named:\n"
            "    Type: AWS::Serverless::Api\n"
            "    Properties:\n"
            "      StageName: prod\n"
            "      SecurityPolicy: TLS_1_2\n")
        self.assertEqual(self.scan({"template.yaml": template}), [
            (12, "implicit", "SecurityPolicy_TLS13_1_2_PQ_2025_09", True, "pq", "REGIONAL"),
            # The resource's own setting wins over Globals.
            (17, "Named", "TLS_1_2", True, "classical", "REGIONAL")])
        # Without Globals, the implicit API is an edge-optimized TLS_1_0 API;
        # an event with RestApiId uses that API instead.
        plain = template.split("Resources:\n", 1)[1]
        self.assertEqual(self.scan({"template.yaml": "Transform: AWS::Serverless-2016-10-31\n"
                                    "Resources:\n" + plain.split("  Named:")[0]}),
                         [(12 - 5, "implicit", "TLS_1_0", False, "classical", "EDGE")])
        with_id = plain.split("  Named:")[0].replace(
            "            Path: /\n", "            RestApiId: !Ref Named\n            Path: /\n")
        self.assertEqual(self.scan({"template.yaml": "Resources:\n" + with_id}), [])

    def test_cloudformation_json(self):
        template = json.dumps({
            "Globals": {"Api": {"SecurityPolicy": "TLS_1_2"}},
            "Resources": {
                "R": {"Type": "AWS::ApiGateway::RestApi", "Properties": {
                    "EndpointConfiguration": {"Types": ["PRIVATE"]}}},
                "S": {"Type": "AWS::Serverless::Api", "Properties": {
                    "Domain": {"DomainName": "a.example.com",
                               "SecurityPolicy": "SecurityPolicy_TLS13_1_2_PQ_2025_09"}}},
                "F": {"Type": "AWS::Serverless::Function", "Properties": {
                    "Events": {"E": {"Type": "Api", "Properties": {"Path": "/"}}}}}}},
            indent=1)
        rows = [(kind, policy, explicit, status, endpoint)
                for _, kind, policy, explicit, status, endpoint in
                self.scan({"template.json": template})]
        self.assertEqual(sorted(rows), sorted([
            ("R", "TLS_1_2", False, "classical", "PRIVATE"),
            ("S", "TLS_1_2", True, "classical", "EDGE"),
            ("Domain", "SecurityPolicy_TLS13_1_2_PQ_2025_09", True, "pq", "REGIONAL"),
            ("implicit", "TLS_1_2", True, "classical", "EDGE")]))

    def test_http_and_websocket_apis_are_classical(self):
        """API Gateway v2 has only TLS_1_2, for APIs and domain names alike."""
        tf = ('resource "aws_apigatewayv2_api" "http" {\n'
              '  protocol_type = "HTTP"\n}\n'
              'resource "aws_apigatewayv2_api" "off" {\n'
              '  protocol_type                = "WEBSOCKET"\n'
              '  disable_execute_api_endpoint = true\n}\n'
              'resource "aws_apigatewayv2_domain_name" "d" {\n'
              '  domain_name = "ws.example.com"\n'
              '  domain_name_configuration {\n'
              '    security_policy = "TLS_1_2"\n  }\n}\n')
        self.assertEqual(self.scan({"main.tf": tf}), [
            (1, "aws_apigatewayv2_api.http", "TLS_1_2", False, "classical", "REGIONAL"),
            (8, "aws_apigatewayv2_domain_name.d", "TLS_1_2", False, "classical", "REGIONAL")])
        template = (
            "Transform: AWS::Serverless-2016-10-31\n"
            "Resources:\n"
            "  Http:\n"
            "    Type: AWS::Serverless::HttpApi\n"
            "    Properties:\n"
            "      Domain:\n"
            "        DomainName: h.example.com\n"
            "  Ws:\n"
            "    Type: AWS::ApiGatewayV2::Api\n"
            "    Properties: {ProtocolType: WEBSOCKET}\n"
            "  Fn:\n"
            "    Type: AWS::Serverless::Function\n"
            "    Properties:\n"
            "      Events:\n"
            "        Get:\n"
            "          Type: HttpApi\n"
            "        Named:\n"
            "          Type: HttpApi\n"
            "          Properties:\n"
            "            ApiId: !Ref Http\n")
        self.assertEqual([(line, kind, status) for line, kind, _, _, status, _ in
                          self.scan({"template.yaml": template})], [
            (3, "Http", "classical"), (3, "Domain", "classical"), (8, "Ws", "classical"),
            (15, "implicit", "classical")])
        as_json = json.dumps({"Resources": {
            "F": {"Type": "AWS::Serverless::Function", "Properties": {
                "Events": {"E": {"Type": "HttpApi"}}}},
            "D": {"Type": "AWS::ApiGatewayV2::DomainName", "Properties": {
                "DomainName": "d.example.com"}}}}, indent=1)
        self.assertEqual(sorted(kind for _, kind, _, _, _, _ in
                                self.scan({"template.json": as_json})), ["D", "implicit"])
        described = iac_lb.Listener("t.tf", 1, "k", "TLS_1_2", False, "", "apigateway",
                                    endpoint="REGIONAL", http_api=True).describe()
        self.assertIn("AWS offers only TLS_1_2", described)
        self.assertIn("HTTP API cannot be mapped", iac_lb.ADVICE["apigateway"])

    def test_pq_policy_on_an_edge_endpoint_is_classical(self):
        tf = ('resource "aws_api_gateway_rest_api" "e" {\n'
              '  security_policy      = "SecurityPolicy_TLS13_1_2_PQ_2025_09"\n'
              '  endpoint_access_mode = "BASIC"\n'
              '  endpoint_configuration {\n    types = ["EDGE"]\n  }\n}\n')
        [row] = self.scan({"main.tf": tf})
        self.assertEqual(row[4:], ("classical", "EDGE"))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "main.tf").write_text(tf)
            [listener] = iac_lb.scan(Path(tmp))
        self.assertIn("it needs a Regional endpoint", listener.describe())

    def test_enhanced_policy_without_access_mode_is_noted(self):
        tf = ('resource "aws_api_gateway_domain_name" "d" {\n'
              '  security_policy = "SecurityPolicy_TLS13_1_2_PQ_2025_09"\n'
              '  endpoint_configuration {\n    types = ["REGIONAL"]\n  }\n}\n')
        yaml_text = ("Resources:\n  A:\n    Type: AWS::ApiGateway::RestApi\n"
                     "    Properties:\n      EndpointConfiguration: {Types: [REGIONAL]}\n"
                     "      SecurityPolicy: SecurityPolicy_TLS13_1_2_PQ_2025_09\n"
                     "      EndpointAccessMode: STRICT\n")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "main.tf").write_text(tf)
            (Path(tmp) / "t.yaml").write_text(yaml_text)
            missing, present = iac_lb.scan(Path(tmp))
        self.assertEqual((missing.status, present.status), ("pq", "pq"))
        self.assertIn("AWS rejects a SecurityPolicy_ policy without one", missing.describe())
        self.assertNotIn("endpoint access mode", present.describe())

    def test_report_names_the_edge_endpoint_and_the_advice(self):
        listener = iac_lb.Listener("t.yaml", 3, "k", "TLS_1_0", False, "", "apigateway",
                                   endpoint="EDGE")
        self.assertIn("no security policy set, so the default TLS_1_0 applies",
                      listener.describe())
        self.assertIn("edge-optimized, and no edge-optimized policy", listener.describe())
        self.assertIn(iac_lb.APIGW_RECOMMENDED, iac_lb.ADVICE["apigateway"])
        self.assertIn("Regional endpoint", iac_lb.ADVICE["apigateway"])
        regional = iac_lb.Listener("t.yaml", 3, "k", "TLS_1_2", True, "", "apigateway",
                                   endpoint="REGIONAL")
        self.assertEqual(regional.describe(),
                         "security policy TLS_1_2, no post-quantum key exchange")

    def test_unread_large_template_is_named(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = Path(tmp) / "template.yaml"
            big.write_text("Resources:\n  A:\n    Type: AWS::Serverless::Api\n"
                           + "# pad\n" * (iac_lb.MAX_FILE_BYTES // 6 + 10))
            self.assertEqual(iac_lb.unread_files(Path(tmp)), ["template.yaml"])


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

    def test_api_gateway_reports_its_endpoint_and_advice(self):
        tf = ('resource "aws_api_gateway_rest_api" "a" {\n  name = "a"\n}\n'
              'resource "aws_lb_listener" "b" {\n'
              '  protocol   = "HTTPS"\n'
              '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n')
        code, result = self.run_pqassay({"infra/a.tf": tf})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (1, "fail"))
        self.assertIn("default TLS_1_0", check["details"])
        self.assertIn(iac_lb.APIGW_RECOMMENDED, check["details"])
        self.assertNotIn("-PQ-<date>", check["details"])
        self.assertEqual([(l["provider"], l.get("endpoint")) for l in check["probe"]["listeners"]],
                         [("apigateway", "EDGE"), ("aws", None)])

    def test_classic_load_balancer_fails_next_to_a_pq_listener(self):
        tf = ('resource "aws_lb_listener" "a" {\n'
              '  protocol   = "HTTPS"\n'
              '  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"\n}\n'
              'resource "aws_elb" "b" {\n'
              '  listener {\n'
              '    lb_port     = 443\n'
              '    lb_protocol = "https"\n'
              '  }\n}\n')
        code, result = self.run_pqassay({"infra/a.tf": tf})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (1, "fail"))
        self.assertIn("Classic Load Balancer: its policies stop at TLS 1.2", check["details"])
        self.assertEqual([(l["provider"], l["policy"]) for l in check["probe"]["listeners"]],
                         [("aws", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
                          ("aws-classic", None)])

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

    def test_azure_custom_without_hybrid_fails_with_its_own_advice(self):
        bicep = ("resource d 'Microsoft.Cdn/profiles/customDomains@2026-07-01' = {\n"
                 "  properties: { tlsSettings: { serverTlsGroupPolicy: 'Custom', "
                 "serverTlsGroups: [ 'X25519', 'prime256v1' ] } }\n}\n")
        code, result = self.run_pqassay({"infra/fd.bicep": bicep})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (1, "fail"))
        self.assertIn("serverTlsGroupPolicy \"Standard\"", check["details"])
        self.assertIn("groups X25519, prime256v1: no post-quantum", check["details"])
        [listener] = check["probe"]["listeners"]
        self.assertEqual((listener["provider"], listener["groups"]),
                         ("azure", ["X25519", "prime256v1"]))

    def test_kubernetes_classical_list_fails_with_its_own_advice(self):
        yaml = ("apiVersion: gateway.envoyproxy.io/v1alpha1\nkind: ClientTrafficPolicy\n"
                "metadata:\n  name: tls\nspec:\n  tls:\n    ecdhCurves: [X25519, P-256]\n")
        code, result = self.run_pqassay({"infra/policy.yaml": yaml})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (1, "fail"))
        self.assertIn("Envoy Gateway: add X25519MLKEM768 first", check["details"])
        [listener] = check["probe"]["listeners"]
        self.assertEqual((listener["provider"], listener["groups"], listener["policy"]),
                         ("envoy-gateway", ["X25519", "P-256"], "X25519:P-256"))

    def test_nothing_found_warns_and_strict_fails(self):
        self.assertEqual(self.run_pqassay({})[1]["checks"][0]["status"], "warn")
        code, result = self.run_pqassay({}, strict=True)
        self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))

    def test_large_files_with_settings_are_named_and_warn(self):
        pq_tf = (f'resource "aws_lb_listener" "a" {{\n  protocol = "HTTPS"\n'
                 f'  ssl_policy = "{PQ}"\n}}\n')
        padding = "#" * iac_lb.MAX_FILE_BYTES
        big_tf = ('resource "aws_lb_listener" "big" {\n  protocol = "HTTPS"\n'
                  '  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n' + padding)
        big_lock = '{"lockfileVersion": 3, "x": "' + "a" * iac_lb.MAX_FILE_BYTES + '"}'
        code, result = self.run_pqassay({"infra/a.tf": pq_tf, "infra/big.tf": big_tf,
                                         "infra/package-lock.json": big_lock})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (0, "warn"))
        self.assertIn("1 file(s) were not read", check["summary"])
        self.assertIn("infra/big.tf", check["details"])
        self.assertNotIn("package-lock", check["details"])
        self.assertEqual(check["probe"]["unread_files"], ["infra/big.tf"])
        code, result = self.run_pqassay({"infra/a.tf": pq_tf, "infra/big.tf": big_tf},
                                        strict=True)
        self.assertEqual((code, result["checks"][0]["status"]), (1, "fail"))
        # Without large files the result is unchanged.
        code, result = self.run_pqassay({"infra/a.tf": pq_tf,
                                         "infra/package-lock.json": big_lock})
        self.assertEqual(result["checks"][0]["status"], "pass")
        self.assertNotIn("unread_files", result["checks"][0]["probe"])

    def test_file_limit_is_named(self):
        with tempfile.TemporaryDirectory() as tmp, \
                unittest.mock.patch.object(iac_lb, "MAX_FILES", 2):
            for n in range(3):
                Path(tmp, f"{n}.yaml").write_text("a: b\n")
            self.assertEqual(iac_lb.unread_files(Path(tmp)), ["the files after the first 2"])

    def test_terraform_json_that_does_not_parse_is_named(self):
        pq_tf = (f'resource "aws_lb_listener" "a" {{\n  protocol = "HTTPS"\n'
                 f'  ssl_policy = "{PQ}"\n}}\n')
        code, result = self.run_pqassay({"infra/a.tf": pq_tf,
                                         "infra/gen.tf.json": '{"resource": {"aws_lb_listener":'})
        [check] = result["checks"]
        self.assertEqual((code, check["status"]), (0, "warn"))
        self.assertIn("infra/gen.tf.json (not valid JSON)", check["details"])

    def test_many_unread_files_are_named_only_up_to_a_limit(self):
        shown = pqassay.UNREAD_FILES_SHOWN
        big = ('resource "aws_lb_listener" "big" {\n  protocol = "HTTPS"\n}\n'
               + "#" * iac_lb.MAX_FILE_BYTES)
        _code, result = self.run_pqassay({f"infra/big{n:02}.tf": big for n in range(shown + 5)})
        [check] = result["checks"]
        self.assertIn("infra/big00.tf", check["details"])
        self.assertNotIn(f"infra/big{shown:02}.tf", check["details"])
        self.assertIn(", 5 more.", check["details"])
        self.assertEqual(len(check["probe"]["unread_files"]), shown + 1)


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
