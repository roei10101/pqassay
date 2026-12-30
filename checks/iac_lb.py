"""Load balancer TLS policies in infrastructure code (AWS ELB, Google Cloud,
Azure Front Door).

When TLS ends at a cloud load balancer, the load balancer decides whether a
client gets post-quantum key exchange, not the application behind it. For
AWS Application and Network Load Balancers that is the listener's security
policy: only the policies whose names end in -PQ-<date> offer the hybrid
groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, TLS 1.3
only). The default policy of the API, the CLI, CloudFormation, the CDK,
Terraform and the AWS Load Balancer Controller is ELBSecurityPolicy-2016-08,
which offers none; only the console defaults to a PQ policy.

Sources (checked 2026-12-20):
- https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
- https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
- terraform-provider-aws website/docs/r/lb_listener.html.markdown (ssl_policy default)
- aws-load-balancer-controller docs/guide/ingress/annotations.md and
  docs/guide/service/annotations.md (ssl-policy and ssl-negotiation-policy defaults)

On Google Cloud, Application Load Balancers and proxy Network Load
Balancers negotiate X25519MLKEM768 by default since October 2026. An SSL
policy can turn it off until October 2027 with post_quantum_key_exchange
= DEFERRED (Terraform google_compute_ssl_policy and
google_compute_region_ssl_policy; DEFAULT and ENABLED keep it on).

Sources (checked 2026-12-20):
- https://docs.cloud.google.com/load-balancing/docs/post-quantum-tls
- terraform-provider-google website/docs/r/compute_ssl_policy.html.markdown
  (post_quantum_key_exchange)

On Azure Front Door (Standard and Premium), each custom domain has a TLS
key exchange policy (tlsSettings.serverTlsGroupPolicy, API version
2026-07-01 and later). Standard, the default for new and existing domains,
offers X25519MLKEM768 and SecP256r1MLKEM768; Enhanced offers
SecP256r1MLKEM768 and the NIST curves; Custom offers the groups listed in
serverTlsGroups, which can leave out every hybrid group. Read from ARM
JSON templates, Bicep, and Terraform (azapi_resource; azurerm has no
setting for it, so azurerm_cdn_frontdoor_custom_domain gets Standard).
Azure Application Gateway has no key exchange setting and is not covered.

Sources (checked 2026-12-21):
- https://learn.microsoft.com/en-us/azure/frontdoor/tls-key-exchange-policy
- azure-rest-api-specs specification/cdn/resource-manager/Microsoft.Cdn/Cdn/
  models.tsp (AfdServerTlsGroupPolicy, AfdServerTlsGroup) and the 2026-07-01
  AFDCustomDomains_Create example

Kubernetes ingress controllers and gateways terminate TLS inside the
cluster. Their key exchange lists are read from YAML (manifests, Helm
values, mesh config) when they are set explicitly, since a list replaces
the defaults: ingress-nginx's ConfigMap key ssl-ecdh-curve (an OpenSSL
group list; "auto" keeps the default), Envoy Gateway's ClientTrafficPolicy
spec.tls.ecdhCurves, Traefik's curvePreferences (TLSOption or its own
configuration) and Istio's meshConfig.tlsDefaults.ecdhCurves. A list with
an ML-KEM group passes, a list without one fails. Unset lists are not
reported: their defaults depend on the controller version.

Sources (checked 2026-12-21):
- ingress-nginx docs/user-guide/nginx-configuration/configmap.md
  (ssl-ecdh-curve, default "auto")
- envoyproxy/gateway api/v1alpha1/tls_types.go (ECDHCurves)
- traefik docs reference/routing-configuration/http/tls/tls-options.md
  (curvePreferences replaces Go's defaults, which include the hybrids)
- istio/api mesh/v1alpha1/config.proto (tls_defaults, ecdh_curves)

Classic Load Balancers support nothing newer than TLS 1.2 with any security
policy, predefined or custom, so an HTTPS or SSL listener on one never has
post-quantum key exchange (it needs TLS 1.3). Read from Terraform aws_elb
listener blocks and CloudFormation AWS::ElasticLoadBalancing::LoadBalancer
Listeners. Sources (checked 2026-12-30):
- https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-security-policy-table.html
- https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-ssl-security-policy.html

Amazon API Gateway APIs end TLS at API Gateway, whose security policy
decides the key exchange. Only the enhanced policies whose names end in
_PQ_<date> (SecurityPolicy_TLS13_1_2_PQ_2025_09, ..._PFS_PQ_2025_09,
..._FIPS_PFS_PQ_2025_09) offer hybrid key exchange, and only Regional and
private endpoints have them: no edge-optimized policy does. The defaults
have none: TLS_1_0 for a Regional or edge-optimized API, TLS_1_2 for a
private API and for every custom domain name. Read from Terraform
(aws_api_gateway_rest_api, aws_api_gateway_domain_name) and CloudFormation
or SAM (AWS::ApiGateway::RestApi, AWS::ApiGateway::DomainName,
AWS::Serverless::Api with its Domain). An enhanced (SecurityPolicy_*)
policy needs an endpoint access mode. An API whose execute-api endpoint is
turned off is not reported. HTTP and WebSocket APIs (API Gateway v2:
aws_apigatewayv2_*, AWS::ApiGatewayV2::*, AWS::Serverless::HttpApi) support
only TLS_1_2, and an HTTP API cannot be mapped to a domain name with an
enhanced policy, so they are always classical.

Sources (checked 2026-12-27):
- https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html
- https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies.html
- https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-custom-domain-tls-version.html
- terraform-provider-aws website/docs/r/api_gateway_rest_api.html.markdown and
  api_gateway_domain_name.html.markdown (security_policy, endpoint_access_mode)
- AWS::ApiGateway::RestApi (SecurityPolicy, EndpointAccessMode) and
  AWS::Serverless::Api (SecurityPolicy, Domain) template references

This module reads files only: nothing is deployed or contacted, so the
check says what the code configures, not what a live load balancer does
(use `--endpoint` for that).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_POLICY = "ELBSecurityPolicy-2016-08"
RECOMMENDED_POLICY = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
RECOMMENDED_FIPS_POLICY = "ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09"
# Default of terraform-aws-modules/alb (see _terraform_alb_modules).
ALB_MODULE_DEFAULT_POLICY = "ELBSecurityPolicy-TLS13-1-3-2021-06"
PQ_POLICY_RE = re.compile(r"^ELBSecurityPolicy-TLS13-[A-Za-z0-9-]+-PQ-\d{4}-\d{2}$")
POLICY_RE = re.compile(r"^ELBSecurityPolicy-[A-Za-z0-9-]+$")

# Google Cloud SSL policies: post_quantum_key_exchange values.
GCP_PQ_ON = {"DEFAULT", "ENABLED"}   # DEFAULT: on since October 2026
GCP_PQ_DEFERRED = "DEFERRED"         # off until October 2027
GCP_DEFAULT = "DEFAULT"

# Azure Front Door custom domains: tlsSettings.serverTlsGroupPolicy.
AZURE_DEFAULT = "Standard"
AZURE_PQ_POLICIES = {"Standard", "Enhanced"}
AZURE_CUSTOM = "Custom"
AZURE_HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
AZURE_GROUPS = {*AZURE_HYBRID_GROUPS, "prime256v1", "secp384r1", "secp521r1", "X25519"}
AZURE_DOMAIN_TYPE = "Microsoft.Cdn/profiles/customDomains"

# Amazon API Gateway (REST APIs).
APIGW_PQ_POLICY_RE = re.compile(r"^SecurityPolicy_[A-Za-z0-9_]*_PQ_\d{4}_\d{2}$")
APIGW_POLICY_RE = re.compile(r"^(?:TLS_1_[02]|SecurityPolicy_[A-Za-z0-9_]+)$")
APIGW_API_DEFAULT = "TLS_1_0"        # Regional and edge-optimized APIs
APIGW_PRIVATE_DEFAULT = "TLS_1_2"    # private APIs and every custom domain name
APIGW_RECOMMENDED = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
APIGW_ENDPOINT_TYPES = ("EDGE", "REGIONAL", "PRIVATE")

ADVICE = {
    "aws": (f"Use a policy whose name ends in -PQ-<date>, for example {RECOMMENDED_POLICY} "
            f"({RECOMMENDED_FIPS_POLICY} where FIPS is required), which AWS recommends for "
            "new deployments. These policies offer X25519MLKEM768, SecP256r1MLKEM768 and "
            "SecP384r1MLKEM1024 with TLS 1.3 and keep the classical groups. Every API, CLI, "
            "CloudFormation, CDK, Terraform and Load Balancer Controller default is "
            f"{DEFAULT_POLICY}, which has none, and the terraform-aws-modules/alb module "
            f"defaults to {ALB_MODULE_DEFAULT_POLICY}, which has none either; only the AWS "
            "console defaults to a post-quantum policy."),
    "gcp": ("Remove post_quantum_key_exchange = \"DEFERRED\" from the Google Cloud SSL "
            "policy, or set it to \"ENABLED\": the load balancer then offers X25519MLKEM768 "
            "to TLS 1.3 clients and keeps classical key exchange for the others. DEFERRED "
            "keeps it off until October 2027."),
    "azure": ("Use the Standard TLS key exchange policy on the Azure Front Door custom "
              "domain (serverTlsGroupPolicy \"Standard\", the default), or add "
              "X25519MLKEM768 to serverTlsGroups with the Custom policy: Standard offers "
              "X25519MLKEM768 and SecP256r1MLKEM768 to TLS 1.3 clients and keeps classical "
              "groups for the others."),
    "ingress-nginx": ("ingress-nginx: put X25519MLKEM768 first in ssl-ecdh-curve, for example "
                      "\"X25519MLKEM768:X25519:prime256v1\", or set it back to \"auto\" "
                      "(OpenSSL's defaults, which include it from OpenSSL 3.5 on), and keep "
                      "TLSv1.3 in ssl-protocols."),
    "envoy-gateway": ("Envoy Gateway: add X25519MLKEM768 first to the ClientTrafficPolicy's "
                      "tls.ecdhCurves and keep X25519 and P-256 for older clients; leave "
                      "tls.maxVersion unset or at 1.3."),
    "traefik": ("Traefik: add X25519MLKEM768 to curvePreferences and keep X25519 and "
                "CurveP256 for older clients, or remove the setting: Go's defaults include "
                "the hybrid groups. A TLSOption's maxVersion must allow VersionTLS13."),
    "aws-classic": ("AWS Classic Load Balancer: its policies stop at TLS 1.2, so no setting "
                    "adds post-quantum key exchange. Move the listener to an Application or "
                    "Network Load Balancer with a policy whose name ends in -PQ-<date>, for "
                    f"example {RECOMMENDED_POLICY}, or end TLS in front of it (for example "
                    "CloudFront, which offers X25519MLKEM768)."),
    "apigateway": ("Amazon API Gateway: set the security policy of the REST API and of its "
                   "custom domain name to one whose name ends in _PQ_<date>, for example "
                   f"{APIGW_RECOMMENDED} (SecurityPolicy_TLS13_1_2_FIPS_PFS_PQ_2025_09 where "
                   "FIPS is required), with an endpoint access mode, BASIC or STRICT "
                   "(Terraform security_policy and endpoint_access_mode; CloudFormation and "
                   "SAM SecurityPolicy and EndpointAccessMode). Only Regional and private "
                   "endpoints have these policies, so an edge-optimized API or domain name "
                   "needs a Regional endpoint first. The defaults, TLS_1_0 for an API and "
                   "TLS_1_2 for a private API or a domain name, have no post-quantum key "
                   "exchange. An API reached only through its custom domain name can turn "
                   "its execute-api endpoint off instead (disable_execute_api_endpoint, "
                   "DisableExecuteApiEndpoint). HTTP and WebSocket APIs (API Gateway v2) "
                   "have only TLS_1_2, and an HTTP API cannot be mapped to a domain name "
                   "with a SecurityPolicy_ policy: serve HTTP API routes from a REST API "
                   "with a _PQ_ policy, or end TLS in front of the API (for example "
                   "CloudFront, which offers X25519MLKEM768); for a WebSocket API, which a "
                   "REST API cannot replace, the second is the only option."),
    "istio": ("Istio: add X25519MLKEM768 first to meshConfig.tlsDefaults.ecdhCurves and keep "
              "X25519 and P-256 for older clients; a Gateway server's maxProtocolVersion must "
              "allow TLSV1_3."),
}

SKIP_DIRS = {".git", "node_modules", "vendor", ".terraform", "dist", "build", "target",
             ".venv", "venv", "__pycache__"}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 5000
YAML_SUFFIXES = {".yml", ".yaml"}

# Kubernetes ingress controllers and gateways: provider -> the setting.
K8S_SETTINGS = {"ingress-nginx": "ssl-ecdh-curve",
                "envoy-gateway": "ClientTrafficPolicy tls.ecdhCurves",
                "traefik": "curvePreferences",
                "istio": "meshConfig.tlsDefaults.ecdhCurves"}

ALB_POLICY_ANNOTATION = "alb.ingress.kubernetes.io/ssl-policy"
ALB_CERT_ANNOTATION = "alb.ingress.kubernetes.io/certificate-arn"
ALB_LISTEN_PORTS_ANNOTATION = "alb.ingress.kubernetes.io/listen-ports"
NLB_POLICY_ANNOTATION = "service.beta.kubernetes.io/aws-load-balancer-ssl-negotiation-policy"
NLB_CERT_ANNOTATION = "service.beta.kubernetes.io/aws-load-balancer-ssl-cert"


@dataclass(frozen=True)
class Listener:
    path: str           # relative to the scanned root
    line: int           # 1-based line of the listener (or annotation block)
    kind: str           # what was found, e.g. "Terraform aws_lb_listener \"https\""
    policy: str | None  # the policy name; None when it is not a literal
    explicit: bool      # False: no policy set, so the default applies
    raw: str = ""       # the value as written, when it is not a literal
    provider: str = "aws"   # aws, gcp, azure, or a Kubernetes controller (K8S_SETTINGS)
    # azure Custom: serverTlsGroups; Kubernetes: the key exchange list, if literal
    groups: tuple[str, ...] | None = None
    # Kubernetes: a setting that allows nothing newer than TLS 1.2, as written
    # (post-quantum key exchange needs TLS 1.3, whatever the group list says)
    version_cap: str = ""
    # API Gateway: EDGE, REGIONAL or PRIVATE; "" when not a literal
    endpoint: str = ""
    # API Gateway: an endpoint access mode is set (AWS requires one with a
    # SecurityPolicy_* policy)
    access_mode: bool = True
    # API Gateway v2 (HTTP or WebSocket API, or its domain name): TLS_1_2 is
    # the only policy AWS offers
    http_api: bool = False

    @property
    def status(self) -> str:
        """pq, classical or unknown (a variable or expression)."""
        if self.provider in K8S_SETTINGS:
            if self.version_cap:
                return "classical"
            if self.groups is None:
                return "unknown"
            return "pq" if any("mlkem" in g.lower() for g in self.groups) else "classical"
        if self.provider == "azure":
            if self.policy in AZURE_PQ_POLICIES:
                return "pq"
            if self.policy != AZURE_CUSTOM or self.groups is None:
                return "unknown"
            return "pq" if set(self.groups) & set(AZURE_HYBRID_GROUPS) else "classical"
        if self.provider == "aws-classic":
            return "unknown" if self.raw else "classical"
        if self.provider == "apigateway":
            if self.http_api:
                return "classical"
            if self.policy is None or not APIGW_POLICY_RE.match(self.policy):
                return "unknown"
            # AWS has the post-quantum policies for Regional and private
            # endpoints only.
            pq = APIGW_PQ_POLICY_RE.match(self.policy) and self.endpoint != "EDGE"
            return "pq" if pq else "classical"
        if self.provider == "gcp":
            value = (self.policy or "").upper()
            if value in GCP_PQ_ON:
                return "pq"
            return "classical" if value == GCP_PQ_DEFERRED else "unknown"
        if self.policy is None or not POLICY_RE.match(self.policy):
            return "unknown"
        return "pq" if PQ_POLICY_RE.match(self.policy) else "classical"

    def describe(self) -> str:
        """What the setting means, for the report."""
        if self.provider == "aws-classic" and not self.raw:
            return ("Classic Load Balancer HTTPS/SSL listener: Classic Load Balancers support "
                    "nothing newer than TLS 1.2, whatever the policy, so no post-quantum key "
                    "exchange (it needs TLS 1.3)")
        status = self.status
        if status == "unknown":
            return (f"`{self.raw or self.policy}` is not a value pqassay can read "
                    "(a variable or expression), not checked")
        if self.provider in K8S_SETTINGS and self.version_cap:
            return ("allows nothing newer than TLS 1.2, so no post-quantum key exchange "
                    "(it needs TLS 1.3), whatever the group list says")
        if self.provider in K8S_SETTINGS:
            groups = ", ".join(self.groups or ())
            if status == "pq":
                return f"{K8S_SETTINGS[self.provider]} {groups} (post-quantum)"
            return f"{K8S_SETTINGS[self.provider]} {groups}: no post-quantum key exchange"
        if self.provider == "azure":
            return self._describe_azure(status)
        if self.provider == "apigateway":
            return self._describe_apigateway(status)
        if self.provider == "gcp":
            if not self.explicit:
                return ("post_quantum_key_exchange not set: X25519MLKEM768 on by default "
                        "since October 2026 (post-quantum)")
            if status == "pq":
                return f"post_quantum_key_exchange {self.policy} (post-quantum)"
            return (f"post_quantum_key_exchange {self.policy}: no post-quantum key exchange "
                    "until October 2027")
        if status == "pq":
            return f"{self.policy} (post-quantum)"
        if self.explicit:
            return f"{self.policy}, no post-quantum key exchange"
        module = self.kind.startswith("Terraform module.")
        whose = "the module's default" if module else "the default"
        return (f"no policy set, so {whose} {self.policy} applies, "
                "with no post-quantum key exchange")

    def _describe_apigateway(self, status: str) -> str:
        if self.http_api:
            return ("API Gateway v2 (an HTTP or WebSocket API, or its domain name): AWS "
                    "offers only TLS_1_2 for these, with no post-quantum key exchange")
        if status == "pq":
            text = f"security policy {self.policy} (post-quantum)"
        elif self.explicit:
            text = f"security policy {self.policy}, no post-quantum key exchange"
        else:
            text = (f"no security policy set, so the default {self.policy} applies, with no "
                    "post-quantum key exchange")
        if self.endpoint == "EDGE":
            text += ("; edge-optimized, and no edge-optimized policy has post-quantum key "
                     "exchange: it needs a Regional endpoint")
        if self.explicit and self.policy.startswith("SecurityPolicy_") and not self.access_mode:
            text += ("; no endpoint access mode is set, and AWS rejects a SecurityPolicy_ "
                     "policy without one (BASIC or STRICT)")
        return text

    def _describe_azure(self, status: str) -> str:
        if not self.explicit:
            return ("no TLS key exchange policy set, so Standard applies: X25519MLKEM768 "
                    "and SecP256r1MLKEM768 (post-quantum)")
        if self.policy == "Standard":
            return "TLS key exchange policy Standard: X25519MLKEM768 and SecP256r1MLKEM768 " \
                   "(post-quantum)"
        if self.policy == "Enhanced":
            return ("TLS key exchange policy Enhanced: SecP256r1MLKEM768 only, so clients "
                    "that offer no other hybrid group than X25519MLKEM768 fall back to "
                    "classical key exchange (post-quantum)")
        groups = ", ".join(self.groups or ()) or "none"
        hybrids = [g for g in self.groups or () if g in AZURE_HYBRID_GROUPS]
        if status == "classical":
            return (f"TLS key exchange policy Custom with groups {groups}: "
                    "no post-quantum key exchange")
        note = "" if "X25519MLKEM768" in hybrids else (
            "; without X25519MLKEM768, clients that offer no other hybrid group fall back "
            "to classical key exchange")
        return f"TLS key exchange policy Custom with groups {groups} (post-quantum{note})"


def safe(text: str, limit: int = 80) -> str:
    """Text from the repository, made safe for a Markdown report: names,
    paths and policy names keep their characters, anything else becomes ?."""
    return re.sub(r"[^A-Za-z0-9._/:@${}()-]", "?", text)[:limit]


def _candidates(root: Path):
    """(path, size) of every file under root that may hold a setting, in a
    stable order, without the limits of _files."""
    stack = [root]
    while stack:
        directory = stack.pop()
        try:
            entries = sorted(directory.iterdir(), reverse=True)
        except OSError:
            continue
        for entry in entries:
            if entry.is_symlink():
                continue
            if entry.is_dir():
                if entry.name not in SKIP_DIRS:
                    stack.append(entry)
                continue
            if entry.suffix.lower() not in {".tf", ".json", ".bicep", *YAML_SUFFIXES}:
                continue
            try:
                size = entry.stat().st_size
            except OSError:
                continue
            yield entry, size


def _files(root: Path):
    count = 0
    for entry, size in _candidates(root):
        if size > MAX_FILE_BYTES:
            continue
        count += 1
        if count > MAX_FILES:
            return
        yield entry


# Text that every file with a setting scan() reads contains.
SETTING_MARKERS = (b"aws_lb_listener", b"aws_alb_listener", b"terraform-aws-modules",
                   b"google_compute_ssl_policy", b"google_compute_region_ssl_policy",
                   b"azurerm_cdn_frontdoor_custom_domain", b"customDomains",
                   b"AWS::ElasticLoadBalancingV2::Listener", b"alb.ingress.kubernetes.io",
                   b"aws-load-balancer-ssl", b"IngressClassParams", b"ssl-ecdh-curve",
                   b"ecdhCurves", b"curvePreferences", b"ssl-protocols", b"maxVersion",
                   b"maxProtocolVersion", b"aws_api_gateway_rest_api",
                   b"aws_api_gateway_domain_name", b"AWS::ApiGateway::RestApi",
                   b"AWS::ApiGateway::DomainName", b"AWS::Serverless::",
                   b"aws_apigatewayv2_api", b"aws_apigatewayv2_domain_name",
                   b"AWS::ApiGatewayV2::Api", b"AWS::ApiGatewayV2::DomainName",
                   b"aws_elb", b"AWS::ElasticLoadBalancing::LoadBalancer")
MAX_MARKER_BYTES = 64 * 1024 * 1024


def unread_files(root: Path) -> list[str]:
    """The files under root that scan() leaves out although they may hold a
    load balancer setting: those over MAX_FILE_BYTES that contain a setting's
    name (or are too large to search), Terraform JSON files that do not
    parse, and a note when more than MAX_FILES files were found."""
    unread, count = [], 0
    for entry, size in _candidates(root):
        rel = safe(entry.relative_to(root).as_posix(), 200)
        if size <= MAX_FILE_BYTES:
            count += 1
            if count == MAX_FILES + 1:
                unread.append(f"the files after the first {MAX_FILES}")
            elif count <= MAX_FILES and entry.name.lower().endswith(".tf.json"):
                try:
                    json.loads(entry.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, ValueError):
                    unread.append(f"{rel} (not valid JSON)")
            continue
        if size > MAX_MARKER_BYTES:
            unread.append(rel)
            continue
        try:
            data = entry.read_bytes()
        except OSError:
            continue
        if any(marker in data for marker in SETTING_MARKERS):
            unread.append(rel)
    notes = [u for u in unread if u.startswith("the files after")]
    return sorted(u for u in unread if u not in notes) + notes


HEREDOC_RE = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_-]*)[ \t]*\n")
BICEP_MULTILINE = "'" * 3


def _string_end(text: str, i: int, quote: str, templates: bool) -> int:
    """The index just after the string that starts at text[i] (quote). A
    string ends at its closing quote or at the end of the line. With
    templates (HCL), a "${...}" inside it is skipped as a whole, quotes of
    nested strings included."""
    j, n = i + 1, len(text)
    while j < n and text[j] != quote and text[j] != "\n":
        if text[j] == "\\":
            j += 2
        elif templates and text.startswith("${", j):
            depth, j = 1, j + 2
            while j < n and depth and text[j] != "\n":
                if text[j] == quote:
                    j = _string_end(text, j, quote, templates)
                    continue
                depth += {"{": 1, "}": -1}.get(text[j], 0)
                j += 1
        else:
            j += 1
    return min(j + 1, n)


def _blank_comments(text: str, quote: str, hash_comments: bool) -> str:
    """text with every comment replaced by spaces, newlines kept, so that
    line numbers stay right: `//` and `/* ... */` (HCL and Bicep), and `#`
    (HCL). Strings are kept as they are: quoted with quote, HCL heredocs
    (<<EOT ... EOT, such as a user_data script that runs `cp /a/* /b`) and
    Bicep multi-line strings (three single quotes). A setting that is
    commented out is not in force, whatever its value."""
    out = []
    i, n = 0, len(text)
    hcl = hash_comments
    while i < n:
        c = text[i]
        heredoc = HEREDOC_RE.match(text, i) if hcl and c == "<" else None
        if heredoc:
            # It ends at a line that holds only the marker (indented for <<-).
            closing = re.compile(rf"^[ \t]*{re.escape(heredoc.group(1))}[ \t]*$", re.M)
            m = closing.search(text, heredoc.end())
            end = n if m is None else m.end()
            out.append(text[i:end])
            i = end
        elif not hcl and text.startswith(BICEP_MULTILINE, i):
            close = text.find(BICEP_MULTILINE, i + 3)
            end = n if close < 0 else close + 3
            out.append(text[i:end])
            i = end
        elif c == quote:
            end = _string_end(text, i, quote, templates=hcl)
            out.append(text[i:end])
            i = end
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            out.append(re.sub(r"[^\n]", " ", text[i:end]))
            i = end
        elif text.startswith("//", i) or (hcl and c == "#"):
            end = text.find("\n", i)
            end = n if end < 0 else end
            out.append(" " * (end - i))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _literal(value: str) -> str | None:
    """A quoted string literal, or None for a variable or expression."""
    value = value.strip().rstrip(",")
    m = re.fullmatch(r'"([^"$]*)"|\'([^\'$]*)\'|([A-Za-z0-9-]+)', value)
    if not m:
        return None
    return safe(next(g for g in m.groups() if g is not None))


# --------------------------------------------------------------------------
# Terraform
# --------------------------------------------------------------------------

TF_RESOURCE_RE = re.compile(r'^\s*resource\s+"(aws_lb_listener|aws_alb_listener|'
                            r'google_compute_ssl_policy|google_compute_region_ssl_policy|'
                            r'azurerm_cdn_frontdoor_custom_domain|azapi_resource|'
                            r'aws_api_gateway_rest_api|aws_api_gateway_domain_name|'
                            r'aws_apigatewayv2_api|aws_apigatewayv2_domain_name|aws_elb)"'
                            r'\s+"([^"]+)"\s*\{')
TF_ATTRS = ("protocol", "ssl_policy", "certificate_arn", "post_quantum_key_exchange", "type",
            "security_policy", "disable_execute_api_endpoint", "endpoint_access_mode")
TF_ATTR_RE = re.compile(r"^\s*(" + "|".join(TF_ATTRS) + r")"
                        r"\s*=\s*(.+?)"
                        r"\s*(?:#.*|//.*)?$")


def _is_tls_listener(protocol: str | None, has_policy: bool, has_certificate: bool) -> bool:
    """Whether a listener ends TLS: its protocol is HTTPS or TLS, it sets a
    security policy, or its protocol is not a literal (a variable or a
    reference) and it has a certificate, which only HTTPS and TLS listeners
    take."""
    if has_policy:
        return True
    if protocol is None:
        return False  # the default protocol, HTTP or TCP, has no TLS
    literal = _literal(protocol)
    if literal is not None:
        return literal.upper() in ("HTTPS", "TLS")
    return has_certificate


def _terraform(text: str, rel: str) -> list[Listener]:
    lines = text.splitlines()
    found = []
    i = 0
    while i < len(lines):
        m = TF_RESOURCE_RE.match(lines[i])
        if not m:
            i += 1
            continue
        depth, attrs, start = 0, {}, i
        for j in range(i, len(lines)):
            line = re.sub(r'"(?:[^"\\]|\\.)*"', '""', lines[j])  # braces in strings
            if depth == 1:
                a = TF_ATTR_RE.match(lines[j])
                if a:
                    attrs[a.group(1)] = a.group(2)
            depth += line.count("{") - line.count("}")
            if depth <= 0 and j > i:
                break
        i = j + 1
        found += _tf_resource(m.group(1), m.group(2), attrs, rel, start + 1,
                              "\n".join(lines[start:j + 1]), "=")
    return found


def _tf_resource(rtype: str, name: str, attrs: dict[str, str], rel: str, line: int,
                 block: str, sep: str) -> list[Listener]:
    """The setting of one Terraform resource, from its top-level attributes
    as written (HCL expressions, or JSON values in Terraform JSON). block is
    its whole text, read for Azure's nested TLS settings, with sep between
    keys and values."""
    kind = f"Terraform {rtype}.{safe(name)}"
    if rtype == "aws_elb":
        return _tf_classic(rel, line, kind, block, sep)
    disabled = _literal(attrs.get("disable_execute_api_endpoint", "false")) == "true"
    if rtype.startswith("aws_apigatewayv2_"):
        return _http_api(rel, line, kind, rtype.endswith("domain_name"), disabled)
    if rtype.startswith("aws_api_gateway_"):
        configured = re.search(r'endpoint_configuration"?\s*(?:[=:]\s*)?[\[{]', block)
        return _apigateway(rel, line, kind, rtype.endswith("domain_name"),
                           attrs.get("security_policy"),
                           _endpoint_type(block[configured.start():] if configured else None),
                           disabled, "endpoint_access_mode" in attrs)
    if rtype.startswith("az"):
        if rtype == "azurerm_cdn_frontdoor_custom_domain":
            # azurerm has no key exchange setting: the default applies.
            return [Listener(rel, line, kind, AZURE_DEFAULT, False, "", "azure")]
        if _is_azure_domain_type((_literal(attrs.get("type", '""')) or "").split("@", 1)[0]):
            return [_azure_listener(rel, line, kind, block, sep)]
        return []
    if rtype.startswith("google_"):
        if "post_quantum_key_exchange" in attrs:
            value = _literal(attrs["post_quantum_key_exchange"])
            return [Listener(rel, line, kind, value, True,
                             "" if value else safe(attrs["post_quantum_key_exchange"]), "gcp")]
        return [Listener(rel, line, kind, GCP_DEFAULT, False, "", "gcp")]
    if not _is_tls_listener(attrs.get("protocol"), "ssl_policy" in attrs,
                            "certificate_arn" in attrs):
        return []
    if "ssl_policy" in attrs:
        policy = _literal(attrs["ssl_policy"])
        return [Listener(rel, line, kind, policy, True,
                         "" if policy else safe(attrs["ssl_policy"]))]
    return [Listener(rel, line, kind, DEFAULT_POLICY, False)]


TF_RESOURCE_TYPES = ("aws_lb_listener", "aws_alb_listener", "google_compute_ssl_policy",
                     "google_compute_region_ssl_policy", "azurerm_cdn_frontdoor_custom_domain",
                     "azapi_resource", "aws_api_gateway_rest_api",
                     "aws_api_gateway_domain_name", "aws_apigatewayv2_api",
                     "aws_apigatewayv2_domain_name", "aws_elb")


def _json_blocks(value: object):
    """The objects of a Terraform JSON block value: an object, or an array of
    objects (both forms are allowed at every level)."""
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, dict):
            yield item


def _terraform_json(text: str, rel: str) -> list[Listener]:
    """The settings in a Terraform JSON file (*.tf.json, as written by CDK
    for Terraform and other generators): the same resources as in .tf files,
    with "${...}" template strings read as expressions."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    lines = text.splitlines()
    found = []
    for top in _json_blocks(data):
        for resources in _json_blocks(top.get("resource")):
            for rtype in TF_RESOURCE_TYPES:
                for named in _json_blocks(resources.get(rtype)):
                    for name, bodies in named.items():
                        for body in _json_blocks(bodies):
                            attrs = {k: json.dumps(v) for k, v in body.items()
                                     if k in TF_ATTRS}
                            line = next((n + 1 for n, l in enumerate(lines)
                                         if f'"{name}"' in l), 1)
                            found += _tf_resource(rtype, name, attrs, rel, line,
                                                  json.dumps(body, indent=1), ":")
        for modules in _json_blocks(top.get("module")):
            for name, bodies in modules.items():
                for body in _json_blocks(bodies):
                    found += _alb_module_json(name, body, rel, lines)
                    found += _elb_module_json(name, body, rel, lines)
    return found


def _alb_module_json(name: str, body: dict, rel: str, lines: list[str]) -> list[Listener]:
    """The listeners of a terraform-aws-modules/alb module block in
    Terraform JSON (see _terraform_alb_modules)."""
    if not ALB_MODULE_SOURCE_RE.search(str(body.get("source", ""))) or "listeners" not in body:
        return []
    module = f"Terraform module.{safe(name)}"
    line = next((n + 1 for n, l in enumerate(lines) if f'"{name}"' in l), 1)
    listeners = body["listeners"]
    if not isinstance(listeners, dict):  # "${var.listeners}" or similar
        return [Listener(rel, line, f"{module} listeners", None, True,
                         safe(json.dumps(listeners)))]
    default_protocol = body.get("default_protocol")
    found = []
    for key, listener in listeners.items():
        if not isinstance(listener, dict):
            continue
        attrs = {k: json.dumps(v) for k, v in listener.items()
                 if k in ("protocol", "ssl_policy", "certificate_arn")}
        protocol = attrs.get("protocol", None if default_protocol is None
                             else json.dumps(default_protocol))
        if not _is_tls_listener(protocol, "ssl_policy" in attrs, "certificate_arn" in attrs):
            continue
        at = next((n + 1 for n, l in enumerate(lines) if f'"{key}"' in l), line)
        kind = f"{module} listener {safe(key)}"
        if "ssl_policy" in attrs:
            policy = _literal(attrs["ssl_policy"])
            found.append(Listener(rel, at, kind, policy, True,
                                  "" if policy else safe(attrs["ssl_policy"])))
        else:
            found.append(Listener(rel, at, kind, ALB_MODULE_DEFAULT_POLICY, False))
    return found


# The terraform-aws-modules/alb module (v9 and later) creates its listeners
# from a `listeners` map. An HTTPS or TLS listener without ssl_policy gets
# the module's own default, not the API's (main.tf:
# coalesce(each.value.ssl_policy, "ELBSecurityPolicy-TLS13-1-3-2021-06")),
# and a listener without protocol gets the module's default_protocol (HTTP).
TF_MODULE_RE = re.compile(r'^\s*module\s+"([^"]+)"\s*\{')
ALB_MODULE_SOURCE_RE = re.compile(r"terraform-aws-modules/alb/aws|"
                                  r"terraform-aws-modules/terraform-aws-alb")
TF_OBJECT_RE = re.compile(r'^\s*"?([\w.-]+)"?\s*=\s*\{')


def _tf_depths(lines: list[str], start: int) -> list[tuple[int, int]]:
    """(line index, brace depth before the line) for the block that opens on
    line start, up to its closing line."""
    out, depth = [], 0
    for j in range(start, len(lines)):
        out.append((j, depth))
        # Braces inside strings and comments do not count.
        code = re.sub(r"(#|//).*$", "", re.sub(r'"(?:[^"\\]|\\.)*"', '""', lines[j]))
        depth += code.count("{") - code.count("}")
        if depth <= 0 and j > start:
            break
    return out


ELB_MODULE_SOURCE_RE = re.compile(r"terraform-aws-modules/elb/aws|"
                                  r"terraform-aws-modules/terraform-aws-elb")


def _terraform_elb_modules(text: str, rel: str) -> list[Listener]:
    """The HTTPS and SSL entries of the `listener` list of
    terraform-aws-modules/elb module blocks (Classic Load Balancers)."""
    if "module" not in text or not ELB_MODULE_SOURCE_RE.search(text):
        return []
    lines = text.splitlines()
    found = []
    for i, line in enumerate(lines):
        m = TF_MODULE_RE.match(line)
        if not m:
            continue
        block = _tf_depths(lines, i)
        top = {a.group(1): (j, a.group(2)) for j, d in block if d == 1
               for a in [re.match(r"^\s*(source|listener)\s*=\s*(.+?)\s*$", lines[j])] if a}
        if not ELB_MODULE_SOURCE_RE.search(top.get("source", (0, ""))[1]) or "listener" not in top:
            continue
        kind = f"Terraform module.{safe(m.group(1))} listener"
        start, value = top["listener"]
        if not value.startswith("["):  # var.listener, a local or a for expression
            found.append(_classic(rel, start + 1, kind, None, value))
            continue
        # The list's objects: { lb_protocol = "https", ... }, one per item.
        text_from = "\n".join(lines[start:start + 400])
        depth, obj_start, objects = 0, None, []
        for k, c in enumerate(text_from[text_from.index("["):]):
            pos = text_from.index("[") + k
            if c in "[{":
                depth += 1
                if c == "{" and depth == 2:
                    obj_start = pos
            elif c in "]}":
                depth -= 1
                if c == "}" and depth == 1 and obj_start is not None:
                    objects.append((obj_start, text_from[obj_start:pos + 1]))
                if depth == 0:
                    break
        for pos, obj in objects:
            attrs = dict(re.findall(r"(?:^|[\s{,])(lb_protocol|lb_port)\s*=\s*"
                                    r"(\"[^\"]*\"|[^,\s}]+)", obj))
            found += _classic_entry(rel, start + 1 + text_from[:pos].count("\n"), kind,
                                    attrs.get("lb_protocol"), attrs.get("lb_port"))
    return found


def _elb_module_json(name: str, body: dict, rel: str, lines: list[str]) -> list[Listener]:
    """The listener list of a terraform-aws-modules/elb module block in
    Terraform JSON (see _terraform_elb_modules)."""
    if not ELB_MODULE_SOURCE_RE.search(str(body.get("source", ""))) or "listener" not in body:
        return []
    kind = f"Terraform module.{safe(name)} listener"
    line = next((n + 1 for n, l in enumerate(lines) if f'"{name}"' in l), 1)
    listeners = body["listener"]
    if not isinstance(listeners, list):
        return [_classic(rel, line, kind, None, json.dumps(listeners))]
    found = []
    for item in listeners:
        if isinstance(item, dict):
            protocol = item.get("lb_protocol")
            found += _classic_entry(rel, line, kind,
                                    None if protocol is None else json.dumps(protocol),
                                    item.get("lb_port"))
    return found


def _terraform_alb_modules(text: str, rel: str) -> list[Listener]:
    """The listeners of terraform-aws-modules/alb module blocks."""
    if "module" not in text or not ALB_MODULE_SOURCE_RE.search(text):
        return []
    lines = text.splitlines()
    found = []
    for i, line in enumerate(lines):
        m = TF_MODULE_RE.match(line)
        if not m:
            continue
        block = _tf_depths(lines, i)
        top = {a.group(1): a.group(2) for j, d in block if d == 1
               for a in [re.match(r"^\s*(source|default_protocol|listeners)\s*=\s*(.+?)\s*$",
                                  lines[j])] if a}
        if not ALB_MODULE_SOURCE_RE.search(top.get("source", "")):
            continue
        module = f"Terraform module.{safe(m.group(1))}"
        if "listeners" not in top:
            continue
        opened = next((j for j, d in block if d == 1
                       and re.match(r"^\s*listeners\s*=\s*\{", lines[j])), None)
        if opened is None:  # listeners = var.listeners, a local or a for expression
            found.append(Listener(rel, i + 1, f"{module} listeners", None, True,
                                  safe(top["listeners"])))
            continue
        default_protocol = top.get("default_protocol")
        for j, d in _tf_depths(lines, opened):
            o = TF_OBJECT_RE.match(lines[j]) if d == 1 and j > opened else None
            if not o:
                continue
            attrs = {}
            for k, dk in _tf_depths(lines, j):
                a = TF_ATTR_RE.match(lines[k]) if dk == 1 else None
                if a:
                    attrs[a.group(1)] = a.group(2)
            if not _is_tls_listener(attrs.get("protocol", default_protocol),
                                    "ssl_policy" in attrs, "certificate_arn" in attrs):
                continue
            kind = f"{module} listener {safe(o.group(1))}"
            if "ssl_policy" in attrs:
                policy = _literal(attrs["ssl_policy"])
                found.append(Listener(rel, j + 1, kind, policy, True,
                                      "" if policy else safe(attrs["ssl_policy"])))
            else:
                found.append(Listener(rel, j + 1, kind, ALB_MODULE_DEFAULT_POLICY, False))
    return found


# --------------------------------------------------------------------------
# CloudFormation (JSON or YAML) and Kubernetes manifests (YAML)
# --------------------------------------------------------------------------

def _cfn_json(text: str, rel: str) -> list[Listener]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    resources = data.get("Resources") if isinstance(data, dict) else None
    if not isinstance(resources, dict):
        return []
    found = []
    lines = text.splitlines()
    globals_ = data.get("Globals") if isinstance(data.get("Globals"), dict) else {}
    sam_globals = {t: g if isinstance(g := globals_.get(section), dict) else {}
                   for t, section in SAM_GLOBALS.items()}
    for name, res in resources.items():
        if isinstance(res, dict) and res.get("Type") in CFN_APIGW_TYPES:
            line = next((n + 1 for n, l in enumerate(lines) if f'"{name}"' in l), 1)
            props = res.get("Properties")
            props = props if isinstance(props, dict) else {}
            props = {**sam_globals.get(res["Type"], {}), **props}
            found += _cfn_apigateway_json(rel, line, safe(name), res["Type"], props)
            continue
        if isinstance(res, dict) and res.get("Type") == CFN_CLASSIC_TYPE:
            props = res.get("Properties")
            listeners = props.get("Listeners") if isinstance(props, dict) else None
            line = next((n + 1 for n, l in enumerate(lines) if f'"{name}"' in l), 1)
            for listener in _cfn_if_items(listeners):
                if isinstance(listener, dict) and _classic_tls(
                        json.dumps(listener.get("Protocol", "")),
                        "SSLCertificateId" in listener):
                    found.append(_classic(rel, line, f"CloudFormation Classic Load Balancer "
                                                     f"{safe(name)}", listener.get(
                                                         "LoadBalancerPort")))
            continue
        if not isinstance(res, dict) or res.get("Type") != "AWS::ElasticLoadBalancingV2::Listener":
            continue
        props = res.get("Properties") or {}
        protocol = props.get("Protocol")
        if not _is_tls_listener(None if protocol is None else
                                json.dumps(protocol) if isinstance(protocol, str) else "{}",
                                "SslPolicy" in props, bool(props.get("Certificates"))):
            continue
        line = next((n + 1 for n, l in enumerate(lines) if f'"{name}"' in l), 1)
        kind = f"CloudFormation listener {safe(name)}"
        if "SslPolicy" in props:
            value = props["SslPolicy"]
            policy = value if isinstance(value, str) and POLICY_RE.match(value) else None
            found.append(Listener(rel, line, kind, policy, True,
                                  "" if policy else safe(json.dumps(value))))
        else:
            found.append(Listener(rel, line, kind, DEFAULT_POLICY, False))
    for rtype, (event, id_key, name) in SAM_IMPLICIT.items():
        if _sam_implicit_api_json(resources, event, id_key):
            line = next((n + 1 for n, l in enumerate(lines) if f'"{event}"' in l), 1)
            found += _cfn_apigateway_json(rel, line, name, rtype, sam_globals[rtype])
    return found


YAML_KEY_RE = re.compile(r"^(?P<indent>\s*)(?:-\s+)?(?P<key>[\w./:-]+|\"[^\"]+\"|'[^']+')\s*:\s*(?P<value>.*?)\s*$")


def _yaml_entries(text: str):
    """(line number, indent, key, value) for every 'key: value' line, with
    quotes around keys and plain values removed and comments dropped."""
    for n, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        m = YAML_KEY_RE.match(line)
        if not m:
            continue
        value = re.sub(r"\s+#.*$", "", m.group("value"))
        yield n, len(m.group("indent")), m.group("key").strip("\"'"), value


CFN_LISTENER_KEYS = ("Protocol", "SslPolicy", "Certificates")


def _cfn_yaml(text: str, rel: str) -> list[Listener]:
    return (_cfn_listeners_yaml(text, rel) + _cfn_classic_yaml(text, rel)
            + _cfn_apigateway_yaml(text, rel))


# --------------------------------------------------------------------------
# AWS Classic Load Balancers (TLS 1.2 at most, whatever the policy)
# --------------------------------------------------------------------------

CFN_CLASSIC_TYPE = "AWS::ElasticLoadBalancing::LoadBalancer"


def _cfn_if_items(value: object) -> list:
    """The items of a CloudFormation list that may be written with Fn::If,
    at the top or per item: the items of every branch, each once."""
    out: list = []

    def walk(v: object, top: bool) -> None:
        if isinstance(v, dict) and len(v) == 1 and "Fn::If" in v:
            branches = v["Fn::If"]
            for branch in branches[1:] if isinstance(branches, list) else []:
                walk(branch, top)
        elif isinstance(v, list) and top:
            for item in v:
                walk(item, False)
        elif isinstance(v, dict) and v != {"Ref": "AWS::NoValue"} and v not in out:
            out.append(v)

    walk(value, True)
    return out


def _classic_tls(protocol: str, has_certificate: bool) -> bool:
    """Whether a Classic Load Balancer listener ends TLS: its protocol
    (as written) is HTTPS or SSL, or it is not a literal and the listener
    has a certificate, which only HTTPS and SSL listeners take."""
    literal = _literal(protocol)
    if literal is not None:
        return literal.upper() in ("HTTPS", "SSL")
    return has_certificate


def _classic(rel: str, line: int, kind: str, port: object = None, raw: str = "") -> Listener:
    """A Classic Load Balancer HTTPS or SSL listener; with raw (the protocol
    or listener list as written), one that may be one (unknown)."""
    port_text = _literal(str(port)) if isinstance(port, (str, int)) else None
    return Listener(rel, line, kind + (f" port {port_text}" if port_text else ""), None, True,
                    safe(raw), "aws-classic")


def _classic_entry(rel: str, line: int, kind: str, protocol: str | None,
                   port: object) -> list[Listener]:
    """One listener generated from a collection (a dynamic block's content
    or a module's listener list): its certificate may be null for HTTP
    entries, so only a literal protocol decides; an expression is unknown."""
    literal = _literal(protocol) if protocol is not None else None
    if literal is not None:
        return [_classic(rel, line, kind, port)] if literal.upper() in ("HTTPS", "SSL") else []
    return [_classic(rel, line, kind, port, protocol or "lb_protocol not set")]


def _tf_classic(rel: str, line: int, kind: str, block: str, sep: str) -> list[Listener]:
    """The HTTPS and SSL listener blocks of a Terraform aws_elb (HCL, or the
    JSON body of Terraform JSON when sep is ":")."""
    found = []
    if sep == ":":
        try:
            body = json.loads(block)
        except ValueError:
            return []
        if not isinstance(body, dict):
            return []
        for listener in _json_blocks(body.get("listener")):
            if _classic_tls(json.dumps(listener.get("lb_protocol", "")),
                            "ssl_certificate_id" in listener):
                found.append(_classic(rel, line, kind, listener.get("lb_port")))
        for dynamic in _json_blocks(body.get("dynamic")):
            for generated in _json_blocks(dynamic.get("listener")):
                for content in _json_blocks(generated.get("content")):
                    protocol = content.get("lb_protocol")
                    found += _classic_entry(rel, line, kind + " dynamic listener",
                                            None if protocol is None else json.dumps(protocol),
                                            content.get("lb_port"))
        return found
    # dynamic "listener" { for_each = ...; content { lb_protocol = ... } }
    for m in re.finditer(r'\bdynamic\s+"listener"\s*\{', block):
        at = line + block[:m.start()].count("\n")
        content = re.compile(r"\bcontent\s*\{([^{}]*)\}").search(block, m.end())
        body = content.group(1) if content else ""
        attrs = dict(re.findall(r"(?m)^\s*(lb_protocol|lb_port)\s*=\s*(.+?)\s*(?:#.*|//.*)?$",
                                body))
        found += _classic_entry(rel, at, kind + " dynamic listener",
                                attrs.get("lb_protocol"), attrs.get("lb_port"))
    for m in re.finditer(r"(?m)^\s*listener\s*\{([^{}]*)\}", block):
        attrs = dict(re.findall(r"(?m)^\s*(lb_protocol|lb_port|ssl_certificate_id)\s*=\s*"
                                r"(.+?)\s*(?:#.*|//.*)?$", m.group(1)))
        if _classic_tls(attrs.get("lb_protocol", '""'), "ssl_certificate_id" in attrs):
            at = m.start() + m.group(0).index("listener")
            found.append(_classic(rel, line + block[:at].count("\n"), kind,
                                  attrs.get("lb_port")))
    return found


def _cfn_classic_yaml(text: str, rel: str) -> list[Listener]:
    """The HTTPS and SSL listeners of the Classic Load Balancers in a YAML
    template, block or flow style."""
    if CFN_CLASSIC_TYPE not in text:
        return []
    lines = text.splitlines()
    entries = list(_yaml_entries(text))
    found = []
    for idx, (n, indent, key, value) in enumerate(entries):
        if key != "Type" or value.strip("\"'") != CFN_CLASSIC_TYPE:
            continue
        owner = next((k for k in range(idx - 1, -1, -1) if entries[k][1] < indent), None)
        if owner is None:
            continue
        properties = _yaml_children(entries, owner).get("Properties")
        props = _yaml_mapping(properties, entries, lines) if properties else {}
        if "Listeners" not in props:
            continue
        kind = f"CloudFormation Classic Load Balancer {safe(entries[owner][2])}"
        for line, item in _yaml_list_items(props["Listeners"], lines):
            protocol = re.search(r"(?<![A-Za-z])Protocol\s*:\s*([^,}\n#]+)", item)
            port = re.search(r"LoadBalancerPort\s*:\s*([^,}\n#]+)", item)
            if _classic_tls(protocol.group(1).strip() if protocol else '""',
                            "SSLCertificateId" in item):
                found.append(_classic(rel, line, kind, port.group(1).strip() if port else None))
    return found


def _yaml_list_items(child: tuple[int, str, list], lines: list[str]) -> list[tuple[int, str]]:
    """The items of a YAML list value (block list of mappings or flow
    sequence) as (line, text)."""
    line, value, _ = child
    text = _yaml_text(child, lines)
    if value.startswith("["):
        # A flow sequence of flow mappings: one item per {...}.
        items, depth, start = [], 0, 0
        for i, c in enumerate(text):
            if c == "{":
                depth += 1
                if depth == 1:
                    start = i
            elif c == "}":
                depth -= 1
                if depth == 0:
                    items.append((line + text[:start].count("\n"), text[start:i + 1]))
        return items
    items: list[tuple[int, list[str]]] = []
    indent = None
    for offset, raw in enumerate(text.split("\n")[1:], start=1):
        stripped = raw.lstrip()
        if stripped.startswith("- ") or stripped == "-":
            here = len(raw) - len(stripped)
            if indent is None or here <= indent:
                indent = here
                items.append((line + offset, [stripped[1:]]))
                continue
        if items:
            items[-1][1].append(raw)
    return [(n, "\n".join(body)) for n, body in items]


def _cfn_listeners_yaml(text: str, rel: str) -> list[Listener]:
    if "AWS::ElasticLoadBalancingV2::Listener" not in text:
        return []
    entries = list(_yaml_entries(text))
    found = []
    for idx, (n, indent, key, value) in enumerate(entries):
        if key != "Type" or value.strip("\"'") != "AWS::ElasticLoadBalancingV2::Listener":
            continue
        # The resource is the mapping one level up: its name is the closest
        # earlier key with a smaller indent; its properties follow until a
        # key at that smaller indent or less.
        owner = next(((ln, ind, k) for ln, ind, k, _ in reversed(entries[:idx]) if ind < indent),
                     None)
        if owner is None:
            continue
        props = {}
        for ln, ind, k, v in entries[idx + 1:]:
            if ind <= owner[1]:
                break
            if k in CFN_LISTENER_KEYS and k not in props:
                props[k] = v
        for ln, ind, k, v in reversed(entries[:idx]):
            if ind <= owner[1]:
                break
            if k in CFN_LISTENER_KEYS and k not in props:
                props[k] = v
        flow = None
        for side in (entries[idx + 1:], list(reversed(entries[:idx]))):
            for ln, ind, k, v in side:
                if ind <= owner[1]:
                    break
                if k == "Properties" and ind == indent and v.startswith("{"):
                    flow = flow or ln
        if flow is not None:
            # Properties: {Protocol: HTTPS, SslPolicy: ..., ...}, on one or more lines
            for k, v in _flow_mapping(text.splitlines(), flow).items():
                if k in CFN_LISTENER_KEYS:
                    props.setdefault(k, v)
        if not _is_tls_listener(props.get("Protocol"), "SslPolicy" in props,
                                "Certificates" in props):
            continue
        kind = f"CloudFormation listener {safe(owner[2])}"
        if "SslPolicy" in props:
            policy = _literal(props["SslPolicy"])
            if policy is not None and not POLICY_RE.match(policy):
                policy = None
            raw = safe(props["SslPolicy"]) or "a mapping on the next lines, such as Fn::If"
            found.append(Listener(rel, owner[0], kind, policy, True, "" if policy else raw))
        else:
            found.append(Listener(rel, owner[0], kind, DEFAULT_POLICY, False))
    return found


def _flow_mapping(lines: list[str], line: int) -> dict[str, str]:
    """The top-level `key: value` pairs of a YAML flow mapping that starts
    after the first ": {" on line (1-based) and may go on over the next
    lines; values are kept as written."""
    text = "\n".join(lines[line - 1:line + 199])
    text = text[text.index("{", text.index(":")):]
    pairs, depth, quote, item = {}, 0, "", []
    for c in text:
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote = c
        elif c in "{[":
            depth += 1
            if depth == 1:
                continue
        elif c in "}]":
            depth -= 1
        if depth == 0 or (depth == 1 and not quote and c == ","):
            key, sep, value = "".join(item).partition(":")
            if sep:
                pairs.setdefault(key.strip().strip("\"'"), value.strip())
            item = []
            if depth == 0:
                break
            continue
        item.append(c)
    return pairs


# --------------------------------------------------------------------------
# Amazon API Gateway APIs (Terraform, CloudFormation, SAM)
# --------------------------------------------------------------------------

# REST APIs and domain names, then API Gateway v2 (HTTP and WebSocket APIs
# and their domain names, where TLS_1_2 is the only policy).
CFN_APIGW_TYPES = ("AWS::ApiGateway::RestApi", "AWS::ApiGateway::DomainName",
                   "AWS::Serverless::Api", "AWS::ApiGatewayV2::Api",
                   "AWS::ApiGatewayV2::DomainName", "AWS::Serverless::HttpApi")
CFN_APIGW_SHORT = {"AWS::ApiGateway::RestApi": "REST API",
                   "AWS::ApiGateway::DomainName": "domain name",
                   "AWS::Serverless::Api": "SAM API",
                   "AWS::ApiGatewayV2::Api": "HTTP or WebSocket API",
                   "AWS::ApiGatewayV2::DomainName": "v2 domain name",
                   "AWS::Serverless::HttpApi": "SAM HTTP API"}
# SAM's Globals section for each SAM API type.
SAM_GLOBALS = {"AWS::Serverless::Api": "Api", "AWS::Serverless::HttpApi": "HttpApi"}
# The APIs that SAM creates for functions whose events of a type name no
# API: type -> (event type, the key that names an API, report name).
SAM_IMPLICIT = {
    "AWS::Serverless::Api": ("Api", "RestApiId",
                             "ServerlessRestApi (implicit, from Api events)"),
    "AWS::Serverless::HttpApi": ("HttpApi", "ApiId",
                                 "ServerlessHttpApi (implicit, from HttpApi events)")}
SAM_IMPLICIT_API = SAM_IMPLICIT["AWS::Serverless::Api"][2]


def _sam_implicit_api_json(resources: dict, event_type: str, id_key: str) -> bool:
    """Whether a JSON template has a function event of event_type that names
    no API (no id_key)."""
    for res in resources.values():
        if not isinstance(res, dict) or res.get("Type") != "AWS::Serverless::Function":
            continue
        events = (res.get("Properties") or {}).get("Events")
        for event in (events.values() if isinstance(events, dict) else []):
            if isinstance(event, dict) and event.get("Type") == event_type and \
                    id_key not in (event.get("Properties") or {}):
                return True
    return False


def _http_api(rel: str, line: int, kind: str, domain: bool,
              disabled: bool) -> list[Listener]:
    """One API Gateway v2 API (domain False) or domain name: TLS_1_2 always.
    An API whose execute-api endpoint is turned off takes no connections."""
    if disabled and not domain:
        return []
    return [Listener(rel, line, kind, "TLS_1_2", False, "", "apigateway",
                     endpoint="REGIONAL", http_api=True)]


def _endpoint_type(text: str | None, default: str = "EDGE") -> str:
    """The endpoint type in the text of an endpoint configuration (EDGE,
    REGIONAL or PRIVATE), default when there is none (EDGE for REST APIs
    and their domain names; SAM makes a Domain REGIONAL), or "" when it is
    not a literal."""
    if text is None:
        return default
    m = re.search(r"\b(" + "|".join(APIGW_ENDPOINT_TYPES) + r")\b", text[:400])
    return m.group(1) if m else ""


def _apigateway(rel: str, line: int, kind: str, domain: bool, policy: str | None,
                endpoint: str, disabled: bool, access_mode: bool = True) -> list[Listener]:
    """The security policy of one REST API (domain False) or custom domain
    name, from its value as written (None: not set). An API whose
    execute-api endpoint is turned off takes no connections."""
    if disabled and not domain:
        return []
    if policy is None:
        default = APIGW_PRIVATE_DEFAULT if domain or endpoint == "PRIVATE" else APIGW_API_DEFAULT
        return [Listener(rel, line, kind, default, False, "", "apigateway", endpoint=endpoint)]
    # Policy names have underscores, which _literal does not take unquoted.
    m = re.fullmatch(r'"([^"$]*)"|\'([^\'$]*)\'|([A-Za-z0-9_]+)', policy.strip().rstrip(","))
    literal = next(g for g in m.groups() if g is not None) if m else None
    if literal is not None and not APIGW_POLICY_RE.match(literal):
        literal = None
    return [Listener(rel, line, kind, literal, True, "" if literal else safe(policy),
                     "apigateway", endpoint=endpoint, access_mode=access_mode)]


def _cfn_apigateway_json(rel: str, line: int, name: str, rtype: str,
                         props: dict) -> list[Listener]:
    """One AWS::ApiGateway::RestApi, ::DomainName or AWS::Serverless::Api
    (and the custom domain name in its Domain) from a JSON template."""
    def policy(values: dict) -> str | None:
        if "SecurityPolicy" not in values:
            return None
        value = values["SecurityPolicy"]
        return json.dumps(value) if isinstance(value, str) else "{...}"

    def endpoint(values: dict, default: str = "EDGE") -> str:
        return _endpoint_type(json.dumps(values["EndpointConfiguration"])
                              if "EndpointConfiguration" in values else None, default)

    domain = rtype.endswith("DomainName")
    short = CFN_APIGW_SHORT[rtype]
    disabled = props.get("DisableExecuteApiEndpoint") is True
    sam_domain = props.get("Domain") if rtype.startswith("AWS::Serverless::") else None
    if rtype in ("AWS::ApiGatewayV2::Api", "AWS::ApiGatewayV2::DomainName",
                 "AWS::Serverless::HttpApi"):
        found = _http_api(rel, line, f"CloudFormation {short} {name}", domain, disabled)
        if isinstance(sam_domain, dict):
            found += _http_api(rel, line, f"CloudFormation {short} {name} Domain", True, False)
        return found
    found = _apigateway(rel, line, f"CloudFormation {short} {name}", domain, policy(props),
                        endpoint(props), disabled, "EndpointAccessMode" in props)
    if isinstance(sam_domain, dict):
        found += _apigateway(rel, line, f"CloudFormation SAM API {name} Domain", True,
                             policy(sam_domain), endpoint(sam_domain, "REGIONAL"), False,
                             "EndpointAccessMode" in sam_domain)
    return found


def _yaml_subtree(entries: list, idx: int) -> list:
    """The entries under entries[idx] (those after it with a larger indent)."""
    indent = entries[idx][1]
    out = []
    for entry in entries[idx + 1:]:
        if entry[1] <= indent:
            break
        out.append(entry)
    return out


def _yaml_children(entries: list, idx: int) -> dict[str, tuple[int, str, list]]:
    """The direct children of the mapping at entries[idx]: key -> (line,
    value, the child's own subtree)."""
    subtree = _yaml_subtree(entries, idx)
    if not subtree:
        return {}
    level = min(e[1] for e in subtree)
    children = {}
    for k, entry in enumerate(subtree):
        if entry[1] == level and entry[2] not in children:
            children[entry[2]] = (entry[0], entry[3], _yaml_subtree(subtree, k))
    return children


def _cfn_apigateway_yaml(text: str, rel: str) -> list[Listener]:
    """The REST APIs, domain names and SAM APIs of a YAML template, and
    SAM's implicit API."""
    if not any(t in text for t in (*CFN_APIGW_TYPES, "AWS::Serverless::Function")):
        return []
    lines = text.splitlines()
    entries = list(_yaml_entries(text))
    found = []
    # SAM's Globals: Api: settings apply to every AWS::Serverless::Api,
    # the implicit one included; the resource's own settings win.
    top = {e[2]: k for k, e in enumerate(entries) if e[1] == 0}
    globals_ = _yaml_children(entries, top["Globals"]) if "Globals" in top else {}
    sam_globals = {t: _yaml_mapping(globals_[section], entries, lines)
                   if section in globals_ else {} for t, section in SAM_GLOBALS.items()}
    events = {event: rtype for rtype, (event, _, _) in SAM_IMPLICIT.items()}
    implicit: dict[str, int] = {}
    for idx, (n, indent, key, value) in enumerate(entries):
        rtype = value.strip("\"'")
        if key != "Type":
            continue
        owner = next((k for k in range(idx - 1, -1, -1) if entries[k][1] < indent), None)
        if rtype in events and owner is not None and events[rtype] not in implicit:
            # A function's Api (HttpApi) event that names no API: SAM
            # creates the implicit ServerlessRestApi (ServerlessHttpApi).
            event = _yaml_children(entries, owner).get("Properties")
            id_key = SAM_IMPLICIT[events[rtype]][1]
            if id_key not in (_yaml_mapping(event, entries, lines) if event else {}):
                implicit[events[rtype]] = entries[owner][0]
        if rtype not in CFN_APIGW_TYPES or owner is None:
            continue
        properties = _yaml_children(entries, owner).get("Properties")
        props = _yaml_mapping(properties, entries, lines) if properties else {}
        props = {**sam_globals.get(rtype, {}), **props}
        found += _cfn_apigateway_props(rel, entries[owner][0], safe(entries[owner][2]),
                                       rtype, props, entries, lines)
    if "AWS::Serverless" in text:
        for rtype, line in implicit.items():
            found += _cfn_apigateway_props(rel, line, SAM_IMPLICIT[rtype][2], rtype,
                                           sam_globals[rtype], entries, lines)
    return found


def _yaml_mapping(child: tuple[int, str, list], entries: list,
                  lines: list[str]) -> dict[str, tuple[int, str, list]]:
    """The mapping that is the value of a child from _yaml_children, block
    or flow style: key -> (line, value, subtree); flow values have no
    subtree."""
    line, value, _ = child
    if value.startswith("{"):
        return {k: (line, v, []) for k, v in _flow_mapping(lines, line).items()}
    idx = next(k for k, e in enumerate(entries) if e[0] == line)
    return _yaml_children(entries, idx)


def _yaml_text(child: tuple[int, str, list], lines: list[str]) -> str:
    """A YAML value as text: the value on its line and the lines under it
    (list items included), up to the next line indented as far or less."""
    line, value, _ = child
    indent = len(lines[line - 1]) - len(lines[line - 1].lstrip())
    under = []
    for text in lines[line:]:
        stripped = text.strip()
        if stripped and not stripped.startswith("#"):
            if len(text) - len(text.lstrip()) <= indent:
                break
        under.append(text)
    return "\n".join([value, *under])


def _cfn_apigateway_props(rel: str, line: int, name: str, rtype: str,
                          props: dict[str, tuple[int, str, list]], entries: list,
                          lines: list[str]) -> list[Listener]:
    domain = rtype.endswith("DomainName")
    short = CFN_APIGW_SHORT[rtype]

    def endpoint(values: dict, default: str = "EDGE") -> str:
        if "EndpointConfiguration" not in values:
            return _endpoint_type(None, default)
        return _endpoint_type(_yaml_text(values["EndpointConfiguration"], lines))

    def policy(values: dict) -> str | None:
        if "SecurityPolicy" not in values:
            return None
        return values["SecurityPolicy"][1] or "a mapping on the next lines, such as Fn::If"

    disabled = props.get("DisableExecuteApiEndpoint", (0, "", []))[1].lower() == "true"
    sam_domain = (_yaml_mapping(props["Domain"], entries, lines)
                  if rtype.startswith("AWS::Serverless::") and "Domain" in props else {})
    if rtype in ("AWS::ApiGatewayV2::Api", "AWS::ApiGatewayV2::DomainName",
                 "AWS::Serverless::HttpApi"):
        found = _http_api(rel, line, f"CloudFormation {short} {name}", domain, disabled)
        if sam_domain:
            found += _http_api(rel, line, f"CloudFormation {short} {name} Domain", True, False)
        return found
    found = _apigateway(rel, line, f"CloudFormation {short} {name}", domain, policy(props),
                        endpoint(props), disabled, "EndpointAccessMode" in props)
    if sam_domain:
        found += _apigateway(rel, line, f"CloudFormation SAM API {name} Domain", True,
                             policy(sam_domain), endpoint(sam_domain, "REGIONAL"), False,
                             "EndpointAccessMode" in sam_domain)
    return found


@dataclass
class _K8sObject:
    """The parts of one Kubernetes object that decide an AWS listener policy."""
    path: str
    line: int                     # 1-based line of the object's first key
    kind: str
    name: str
    entries: dict[str, tuple[int, str]]   # key -> (line, value), first occurrence
    ingress_class: str = ""       # Ingress: spec.ingressClassName or the annotation
    params: str = ""              # IngressClass: spec.parameters.name of an IngressClassParams


def _k8s_objects(text: str, rel: str) -> list[_K8sObject]:
    """The Ingress, Service, IngressClass and IngressClassParams objects of a
    YAML file that may configure an AWS load balancer listener."""
    if not re.search(r"alb\.ingress\.kubernetes\.io/|aws-load-balancer-ssl|IngressClass", text):
        return []
    objects = []
    offset = 0
    for doc in re.split(r"(?m)^---\s*$", text):
        listed = [(n + offset, indent, k, v) for n, indent, k, v in _yaml_entries(doc)]
        offset += doc.count("\n")
        if not listed:
            continue
        entries: dict[str, tuple[int, str]] = {}
        for n, _, k, v in listed:
            entries.setdefault(k, (n, v))
        top = {k: v.strip("\"'") for _, indent, k, v in listed if indent == 0}
        name = next((v for _, indent, k, v in listed if k == "name" and indent > 0), "")
        obj = _K8sObject(rel, listed[0][0], top.get("kind", ""),
                         safe(name.strip("\"'")) or "unnamed", entries)
        if obj.kind == "Ingress":
            value = entries.get("ingressClassName", entries.get("kubernetes.io/ingress.class",
                                                                (0, "")))[1]
            obj.ingress_class = value.strip("\"'")
        elif obj.kind == "IngressClass":
            obj.params = _ingress_class_params(listed)
        objects.append(obj)
    return objects


def _ingress_class_params(listed: list[tuple[int, int, str, str]]) -> str:
    """The IngressClassParams an IngressClass names in spec.parameters, or ""."""
    keys = [k for _, _, k, _ in listed]
    if "parameters" not in keys:
        return ""
    at = keys.index("parameters")
    depth = listed[at][1]
    params: dict[str, str] = {}
    for _, indent, k, v in listed[at + 1:]:
        if indent <= depth:
            break
        params.setdefault(k, v.strip("\"'"))
    return params.get("name", "") if params.get("kind") == "IngressClassParams" else ""


def _kubernetes(objects: list[_K8sObject]) -> list[Listener]:
    """AWS Load Balancer Controller listeners: an IngressClassParams
    spec.sslPolicy, which overrides the ssl-policy annotation of every
    Ingress of its class; an Ingress with an HTTPS listener (a certificate-arn
    annotation, or HTTPS in listen-ports, for certificate discovery); a
    Service with a TLS listener (ssl-cert annotation)."""
    found = []
    params = {o.name: o for o in objects if o.kind == "IngressClassParams"}
    class_params = {o.name: o.params for o in objects if o.kind == "IngressClass" and o.params}
    for o in objects:
        if o.kind == "IngressClassParams" and "sslPolicy" in o.entries:
            line, value = o.entries["sslPolicy"]
            policy = _literal(value)
            found.append(Listener(o.path, line, f"Kubernetes IngressClassParams {o.name} "
                                  "(spec.sslPolicy)", policy, True,
                                  "" if policy else safe(value)))
    for o in objects:
        if o.kind == "IngressClassParams" or o.kind == "IngressClass":
            continue
        is_service = NLB_POLICY_ANNOTATION in o.entries or NLB_CERT_ANNOTATION in o.entries
        if o.kind == "Service" or (is_service and o.kind != "Ingress"):
            policy_key, cert_key, kind_name = NLB_POLICY_ANNOTATION, NLB_CERT_ANNOTATION, "Service"
            tls = cert_key in o.entries
        else:
            policy_key, cert_key, kind_name = ALB_POLICY_ANNOTATION, ALB_CERT_ANNOTATION, "Ingress"
            class_obj = params.get(class_params.get(o.ingress_class, ""))
            listen_ports = o.entries.get(ALB_LISTEN_PORTS_ANNOTATION, (0, ""))[1]
            tls = (cert_key in o.entries or "HTTPS" in listen_ports.upper()
                   or (class_obj is not None and "certificateArn" in class_obj.entries))
            if class_obj is not None and "sslPolicy" in class_obj.entries:
                if tls or policy_key in o.entries:
                    # The class's policy applies; the annotation, if any, is ignored.
                    line = o.entries.get(policy_key, o.entries.get(cert_key, (o.line, "")))[0]
                    value = class_obj.entries["sslPolicy"][1]
                    policy = _literal(value)
                    ignored = ("; its ssl-policy annotation is ignored"
                               if policy_key in o.entries else "")
                    found.append(Listener(o.path, line, f"Kubernetes Ingress {o.name} (policy from "
                                          f"IngressClassParams {class_obj.name}{ignored})",
                                          policy, True, "" if policy else safe(value)))
                continue
        if policy_key in o.entries:
            line, value = o.entries[policy_key]
            policy = _literal(value)
            found.append(Listener(o.path, line, f"Kubernetes {kind_name} {o.name} "
                                  f"({policy_key})", policy, True, "" if policy else safe(value)))
        elif tls:
            line = o.entries.get(cert_key, o.entries.get(ALB_LISTEN_PORTS_ANNOTATION,
                                                         (o.line, "")))[0]
            found.append(Listener(o.path, line, f"Kubernetes {kind_name} {o.name} "
                                  f"(no {policy_key.rsplit('/', 1)[1]} annotation)",
                                  DEFAULT_POLICY, False))
    return found


# --------------------------------------------------------------------------
# Azure Front Door custom domains (ARM JSON, Bicep, Terraform azapi)
# --------------------------------------------------------------------------

def _is_azure_domain_type(full_type: str) -> bool:
    # Resource types are case-insensitive in Azure Resource Manager.
    return full_type.lower() == AZURE_DOMAIN_TYPE.lower()


def _azure_policy(value: object) -> tuple[str | None, str]:
    """(policy name, raw text when it is not a literal)."""
    if isinstance(value, str) and not value.startswith("["):
        for name in (*AZURE_PQ_POLICIES, AZURE_CUSTOM):
            if value.lower() == name.lower():
                return name, ""
    return None, safe(json.dumps(value) if not isinstance(value, str) else value.lstrip("["))


def _azure_groups(value: object) -> tuple[str, ...] | None:
    """The group names of a literal list, or None for an expression."""
    if not isinstance(value, list) or not all(
            isinstance(g, str) and not g.startswith("[") for g in value):
        return None
    canonical = {g.lower(): g for g in AZURE_GROUPS}
    return tuple(canonical.get(g.lower(), safe(g)) for g in value)


def _azure_from(rel: str, line: int, kind: str, tls: dict) -> Listener:
    if "serverTlsGroupPolicy" not in tls:
        return Listener(rel, line, kind, AZURE_DEFAULT, False, "", "azure")
    policy, raw = _azure_policy(tls["serverTlsGroupPolicy"])
    groups = None
    if policy == AZURE_CUSTOM:  # serverTlsGroups only counts with Custom
        groups = _azure_groups(tls.get("serverTlsGroups"))
        if groups is None:
            raw = (safe(str(tls["serverTlsGroups"]).lstrip("["))
                   if "serverTlsGroups" in tls else "no serverTlsGroups")
    return Listener(rel, line, kind, policy, True, raw, "azure", groups)


def _arm_resources(resources: object, parent: str = ""):
    """(full type, resource) for every resource of an ARM template, nested
    resources included; languageVersion 2.0 templates name them in a map."""
    items = resources.values() if isinstance(resources, dict) else resources
    if not isinstance(items, list) and not isinstance(resources, dict):
        return
    for res in items:
        if not isinstance(res, dict) or not isinstance(res.get("type"), str):
            continue
        full = res["type"] if "/" in res["type"] or not parent else f"{parent}/{res['type']}"
        yield full, res
        yield from _arm_resources(res.get("resources") or [], full)


def _arm_json(text: str, rel: str) -> list[Listener]:
    if "customdomains" not in text.lower():
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict) or "resources" not in data:
        return []
    found = []
    lines = text.splitlines()
    type_lines = [n + 1 for n, l in enumerate(lines)
                  if re.search(r'"type"\s*:\s*"[^"]*customDomains"', l, re.I)]
    domains = [res for full, res in _arm_resources(data["resources"])
               if _is_azure_domain_type(full)]
    for index, res in enumerate(domains):
        line = type_lines[index] if index < len(type_lines) else 1
        name = res.get("name")
        named = isinstance(name, str) and not name.startswith("[")
        kind = f"ARM template custom domain {safe(name) if named else '(name from an expression)'}"
        props = res.get("properties") if isinstance(res.get("properties"), dict) else {}
        tls = props.get("tlsSettings") if isinstance(props.get("tlsSettings"), dict) else {}
        found.append(_azure_from(rel, line, kind, tls))
    return found


BICEP_RESOURCE_RE = re.compile(r"^\s*resource\s+(\w+)\s+'([^'@]+)@[^']*'\s*(existing\s*)?=")
BICEP_STRING_RE = re.compile(r"'(?:[^'\\]|\\.)*'")


STRING_LITERAL_RE = re.compile(r"'([^'$\\]*)'|\"([^\"$\\]*)\"")


def _hcl_or_bicep_value(block: str, key: str, sep: str) -> tuple[bool, object]:
    """(found, value) of `key: value` (Bicep) or `key = value` (HCL) in a
    block, also inside a one-line object: a string literal, a list of string
    literals, or "[" and the text of anything else (an expression)."""
    m = re.search(rf"(?<![\w.$])[\"']?{key}[\"']?\s*{re.escape(sep)}\s*", block)
    if not m:
        return False, None
    rest = block[m.end():]
    if rest.startswith("["):
        end = rest.find("]")
        body = rest[1:end] if end >= 0 else rest[1:]
        items = [t for t in re.split(r"[,\s]+", re.sub(r"(?m)(//|#).*$", "", body)) if t]
        values = []
        for item in items:
            lit = STRING_LITERAL_RE.fullmatch(item)
            if not lit:
                return True, "[" + body.strip()
            values.append(next(g for g in lit.groups() if g is not None))
        return True, values
    lit = STRING_LITERAL_RE.match(rest)
    if lit:
        return True, next(g for g in lit.groups() if g is not None)
    return True, "[" + re.split(r"[\n,}]|//|#", rest, maxsplit=1)[0].strip()


def _azure_listener(rel: str, line: int, kind: str, block: str, sep: str) -> Listener:
    tls = {}
    for key in ("serverTlsGroupPolicy", "serverTlsGroups"):
        found, value = _hcl_or_bicep_value(block, key, sep)
        if found:
            tls[key] = value
    return _azure_from(rel, line, kind, tls)


def _bicep(text: str, rel: str) -> list[Listener]:
    lines = text.splitlines()
    profiles_declared = "microsoft.cdn/profiles@" in text.lower()
    found = []
    for i, line in enumerate(lines):
        m = BICEP_RESOURCE_RE.match(line)
        if not m or m.group(3):
            continue  # an existing resource is configured elsewhere
        full = m.group(2)
        if "/" not in full and profiles_declared:
            full = f"Microsoft.Cdn/profiles/{full}"  # a child declared in its profile
        if not _is_azure_domain_type(full):
            continue
        depth = 0
        for j in range(i, len(lines)):
            stripped = BICEP_STRING_RE.sub("''", lines[j])
            depth += stripped.count("{") - stripped.count("}")
            if depth <= 0 and "{" in "".join(lines[i:j + 1]):
                break
        found.append(_azure_listener(rel, i + 1, f"Bicep custom domain {safe(m.group(1))}",
                                     "\n".join(lines[i:j + 1]), ":"))
    return found


# --------------------------------------------------------------------------
# Kubernetes ingress controllers and gateways (YAML)
# --------------------------------------------------------------------------

K8S_KEY_RE = re.compile(r"^(?P<indent>\s*)(?:-\s+)?(?P<key>ssl-ecdh-curve|ecdhCurves|curvePreferences)"
                        r"[\"']?\s*:\s*(?P<value>.*?)\s*$")
YAML_LIST_ITEM_RE = re.compile(r"^(?P<indent>\s*)-\s+(?P<value>.*?)\s*$")


def _yaml_scalar(value: str) -> str | None:
    """A plain or quoted YAML scalar, or None for a template or an empty value."""
    value = re.sub(r"\s+#.*$", "", value).strip()
    if not value or "{{" in value or value.startswith(("$", "&", "*", "!", "|", ">")):
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value if re.fullmatch(r"[A-Za-z0-9_:.,@ -]+", value) else None


def _yaml_list(lines: list[str], i: int, indent: int, value: str) -> tuple[str, ...] | None:
    """The items of the list at line i: flow style ([a, b]) or block style
    on the following lines; None when any item is not a literal."""
    value = re.sub(r"\s+#.*$", "", value).strip()
    if value.startswith("["):
        if not value.endswith("]"):
            return None
        items = [_yaml_scalar(v) for v in value[1:-1].split(",") if v.strip()]
        return None if None in items else tuple(items)
    if value:
        return None
    items = []
    for line in lines[i + 1:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = YAML_LIST_ITEM_RE.match(line)
        if not m or len(m.group("indent")) < indent:
            break
        item = _yaml_scalar(m.group("value"))
        if item is None:
            return None
        items.append(item)
    return tuple(items)


def _k8s_owner(lines: list[str], i: int, indent: int) -> str:
    """The key that holds line i (the closest earlier key with less indent)."""
    for line in reversed(lines[:i]):
        m = YAML_KEY_RE.match(line)
        if m and line.strip() and len(m.group("indent")) < indent:
            return m.group("key").strip("\"'")
    return ""


# Settings that cap TLS at 1.2 or earlier, by controller. Post-quantum key
# exchange needs TLS 1.3, so they take it away whatever group list is set:
# ingress-nginx's ConfigMap ssl-protocols (default "TLSv1.2 TLSv1.3"),
# Traefik's TLSOption maxVersion (VersionTLS10..VersionTLS13), Envoy
# Gateway's ClientTrafficPolicy tls.maxVersion ("1.0".."1.3", Auto) and the
# maxProtocolVersion of an Istio Gateway server (TLSV1_0..TLSV1_3, TLS_AUTO).
K8S_CAP_RE = re.compile(r"^\s*(?:-\s+)?[\"']?"
                        r"(?P<key>ssl-protocols|maxVersion|maxProtocolVersion)"
                        r"[\"']?\s*:\s*(?P<value>.*?)\s*$")


def _k8s_version_cap(line: str, kind: str) -> tuple[str, str] | None:
    """(provider, the setting as written) when line caps TLS below 1.3."""
    m = K8S_CAP_RE.match(line)
    if not m:
        return None
    key, value = m.group("key"), _yaml_scalar(m.group("value"))
    if value is None:
        return None  # a template or a variable: its value is not known here
    if key == "ssl-protocols":
        versions = value.split()
        if versions and all(re.fullmatch(r"(?:TLSv1(?:\.[0-3])?|SSLv[23])", v)
                            for v in versions) and "TLSv1.3" not in versions:
            return "ingress-nginx", f"ssl-protocols {value}"
    elif key == "maxVersion" and re.fullmatch(r"VersionTLS1[0-2]", value):
        return "traefik", f"maxVersion {value}"
    elif key == "maxVersion" and kind == "ClientTrafficPolicy" and value in ("1.0", "1.1", "1.2"):
        return "envoy-gateway", f"tls.maxVersion {value}"
    elif key == "maxProtocolVersion" and re.fullmatch(r"TLSV1_[0-2]", value):
        return "istio", f"maxProtocolVersion {value}"
    return None


def _k8s_gateways(text: str, rel: str) -> list[Listener]:
    if not re.search(r"ssl-ecdh-curve|ecdhCurves|curvePreferences|ssl-protocols|"
                     r"maxVersion|maxProtocolVersion", text):
        return []
    found = []
    offset = 0
    for doc in re.split(r"(?m)^---\s*$", text):
        lines = doc.splitlines()
        kind_m = re.search(r"(?m)^kind:\s*['\"]?(\w+)", doc)
        kind = kind_m.group(1) if kind_m else ""
        name_m = re.search(r"(?m)^\s{2}name:\s*['\"]?([\w.-]+)", doc)
        name = safe(name_m.group(1)) if name_m else ""
        for i, line in enumerate(lines):
            cap = _k8s_version_cap(line, kind)
            if cap:
                provider, setting = cap
                where = f"{kind} {name}".strip() if kind else "values"
                found.append(Listener(rel, offset + i + 1, f"Kubernetes {where} ({setting})",
                                      None, True, "", provider, None, setting))
                continue
            m = K8S_KEY_RE.match(line)
            if not m:
                continue
            key, indent, value = m.group("key"), len(m.group("indent")), m.group("value")
            if key == "ssl-ecdh-curve":
                provider = "ingress-nginx"
                scalar = _yaml_scalar(value)
                if scalar is not None and scalar.lower() == "auto":
                    continue  # the default: not a decision in this code
                groups = tuple(scalar.split(":")) if scalar else None
            else:
                if key == "curvePreferences":
                    provider = "traefik"
                elif kind == "ClientTrafficPolicy":
                    provider = "envoy-gateway"
                elif _k8s_owner(lines, i, indent) == "tlsDefaults":
                    provider = "istio"
                else:
                    continue  # ecdhCurves of something this check does not know
                groups = _yaml_list(lines, i, indent, value)
            where = f"{kind} {name}".strip() if kind else "values"
            found.append(Listener(rel, offset + i + 1, f"Kubernetes {where} ({key})",
                                  None if groups is None else ":".join(groups)[:200],
                                  True, "" if groups is not None else
                                  (safe(value) or "a list item that is not a literal"), provider,
                                  groups))
        offset += doc.count("\n")
    return found


def scan(root: Path) -> list[Listener]:
    """Every AWS ALB/NLB TLS listener, Google Cloud SSL policy, Azure Front
    Door custom domain and explicit Kubernetes ingress or gateway key
    exchange list configured under root."""
    found: list[Listener] = []
    k8s: list[_K8sObject] = []  # resolved together: an Ingress's class may be in another file
    for path in _files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = safe(path.relative_to(root).as_posix(), 200)
        suffix = path.suffix.lower()
        if suffix == ".tf":
            code = _blank_comments(text, '"', hash_comments=True)
            found += (_terraform(code, rel) + _terraform_alb_modules(code, rel)
                      + _terraform_elb_modules(code, rel))
        elif path.name.lower().endswith(".tf.json"):
            found += _terraform_json(text, rel)
        elif suffix == ".json":
            found += _cfn_json(text, rel) + _arm_json(text, rel)
        elif suffix == ".bicep":
            found += _bicep(_blank_comments(text, "'", hash_comments=False), rel)
        else:
            found += _cfn_yaml(text, rel) + _k8s_gateways(text, rel)
            k8s += _k8s_objects(text, rel)
    found += _kubernetes(k8s)
    return sorted(found, key=lambda l: (l.path, l.line))
