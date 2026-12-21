"""Load balancer TLS policies in infrastructure code (AWS ELB, Google Cloud).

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
PQ_POLICY_RE = re.compile(r"^ELBSecurityPolicy-TLS13-[A-Za-z0-9-]+-PQ-\d{4}-\d{2}$")
POLICY_RE = re.compile(r"^ELBSecurityPolicy-[A-Za-z0-9-]+$")

# Google Cloud SSL policies: post_quantum_key_exchange values.
GCP_PQ_ON = {"DEFAULT", "ENABLED"}   # DEFAULT: on since October 2026
GCP_PQ_DEFERRED = "DEFERRED"         # off until October 2027
GCP_DEFAULT = "DEFAULT"

ADVICE = {
    "aws": (f"Use a policy whose name ends in -PQ-<date>, for example {RECOMMENDED_POLICY} "
            f"({RECOMMENDED_FIPS_POLICY} where FIPS is required), which AWS recommends for "
            "new deployments. These policies offer X25519MLKEM768, SecP256r1MLKEM768 and "
            "SecP384r1MLKEM1024 with TLS 1.3 and keep the classical groups. Every API, CLI, "
            "CloudFormation, CDK, Terraform and Load Balancer Controller default is "
            f"{DEFAULT_POLICY}, which has none; only the AWS console defaults to a "
            "post-quantum policy."),
    "gcp": ("Remove post_quantum_key_exchange = \"DEFERRED\" from the Google Cloud SSL "
            "policy, or set it to \"ENABLED\": the load balancer then offers X25519MLKEM768 "
            "to TLS 1.3 clients and keeps classical key exchange for the others. DEFERRED "
            "keeps it off until October 2027."),
}

SKIP_DIRS = {".git", "node_modules", "vendor", ".terraform", "dist", "build", "target",
             ".venv", "venv", "__pycache__"}
MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 5000
YAML_SUFFIXES = {".yml", ".yaml"}

ALB_POLICY_ANNOTATION = "alb.ingress.kubernetes.io/ssl-policy"
ALB_CERT_ANNOTATION = "alb.ingress.kubernetes.io/certificate-arn"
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
    provider: str = "aws"   # aws (ELB security policy) or gcp (SSL policy)

    @property
    def status(self) -> str:
        """pq, classical or unknown (a variable or expression)."""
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
        status = self.status
        if status == "unknown":
            return (f"`{self.raw or self.policy}` is not a value pqassay can read "
                    "(a variable or expression), not checked")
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
        return (f"no policy set, so the default {self.policy} applies, "
                "with no post-quantum key exchange")


def safe(text: str, limit: int = 80) -> str:
    """Text from the repository, made safe for a Markdown report: names,
    paths and policy names keep their characters, anything else becomes ?."""
    return re.sub(r"[^A-Za-z0-9._/:@${}()-]", "?", text)[:limit]


def _files(root: Path):
    count = 0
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
            if entry.suffix.lower() not in {".tf", ".json", *YAML_SUFFIXES}:
                continue
            try:
                if entry.stat().st_size > MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            count += 1
            if count > MAX_FILES:
                return
            yield entry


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
                            r'google_compute_ssl_policy|google_compute_region_ssl_policy)"'
                            r'\s+"([^"]+)"\s*\{')
TF_ATTR_RE = re.compile(r"^\s*(protocol|ssl_policy|post_quantum_key_exchange)\s*=\s*(.+?)"
                        r"\s*(?:#.*|//.*)?$")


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
        if m.group(1).startswith("google_"):
            kind = f"Terraform {m.group(1)}.{safe(m.group(2))}"
            if "post_quantum_key_exchange" in attrs:
                value = _literal(attrs["post_quantum_key_exchange"])
                found.append(Listener(rel, start + 1, kind, value, True,
                                      "" if value else safe(attrs["post_quantum_key_exchange"]),
                                      "gcp"))
            else:
                found.append(Listener(rel, start + 1, kind, GCP_DEFAULT, False, "", "gcp"))
            continue
        protocol = _literal(attrs.get("protocol", '""')) or ""
        if protocol.upper() not in ("HTTPS", "TLS") and "ssl_policy" not in attrs:
            continue
        kind = f"Terraform {m.group(1)}.{safe(m.group(2))}"
        if "ssl_policy" in attrs:
            policy = _literal(attrs["ssl_policy"])
            found.append(Listener(rel, start + 1, kind, policy, True,
                                  "" if policy else safe(attrs["ssl_policy"])))
        else:
            found.append(Listener(rel, start + 1, kind, DEFAULT_POLICY, False))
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
    for name, res in resources.items():
        if not isinstance(res, dict) or res.get("Type") != "AWS::ElasticLoadBalancingV2::Listener":
            continue
        props = res.get("Properties") or {}
        protocol = str(props.get("Protocol", "")).upper()
        if protocol not in ("HTTPS", "TLS") and "SslPolicy" not in props:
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


def _cfn_yaml(text: str, rel: str) -> list[Listener]:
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
            if k in ("Protocol", "SslPolicy") and k not in props:
                props[k] = v
        for ln, ind, k, v in reversed(entries[:idx]):
            if ind <= owner[1]:
                break
            if k in ("Protocol", "SslPolicy") and k not in props:
                props[k] = v
        protocol = (_literal(props.get("Protocol", "")) or "").upper()
        if protocol not in ("HTTPS", "TLS") and "SslPolicy" not in props:
            continue
        kind = f"CloudFormation listener {safe(owner[2])}"
        if "SslPolicy" in props:
            policy = _literal(props["SslPolicy"])
            if policy is not None and not POLICY_RE.match(policy):
                policy = None
            found.append(Listener(rel, owner[0], kind, policy, True,
                                  "" if policy else safe(props["SslPolicy"])))
        else:
            found.append(Listener(rel, owner[0], kind, DEFAULT_POLICY, False))
    return found


def _kubernetes(text: str, rel: str) -> list[Listener]:
    if "alb.ingress.kubernetes.io/" not in text and "aws-load-balancer-ssl" not in text:
        return []
    found = []
    # One YAML document at a time: annotations belong to their object.
    offset = 0
    for doc in re.split(r"(?m)^---\s*$", text):
        entries = {k: (n + offset, v) for n, _, k, v in _yaml_entries(doc)}
        name = safe(entries.get("name", (0, ""))[1].strip("\"'")) or "unnamed"
        for kind_name, policy_key, cert_key in (
                ("Ingress", ALB_POLICY_ANNOTATION, ALB_CERT_ANNOTATION),
                ("Service", NLB_POLICY_ANNOTATION, NLB_CERT_ANNOTATION)):
            if policy_key in entries:
                line, value = entries[policy_key]
                policy = _literal(value)
                found.append(Listener(rel, line, f"Kubernetes {kind_name} {name} "
                                      f"({policy_key})", policy, True,
                                      "" if policy else safe(value)))
            elif cert_key in entries:
                line, _ = entries[cert_key]
                found.append(Listener(rel, line, f"Kubernetes {kind_name} {name} "
                                      f"(no {policy_key.rsplit('/', 1)[1]} annotation)",
                                      DEFAULT_POLICY, False))
        offset += doc.count("\n")
    return found


def scan(root: Path) -> list[Listener]:
    """Every AWS ALB/NLB TLS listener and Google Cloud SSL policy configured
    under root."""
    found: list[Listener] = []
    for path in _files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        rel = safe(path.relative_to(root).as_posix(), 200)
        suffix = path.suffix.lower()
        if suffix == ".tf":
            found += _terraform(text, rel)
        elif suffix == ".json":
            found += _cfn_json(text, rel)
        else:
            found += _cfn_yaml(text, rel) + _kubernetes(text, rel)
    return sorted(found, key=lambda l: (l.path, l.line))
