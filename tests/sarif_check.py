"""Validate a SARIF log written by pqassay against the SARIF 2.1.0 schema.

Uses the OASIS schema vendored in tests/vendor/sarif-2.1.0 and the
jsonschema package, like tests/cbom_check.py: without jsonschema only a few
structural checks run, unless PQASSAY_REQUIRE_JSONSCHEMA is set (CI).
GitHub code scanning adds rules of its own on top of the schema; the ones
pqassay could break are checked here as well.
"""

import json
import os
from functools import lru_cache
from pathlib import Path

SCHEMA = Path(__file__).resolve().parent / "vendor" / "sarif-2.1.0" / "sarif-schema-2.1.0.json"


@lru_cache(maxsize=1)
def _validator():
    try:
        from jsonschema import Draft4Validator
    except ImportError:
        if os.environ.get("PQASSAY_REQUIRE_JSONSCHEMA"):
            raise
        return None
    return Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))


def full_validation_available() -> bool:
    return _validator() is not None


def github_rules(log: dict) -> list[str]:
    """Code scanning requirements beyond the schema."""
    errors = []
    if log.get("version") != "2.1.0":
        errors.append("version is not 2.1.0")
    for run in log.get("runs", []):
        rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        ids = [r.get("id") for r in rules]
        if len(ids) != len(set(ids)):
            errors.append("duplicate rule ids")
        for r in rules:
            if len(r.get("shortDescription", {}).get("text", "")) > 1024:
                errors.append(f"{r.get('id')}: shortDescription over 1024 characters")
        for i, res in enumerate(run.get("results", [])):
            if res.get("ruleId") not in ids:
                errors.append(f"results/{i}: unknown ruleId")
            elif ids[res.get("ruleIndex", -1)] != res["ruleId"]:
                errors.append(f"results/{i}: ruleIndex does not match ruleId")
            locs = res.get("locations") or []
            if not locs:
                errors.append(f"results/{i}: no location")
            for loc in locs:
                phys = loc.get("physicalLocation", {})
                uri = phys.get("artifactLocation", {}).get("uri", "")
                if not uri or uri.startswith("/") or ".." in uri.split("/"):
                    errors.append(f"results/{i}: location is not repository-relative")
                if phys.get("region", {}).get("startLine", 0) < 1:
                    errors.append(f"results/{i}: startLine below 1")
    return errors


def validate(log: dict) -> list[str]:
    """Error strings; empty when the log is valid."""
    errors = github_rules(log)
    validator = _validator()
    if validator is not None:
        errors += [f"{'/'.join(map(str, e.absolute_path)) or '$'}: {e.message[:300]}"
                   for e in validator.iter_errors(log)]
    return errors
