"""Validate a CBOM written by pqlitmus against the CycloneDX 1.7 schema.

Uses the official schemas vendored in tests/vendor/cyclonedx-1.7 and the
jsonschema package. jsonschema is not a pqlitmus dependency: where it is not
installed, only a few structural checks run, unless PQLITMUS_REQUIRE_JSONSCHEMA
is set (CI sets it after installing tests/requirements-schema.txt), in which
case a missing jsonschema is an error.
"""

import json
import os
from functools import lru_cache
from pathlib import Path

SCHEMA_DIR = Path(__file__).resolve().parent / "vendor" / "cyclonedx-1.7"


@lru_cache(maxsize=1)
def _validator():
    try:
        from jsonschema import Draft7Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError:
        if os.environ.get("PQLITMUS_REQUIRE_JSONSCHEMA"):
            raise
        return None
    registry = Registry()
    for path in SCHEMA_DIR.glob("*.schema.json"):
        contents = json.loads(path.read_text(encoding="utf-8"))
        resource = Resource.from_contents(contents)
        # The bom schema refers to the others by bare file name, resolved
        # against its own $id.
        registry = registry.with_resource(f"http://cyclonedx.org/schema/{path.name}", resource)
        if "$id" in contents:
            registry = registry.with_resource(contents["$id"], resource)
    schema = json.loads((SCHEMA_DIR / "bom-1.7.schema.json").read_text(encoding="utf-8"))
    return Draft7Validator(schema, registry=registry, format_checker=FormatChecker())


def full_validation_available() -> bool:
    return _validator() is not None


def validate(bom: dict) -> list[str]:
    """Error strings; empty when the CBOM is valid."""
    validator = _validator()
    if validator is None:
        errors = []
        if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.7":
            errors.append("not a CycloneDX 1.7 document")
        for component in bom.get("components", []):
            if component.get("type") != "cryptographic-asset":
                errors.append(f"{component.get('bom-ref')}: not a cryptographic-asset")
        return errors
    return [f"{'/'.join(map(str, e.absolute_path)) or '$'}: {e.message[:300]}"
            for e in validator.iter_errors(bom)]
