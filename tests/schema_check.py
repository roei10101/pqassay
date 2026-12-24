"""Minimal JSON Schema checker for the pqassay result schema.

Supports only what the schemas in schema/ use (type, const, enum, pattern,
minimum, maximum, required, minProperties, properties, patternProperties,
items, additionalProperties, anyOf, not and local $ref), so the tests need nothing
outside the standard library.
"""

import json
import re
from pathlib import Path

SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schema" / "result.schema.json"
TYPES = {"object": dict, "array": list, "string": str, "boolean": bool, "null": type(None)}


def _type_ok(value, name):
    if name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return isinstance(value, TYPES[name])


def validate(value, schema=None, path="$", root=None):
    """Return a list of error strings; empty when value matches schema."""
    if schema is None:
        schema = json.loads(SCHEMA_PATH.read_text())
    root = root if root is not None else schema
    if "$ref" in schema:
        target = root
        for part in schema["$ref"].removeprefix("#/").split("/"):
            target = target[part]
        schema = {**target, **{k: v for k, v in schema.items() if k != "$ref"}}
    errors = []
    if "type" in schema:
        names = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        if not any(_type_ok(value, n) for n in names):
            return [f"{path}: expected {'/'.join(names)}, got {type(value).__name__}"]
    if "const" in schema and value != schema["const"]:
        errors.append(f"{path}: expected {schema['const']!r}, got {value!r}")
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} is not one of {schema['enum']}")
    number = isinstance(value, (int, float)) and not isinstance(value, bool)
    if number and "minimum" in schema and value < schema["minimum"]:
        errors.append(f"{path}: {value} is less than {schema['minimum']}")
    if number and "maximum" in schema and value > schema["maximum"]:
        errors.append(f"{path}: {value} is more than {schema['maximum']}")
    if "pattern" in schema and isinstance(value, str) and not re.search(schema["pattern"], value):
        errors.append(f"{path}: {value!r} does not match {schema['pattern']}")
    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            errors.append(f"{path}: needs at least {schema['minProperties']} key(s)")
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing {key}")
        props = schema.get("properties", {})
        extra = schema.get("additionalProperties")
        patterns = schema.get("patternProperties", {})
        for key, item in value.items():
            matched = [p for p in patterns if re.search(p, key)]
            if key in props:
                errors += validate(item, props[key], f"{path}.{key}", root)
            elif matched:
                for p in matched:
                    errors += validate(item, patterns[p], f"{path}.{key}", root)
            elif isinstance(extra, dict):
                errors += validate(item, extra, f"{path}.{key}", root)
            elif extra is False:
                errors.append(f"{path}: unexpected key {key}")
    if "anyOf" in schema and not any(
            not validate(value, option, path, root) for option in schema["anyOf"]):
        errors.append(f"{path}: matches none of the anyOf options")
    if "not" in schema and not validate(value, schema["not"], path, root):
        errors.append(f"{path}: {schema['not'].get('description', 'matches a forbidden schema')}")
    if isinstance(value, list) and "items" in schema:
        for i, item in enumerate(value):
            errors += validate(item, schema["items"], f"{path}[{i}]", root)
    return errors
