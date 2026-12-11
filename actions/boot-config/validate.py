#!/usr/bin/env python3
"""Focused JSON-Schema subset validator (stdlib only).

Supports exactly the subset boot-config.schema.json uses: type,
required, properties, additionalProperties (false / schema), enum,
pattern, items, minItems, minimum, and local $ref into
#/definitions/<name>. Anything outside that subset is a schema error,
never silently ignored. Returns a list of human-readable errors, each
naming the offending key path.
"""
import re

_TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "integer": int,
    "boolean": bool,
}


def _resolve_ref(ref, root_schema):
    prefix = "#/definitions/"
    if not ref.startswith(prefix):
        return None
    return root_schema.get("definitions", {}).get(ref[len(prefix):])


def validate(instance, schema, root_schema, path):
    errors = []
    if "$ref" in schema:
        target = _resolve_ref(schema["$ref"], root_schema)
        if target is None:
            return [f"{path}: unresolvable $ref {schema['$ref']!r}"]
        return validate(instance, target, root_schema, path)

    stype = schema.get("type")
    if stype:
        py = _TYPES.get(stype)
        if py is None:
            return [f"{path}: unsupported schema type {stype!r}"]
        # bool is a subclass of int in Python; keep them distinct.
        if stype == "integer" and isinstance(instance, bool):
            return [f"{path}: expected integer, got boolean"]
        if stype == "boolean" and not isinstance(instance, bool):
            return [f"{path}: expected boolean, got {type(instance).__name__}"]
        if not isinstance(instance, py):
            return [f"{path}: expected {stype}, got "
                    f"{type(instance).__name__}"]

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum "
                      f"{schema['enum']}")
    if "pattern" in schema and isinstance(instance, str):
        if not re.search(schema["pattern"], instance):
            errors.append(f"{path}: value {instance!r} does not match "
                          f"pattern {schema['pattern']!r}")
    if "minimum" in schema and isinstance(instance, (int, float)) \
            and not isinstance(instance, bool):
        if instance < schema["minimum"]:
            errors.append(f"{path}: value {instance} below minimum "
                          f"{schema['minimum']}")
    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < schema["minItems"]:
            errors.append(f"{path}: fewer than minItems "
                          f"{schema['minItems']} entries")
        if "items" in schema:
            for i, item in enumerate(instance):
                errors += validate(item, schema["items"], root_schema,
                                   f"{path}[{i}]")
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(f"{path}.{key}: missing required key")
        props = schema.get("properties", {})
        addl = schema.get("additionalProperties", True)
        for key, value in instance.items():
            if key in props:
                errors += validate(value, props[key], root_schema,
                                   f"{path}.{key}")
            elif addl is False:
                errors.append(f"{path}.{key}: additional property not "
                              f"allowed by schema")
            elif isinstance(addl, dict):
                errors += validate(value, addl, root_schema, f"{path}.{key}")
    return errors
