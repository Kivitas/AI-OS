from __future__ import annotations

import copy
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from aios.kernel.registry import CommandSpec


def _resolve_ref(
    ref: str,
    defs: dict[str, Any],
    visited: frozenset[str],
) -> dict[str, Any]:
    """Resolve a local JSON Schema $ref against collected definitions."""
    if not isinstance(ref, str):
        return {}
    def_name: str | None = None
    if ref.startswith("#/$defs/"):
        def_name = ref[len("#/$defs/") :]
    elif ref.startswith("#/definitions/"):
        def_name = ref[len("#/definitions/") :]

    if def_name is None or def_name not in defs:
        return {"$ref": ref}

    if def_name in visited:
        # Cycle guard: break recursion cleanly
        return {"type": "object"}

    target = copy.deepcopy(defs[def_name])
    return _normalize_node(target, defs, visited | {def_name})


def _flatten_nullable_any_of(node: dict[str, Any]) -> dict[str, Any]:
    """Collapse `anyOf: [T, {"type": "null"}]` into `T` while preserving metadata."""
    any_of = node.get("anyOf")
    if not isinstance(any_of, list):
        return node

    non_null: list[Any] = [
        branch
        for branch in any_of
        if not (isinstance(branch, dict) and branch.get("type") == "null" and len(branch) == 1)
    ]
    has_null = len(non_null) < len(any_of)

    if has_null and len(non_null) == 1 and isinstance(non_null[0], dict):
        merged = copy.deepcopy(non_null[0])
        for key, val in node.items():
            if key == "anyOf":
                continue
            if key not in merged:
                merged[key] = val
            elif key in {"description", "default", "title"}:
                merged[key] = val
        return merged

    return node


def _normalize_node(
    node: Any,
    defs: dict[str, Any],
    visited: frozenset[str],
) -> Any:
    if isinstance(node, list):
        return [_normalize_node(item, defs, visited) for item in node]
    if not isinstance(node, dict):
        return node

    work = copy.deepcopy(node)
    work.pop("$defs", None)
    work.pop("definitions", None)

    if "$ref" in work:
        ref = work.pop("$ref")
        resolved = _resolve_ref(ref, defs, visited)
        if isinstance(resolved, dict):
            combined = copy.deepcopy(resolved)
            for k, v in work.items():
                combined[k] = _normalize_node(v, defs, visited)
            work = combined
        else:
            work["$ref"] = ref

    normalized: dict[str, Any] = {}
    for key, val in work.items():
        if key == "properties" and isinstance(val, dict):
            normalized[key] = {
                prop_name: _normalize_node(prop_schema, defs, visited)
                for prop_name, prop_schema in val.items()
            }
        elif key in {"$defs", "definitions"}:
            continue
        else:
            normalized[key] = _normalize_node(val, defs, visited)

    normalized = _flatten_nullable_any_of(normalized)
    return normalized


def _collect_defs(node: Any, out: dict[str, Any]) -> None:
    if isinstance(node, list):
        for item in node:
            _collect_defs(item, out)
        return
    if not isinstance(node, dict):
        return
    for container_key in ("$defs", "definitions"):
        sub = node.get(container_key)
        if isinstance(sub, dict):
            for k, v in sub.items():
                if k not in out:
                    out[k] = copy.deepcopy(v)
    for val in node.values():
        _collect_defs(val, out)


def normalize_json_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Recursively inline $defs/$ref and flatten nullable anyOf unions."""
    if not isinstance(schema, dict):
        return {}
    defs: dict[str, Any] = {}
    _collect_defs(schema, defs)
    result = _normalize_node(schema, defs, frozenset())
    if isinstance(result, dict):
        result.pop("$defs", None)
        result.pop("definitions", None)
        return result
    return {}


def build_mcp_tool(spec: "CommandSpec") -> dict[str, Any]:
    """Build an MCP Tool definition with normalized inputSchema and annotations."""
    raw_schema = spec.args_model.model_json_schema()
    input_schema = normalize_json_schema(raw_schema)
    read_only = bool(getattr(spec, "read_only", False))
    return {
        "name": spec.tool_name,
        "description": spec.description,
        "inputSchema": input_schema,
        "annotations": {
            "readOnlyHint": read_only,
            "destructiveHint": not read_only,
            "idempotentHint": read_only,
        },
    }
