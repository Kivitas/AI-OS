# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from aios.core.errors import UsageError

VALID_INSTALLERS: tuple[str, ...] = ("apt", "pip", "npm", "cargo", "custom")

_APP_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_COMMAND_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_PACKAGE_NAME_RE = re.compile(r"^[A-Za-z0-9@][A-Za-z0-9._/@+:=-]{0,127}\Z")
_FORBIDDEN_SHELL_CHARS = frozenset(";|&$`\n\r\x00()<>\\\'\" \t*?{}!#~")


def validate_app_name(name: str) -> str:
    """Validate and return a safe AIOS app identifier."""
    if not isinstance(name, str):
        raise UsageError(f"App name must be a string (got {type(name).__name__}).")
    clean = name.strip()
    if not clean or not _APP_NAME_RE.match(clean):
        raise UsageError(
            f"Invalid app name '{name}': must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
            details={"app_name": name},
        )
    return clean


def validate_command_name(name: str) -> str:
    """Validate and return a safe AIOS app command identifier."""
    if not isinstance(name, str):
        raise UsageError(f"Command name must be a string (got {type(name).__name__}).")
    clean = name.strip()
    if not clean or not _COMMAND_NAME_RE.match(clean):
        raise UsageError(
            f"Invalid command name '{name}': must match ^[a-z0-9][a-z0-9_-]{{0,63}}$",
            details={"command_name": name},
        )
    return clean


def validate_package_name(package: str) -> str:
    """Validate a package name, rejecting shell metacharacters, URLs/paths, flag injection, and traversal."""
    if not isinstance(package, str):
        raise UsageError(f"Package name must be a string (got {type(package).__name__}).")
    if not package or package != package.strip():
        raise UsageError(
            f"Invalid package name '{package}': must be non-empty without surrounding whitespace.",
            details={"package": package},
        )
    if package.startswith("-"):
        raise UsageError(
            f"Invalid package name '{package}': must not start with '-'.",
            details={"package": package},
        )
    if package.startswith("/") or package.startswith("."):
        raise UsageError(
            f"Invalid package name '{package}': filesystem paths are not permitted.",
            details={"package": package},
        )
    if ".." in package:
        raise UsageError(
            f"Invalid package name '{package}': must not contain '..'.",
            details={"package": package},
        )
    lower_pkg = package.lower()
    if "://" in package or "file:" in lower_pkg or "git+" in lower_pkg:
        raise UsageError(
            f"Invalid package name '{package}': URL, file:, and git+ package specs are not permitted.",
            details={"package": package},
        )
    for ch in package:
        if ch in _FORBIDDEN_SHELL_CHARS:
            raise UsageError(
                f"Invalid package name '{package}': contains forbidden character {ch!r}.",
                details={"package": package},
            )
    if "/" in package:
        if not package.startswith("@") or package.count("/") != 1:
            raise UsageError(
                f"Invalid package name '{package}': '/' is only permitted in npm '@scope/pkg' specs.",
                details={"package": package},
            )
        scope_part, pkg_part = package[1:].split("/", 1)
        if not scope_part or not pkg_part:
            raise UsageError(
                f"Invalid package name '{package}': scoped package must match '@scope/pkg'.",
                details={"package": package},
            )
    if not _PACKAGE_NAME_RE.match(package):
        raise UsageError(
            f"Invalid package name '{package}': must match ^[A-Za-z0-9@][A-Za-z0-9._/@+:=-]{{0,127}}$",
            details={"package": package},
        )
    return package


def _validate_argv_list(argv: Any, field_name: str, *, allow_empty: bool = True) -> list[str]:
    if not isinstance(argv, list):
        raise UsageError(
            f"Field '{field_name}' must be a list of strings.",
            details={"field": field_name},
        )
    if not allow_empty and len(argv) == 0:
        raise UsageError(
            f"Field '{field_name}' must be a non-empty list of strings.",
            details={"field": field_name},
        )
    out: list[str] = []
    for idx, item in enumerate(argv):
        if not isinstance(item, str) or "\x00" in item:
            raise UsageError(
                f"Field '{field_name}[{idx}]' must be a valid string without NUL bytes.",
                details={"field": field_name, "index": idx},
            )
        if idx == 0 and not item.strip():
            raise UsageError(
                f"Field '{field_name}[0]' (executable) must not be empty.",
                details={"field": field_name},
            )
        out.append(item)
    return out


@dataclass
class AppCommandSpec:
    """Declarative specification for a single CLI command exposed by an installed app."""

    name: str
    argv_template: list[str]
    description: str = ""
    allow_extra_args: bool = True
    timeout_s: float = 60.0

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        self.name = validate_command_name(self.name)
        self.argv_template = _validate_argv_list(
            self.argv_template, "argv_template", allow_empty=False
        )
        if not isinstance(self.description, str):
            raise UsageError("AppCommandSpec.description must be a string.")
        if not isinstance(self.allow_extra_args, bool):
            raise UsageError("AppCommandSpec.allow_extra_args must be a boolean.")
        if not isinstance(self.timeout_s, (int, float)) or isinstance(self.timeout_s, bool):
            raise UsageError("AppCommandSpec.timeout_s must be a positive number.")
        self.timeout_s = float(self.timeout_s)
        if self.timeout_s <= 0 or self.timeout_s > 3600.0:
            raise UsageError(
                f"AppCommandSpec.timeout_s must be in (0, 3600] (got {self.timeout_s}).",
                details={"timeout_s": self.timeout_s},
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "argv_template": list(self.argv_template),
            "description": self.description,
            "allow_extra_args": self.allow_extra_args,
            "timeout_s": self.timeout_s,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppCommandSpec:
        if not isinstance(data, dict):
            raise UsageError("AppCommandSpec definition must be a mapping.")
        if "name" not in data or "argv_template" not in data:
            raise UsageError("AppCommandSpec requires 'name' and 'argv_template'.")
        return cls(
            name=data["name"],
            argv_template=list(data["argv_template"]) if isinstance(data["argv_template"], list) else data["argv_template"],
            description=str(data.get("description", "")),
            allow_extra_args=bool(data.get("allow_extra_args", True)),
            timeout_s=float(data.get("timeout_s", 60.0)),
        )


@dataclass
class AppManifest:
    """Declarative manifest describing an installable AIOS box application."""

    name: str
    version: str = "1.0.0"
    description: str = ""
    installer: str = "custom"
    packages: list[str] = field(default_factory=list)
    install_cmd: list[str] = field(default_factory=list)
    verify_cmd: list[str] = field(default_factory=list)
    commands: list[AppCommandSpec] = field(default_factory=list)
    mcp: Optional[dict[str, Any]] = None
    gui: Optional[dict[str, Any]] = None
    uninstall_cmd: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        self.name = validate_app_name(self.name)
        if not isinstance(self.version, str) or not self.version.strip() or "\x00" in self.version:
            raise UsageError(
                f"Invalid app version '{self.version}': must be a non-empty string.",
                details={"version": self.version},
            )
        self.version = self.version.strip()

        if not isinstance(self.description, str):
            raise UsageError("AppManifest.description must be a string.")

        if self.installer not in VALID_INSTALLERS:
            raise UsageError(
                f"Invalid installer '{self.installer}'. Expected one of: {', '.join(VALID_INSTALLERS)}",
                details={"installer": self.installer, "valid_installers": list(VALID_INSTALLERS)},
            )

        if not isinstance(self.packages, list):
            raise UsageError("AppManifest.packages must be a list of strings.")
        self.packages = [validate_package_name(pkg) for pkg in self.packages]

        self.install_cmd = _validate_argv_list(self.install_cmd, "install_cmd", allow_empty=True)
        self.verify_cmd = _validate_argv_list(self.verify_cmd, "verify_cmd", allow_empty=True)
        self.uninstall_cmd = _validate_argv_list(self.uninstall_cmd, "uninstall_cmd", allow_empty=True)

        if not isinstance(self.commands, list):
            raise UsageError("AppManifest.commands must be a list of AppCommandSpec objects.")
        normalized_cmds: list[AppCommandSpec] = []
        seen_names: set[str] = set()
        for item in self.commands:
            spec = item if isinstance(item, AppCommandSpec) else AppCommandSpec.from_dict(item)
            spec.validate()
            if spec.name in seen_names:
                raise UsageError(
                    f"Duplicate command name '{spec.name}' in app manifest '{self.name}'.",
                    details={"app_name": self.name, "command_name": spec.name},
                )
            seen_names.add(spec.name)
            normalized_cmds.append(spec)
        self.commands = normalized_cmds

        if self.mcp is not None and not isinstance(self.mcp, dict):
            raise UsageError("AppManifest.mcp must be a mapping or None.")
        if self.gui is not None and not isinstance(self.gui, dict):
            raise UsageError("AppManifest.gui must be a mapping or None.")

    def get_command(self, command_name: str) -> Optional[AppCommandSpec]:
        clean = validate_command_name(command_name)
        for cmd in self.commands:
            if cmd.name == clean:
                return cmd
        return None

    def tool_names(self) -> list[str]:
        return [f"app.{self.name}.{cmd.name}" for cmd in self.commands]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "description": self.description,
            "installer": self.installer,
            "packages": list(self.packages),
            "install_cmd": list(self.install_cmd),
            "verify_cmd": list(self.verify_cmd),
            "uninstall_cmd": list(self.uninstall_cmd),
            "commands": [cmd.to_dict() for cmd in self.commands],
            "mcp": dict(self.mcp) if self.mcp is not None else None,
            "gui": dict(self.gui) if self.gui is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AppManifest:
        if not isinstance(data, dict):
            raise UsageError("AppManifest data must be a mapping.")
        if "name" not in data:
            raise UsageError("AppManifest requires a 'name' field.")
        raw_commands = data.get("commands") or []
        if not isinstance(raw_commands, list):
            raise UsageError("AppManifest.commands must be a list.")
        cmds = [
            c if isinstance(c, AppCommandSpec) else AppCommandSpec.from_dict(c)
            for c in raw_commands
        ]
        return cls(
            name=data["name"],
            version=str(data.get("version", "1.0.0")),
            description=str(data.get("description", "")),
            installer=str(data.get("installer", "custom")),
            packages=list(data.get("packages") or []),
            install_cmd=list(data.get("install_cmd") or []),
            verify_cmd=list(data.get("verify_cmd") or []),
            uninstall_cmd=list(data.get("uninstall_cmd") or []),
            commands=cmds,
            mcp=data.get("mcp"),
            gui=data.get("gui"),
        )


# ---------------------------------------------------------------------------
# Pure-Python YAML / JSON manifest parser (zero third-party YAML dependency)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted trailing `# comment` from a YAML line."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip()
    return line.rstrip()


def _split_flow_items(inner: str) -> list[str]:
    """Split comma-separated YAML flow items while respecting quotes and nested brackets."""
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_single = False
    in_double = False
    escaped = False
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
        elif ch == "'":
            in_single = True
            buf.append(ch)
        elif ch in "[{":
            depth += 1
            buf.append(ch)
        elif ch in "]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            item = "".join(buf).strip()
            if item:
                items.append(item)
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _find_mapping_colon(text: str) -> int:
    """Return index of the first unquoted ':' followed by whitespace or EOL, or -1."""
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if in_double:
            if ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            if ch == "'":
                in_single = False
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == ":" and depth == 0:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return idx
    return -1


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val == "":
        return ""
    if val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise UsageError(f"Invalid double-quoted YAML string: {val}") from exc
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(part) for part in _split_flow_items(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            colon = _find_mapping_colon(part)
            if colon < 0:
                raise UsageError(f"Invalid flow mapping entry in YAML: {part}")
            k = str(_parse_yaml_scalar(part[:colon].strip()))
            v = _parse_yaml_scalar(part[colon + 1 :].strip())
            out[k] = v
        return out
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    if re.fullmatch(r"-?\d+\.\d+", val):
        return float(val)
    return val


def _tokenize_yaml_lines(text: str) -> list[tuple[int, str]]:
    tokens: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise UsageError(f"Tabs are not permitted for YAML indentation (line {lineno}).")
        cleaned = _strip_yaml_comment(raw_line)
        if not cleaned.strip():
            continue
        if cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        tokens.append((indent, cleaned.lstrip(" ")))
    return tokens


def _parse_yaml_block(tokens: list[tuple[int, str]], idx: int, base_indent: int) -> tuple[Any, int]:
    if idx >= len(tokens):
        return {}, idx
    indent, content = tokens[idx]
    if indent < base_indent:
        return {}, idx
    if content == "-" or content.startswith("- "):
        return _parse_yaml_seq(tokens, idx, indent)
    return _parse_yaml_map(tokens, idx, indent)


def _parse_yaml_seq(tokens: list[tuple[int, str]], idx: int, seq_indent: int) -> tuple[list[Any], int]:
    items: list[Any] = []
    while idx < len(tokens):
        indent, content = tokens[idx]
        if indent < seq_indent:
            break
        if indent > seq_indent:
            raise UsageError(f"Unexpected indentation in YAML sequence near '{content}'.")
        if not (content == "-" or content.startswith("- ")):
            break

        rest = content[2:].strip() if content.startswith("- ") else ""
        idx += 1

        if not rest:
            if idx < len(tokens) and tokens[idx][0] > seq_indent:
                val, idx = _parse_yaml_block(tokens, idx, tokens[idx][0])
                items.append(val)
            else:
                items.append(None)
            continue

        colon = _find_mapping_colon(rest)
        if colon >= 0:
            # Inline mapping entry starting a dict inside the list, e.g. `- name: convert`
            entry: dict[str, Any] = {}
            key = str(_parse_yaml_scalar(rest[:colon].strip()))
            val_part = rest[colon + 1 :].strip()
            item_indent = seq_indent + 2
            if val_part:
                entry[key] = _parse_yaml_scalar(val_part)
            elif idx < len(tokens) and tokens[idx][0] > item_indent:
                entry[key], idx = _parse_yaml_block(tokens, idx, tokens[idx][0])
            else:
                entry[key] = None

            # Parse sibling keys belonging to the same list-item mapping.
            while idx < len(tokens) and tokens[idx][0] >= item_indent:
                sub_indent, sub_content = tokens[idx]
                if sub_indent > item_indent:
                    raise UsageError(f"Unexpected indentation in YAML list mapping near '{sub_content}'.")
                if sub_content == "-" or sub_content.startswith("- "):
                    break
                sub_colon = _find_mapping_colon(sub_content)
                if sub_colon < 0:
                    raise UsageError(f"Expected 'key: value' in YAML mapping near '{sub_content}'.")
                sub_key = str(_parse_yaml_scalar(sub_content[:sub_colon].strip()))
                sub_val = sub_content[sub_colon + 1 :].strip()
                idx += 1
                if sub_val:
                    entry[sub_key] = _parse_yaml_scalar(sub_val)
                elif idx < len(tokens) and tokens[idx][0] > sub_indent:
                    entry[sub_key], idx = _parse_yaml_block(tokens, idx, tokens[idx][0])
                else:
                    entry[sub_key] = None
            items.append(entry)
        else:
            items.append(_parse_yaml_scalar(rest))
    return items, idx


def _parse_yaml_map(tokens: list[tuple[int, str]], idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while idx < len(tokens):
        indent, content = tokens[idx]
        if indent < map_indent:
            break
        if indent > map_indent:
            raise UsageError(f"Unexpected indentation in YAML mapping near '{content}'.")
        if content == "-" or content.startswith("- "):
            break
        colon = _find_mapping_colon(content)
        if colon < 0:
            raise UsageError(f"Invalid YAML mapping line (missing ':'): '{content}'.")
        key = str(_parse_yaml_scalar(content[:colon].strip()))
        val_part = content[colon + 1 :].strip()
        idx += 1
        if val_part:
            mapping[key] = _parse_yaml_scalar(val_part)
        elif idx < len(tokens) and tokens[idx][0] > map_indent:
            mapping[key], idx = _parse_yaml_block(tokens, idx, tokens[idx][0])
        elif idx < len(tokens) and tokens[idx][0] == map_indent and (
            tokens[idx][1] == "-" or tokens[idx][1].startswith("- ")
        ):
            # YAML allows sequence items at the same indent as the parent mapping key.
            mapping[key], idx = _parse_yaml_seq(tokens, idx, map_indent)
        else:
            mapping[key] = None
    return mapping, idx


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse a JSON or simple YAML document into a Python dict without PyYAML."""
    if not isinstance(text, str):
        raise UsageError("Manifest text must be a string.")
    stripped = text.strip()
    if not stripped:
        raise UsageError("Manifest text is empty.")
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise UsageError(f"Invalid JSON manifest: {exc}") from exc
        if not isinstance(parsed, dict):
            raise UsageError("JSON manifest root must be an object.")
        return parsed

    tokens = _tokenize_yaml_lines(text)
    if not tokens:
        raise UsageError("YAML manifest contains no data.")
    parsed_yaml, next_idx = _parse_yaml_block(tokens, 0, tokens[0][0])
    if next_idx < len(tokens):
        raise UsageError(f"Unexpected trailing YAML content near '{tokens[next_idx][1]}'.")
    if not isinstance(parsed_yaml, dict):
        raise UsageError("YAML manifest root must be a mapping.")
    return parsed_yaml


def parse_manifest(text: str) -> AppManifest:
    """Parse YAML or JSON manifest text into a validated AppManifest."""
    data = parse_simple_yaml(text)
    return AppManifest.from_dict(data)


def load_manifest_file(path: str | Path) -> AppManifest:
    """Load and validate an ``app.yaml`` or ``app.json`` manifest from disk."""
    p = Path(path)
    if not p.exists() or not p.is_file():
        raise UsageError(f"Manifest file '{path}' does not exist.", details={"path": str(path)})
    text = p.read_text(encoding="utf-8")
    return parse_manifest(text)
