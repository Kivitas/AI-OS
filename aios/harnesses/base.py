from __future__ import annotations

import json
import os
import re
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

RAW_PROVIDER_ENV_KEYS: tuple[str, ...] = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "DEEPSEEK_API_KEY",
    "XAI_API_KEY",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "TOGETHER_API_KEY",
    "COHERE_API_KEY",
    "PERPLEXITY_API_KEY",
    "FIREWORKS_API_KEY",
    "CEREBRAS_API_KEY",
    "HUGGINGFACE_API_KEY",
    "HF_TOKEN",
    "AIOS_PROVIDER_PASSPHRASE",
    "AIOS_DAEMON_TOKEN",
    "VLLM_API_KEY",
    "OLLAMA_API_KEY",
    "LMSTUDIO_API_KEY",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
)

SENSITIVE_ENV_SUFFIXES: tuple[str, ...] = (
    "_API_KEY",
    "_SECRET",
    "_TOKEN",
    "_PASSPHRASE",
)

_YAML_SAFE_KEY_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_YAML_SPECIAL_SCALARS = frozenset({"true", "false", "null", "yes", "no", "on", "off", "~", ""})


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    lowered = text.lower()
    needs_quote = (
        lowered in _YAML_SPECIAL_SCALARS
        or text != text.strip()
        or any(ch in text for ch in (":", "#", "{", "}", "[", "]", ",", "&", "*", "?", "|", "-", "<", ">", "=", "!", "%", "@", "`", '"', "'", "\n", "\r", "\t"))
    )
    if not needs_quote:
        try:
            float(text)
            needs_quote = True
        except ValueError:
            pass
    if needs_quote:
        return json.dumps(text, ensure_ascii=False)
    return text


def _yaml_key(key: Any) -> str:
    s = str(key)
    if _YAML_SAFE_KEY_RE.match(s) and s.lower() not in _YAML_SPECIAL_SCALARS:
        return s
    return json.dumps(s, ensure_ascii=False)


def dump_yaml(data: Any, indent: int = 0) -> str:
    """Pure-stdlib YAML serializer for dicts, lists, and scalar values."""
    prefix = "  " * indent
    if isinstance(data, dict):
        if not data:
            return "{}"
        lines: list[str] = []
        for k, v in data.items():
            key_str = _yaml_key(k)
            if isinstance(v, dict):
                if not v:
                    lines.append(f"{prefix}{key_str}: {{}}")
                else:
                    lines.append(f"{prefix}{key_str}:")
                    lines.append(dump_yaml(v, indent + 1))
            elif isinstance(v, list):
                if not v:
                    lines.append(f"{prefix}{key_str}: []")
                else:
                    lines.append(f"{prefix}{key_str}:")
                    lines.append(dump_yaml(v, indent + 1))
            else:
                lines.append(f"{prefix}{key_str}: {_yaml_scalar(v)}")
        return "\n".join(lines)
    if isinstance(data, list):
        if not data:
            return "[]"
        lines = []
        for item in data:
            if isinstance(item, dict):
                if not item:
                    lines.append(f"{prefix}- {{}}")
                else:
                    items_list = list(item.items())
                    first_k, first_v = items_list[0]
                    if isinstance(first_v, (dict, list)) and first_v:
                        lines.append(f"{prefix}- {_yaml_key(first_k)}:")
                        lines.append(dump_yaml(first_v, indent + 2))
                    else:
                        lines.append(f"{prefix}- {_yaml_key(first_k)}: {_yaml_scalar(first_v)}")
                    for k, v in items_list[1:]:
                        if isinstance(v, (dict, list)) and v:
                            lines.append(f"{prefix}  {_yaml_key(k)}:")
                            lines.append(dump_yaml(v, indent + 2))
                        else:
                            lines.append(f"{prefix}  {_yaml_key(k)}: {_yaml_scalar(v)}")
            elif isinstance(item, list):
                if not item:
                    lines.append(f"{prefix}- []")
                else:
                    lines.append(f"{prefix}-")
                    lines.append(dump_yaml(item, indent + 1))
            else:
                lines.append(f"{prefix}- {_yaml_scalar(item)}")
        return "\n".join(lines)
    return f"{prefix}{_yaml_scalar(data)}"


def write_secure_file(path: Path, content: str, mode: int = 0o600) -> Path:
    """Write text to path atomically-ish and apply restrictive permissions (default 0600)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
    finally:
        try:
            os.chmod(path, mode)
        except OSError:
            pass
    return path


def write_secure_env_file(path: Path, values: dict[str, str]) -> Path:
    """Write a .env file with 0600 permissions."""
    lines: list[str] = []
    for k, v in values.items():
        clean_k = str(k).strip()
        if not clean_k:
            continue
        raw_v = str(v)
        if any(ch in raw_v for ch in (" ", "\t", "\n", '"', "'", "#", "$")):
            escaped = raw_v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
            lines.append(f'{clean_k}="{escaped}"')
        else:
            lines.append(f"{clean_k}={raw_v}")
    content = "\n".join(lines) + ("\n" if lines else "")
    return write_secure_file(path, content, mode=0o600)


def read_env_file(path: Path) -> dict[str, str]:
    """Parse key=value pairs from an existing .env file."""
    if not path.exists():
        return {}
    result: dict[str, str] = {}
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip()
            if len(v) >= 2 and ((v[0] == '"' and v[-1] == '"') or (v[0] == "'" and v[-1] == "'")):
                v = v[1:-1]
            if k:
                result[k] = v
    except OSError:
        return {}
    return result


def scrub_provider_env(base_env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Copy environment and strip all raw upstream LLM provider API keys and secrets."""
    env = dict(os.environ if base_env is None else base_env)
    for key in RAW_PROVIDER_ENV_KEYS:
        env.pop(key, None)
    for key in list(env.keys()):
        if key.upper().endswith(SENSITIVE_ENV_SUFFIXES):
            env.pop(key, None)
    return env


def inject_pythonpath(env: dict[str, str]) -> None:
    """Ensure the AIOS package root is on PYTHONPATH so spawned scripts can import aios."""
    pkg_root = Path(__file__).resolve().parents[2]
    if (pkg_root / "aios").is_dir():
        pkg_root_str = str(pkg_root)
        existing = env.get("PYTHONPATH", "")
        if existing:
            parts = existing.split(os.pathsep)
            if pkg_root_str not in parts:
                env["PYTHONPATH"] = f"{pkg_root_str}{os.pathsep}{existing}"
        else:
            env["PYTHONPATH"] = pkg_root_str


@dataclass
class HarnessProfile:
    """Configuration profile passed to a HarnessAdapter."""

    harness_id: str
    kind: str
    name: str
    agent_id: str
    config_dir: Path
    gateway_url: str
    agent_token: str
    command: Optional[str] = None
    args: list[str] = field(default_factory=list)
    workdir: Optional[str] = None
    model_spec: Optional[str] = None
    mcp_command: str = field(default_factory=lambda: sys.executable)
    mcp_args: list[str] = field(default_factory=lambda: ["-m", "aios", "mcp", "serve"])
    mcp_url: Optional[str] = None
    aios_home: Optional[str] = None
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class HarnessLaunchSpec:
    """Resolved subprocess command, scrubbed environment, and working directory."""

    cmd: list[str]
    env: dict[str, str]
    cwd: Optional[str] = None


class HarnessAdapter(ABC):
    """Abstract base class for external agent harness adapters."""

    kind: str = ""

    @abstractmethod
    def detect(self) -> dict[str, Any]:
        """Detect whether this harness is installed on the host."""

    @abstractmethod
    def install_instructions(self) -> str:
        """Return human-readable install command/instructions for this harness."""

    @abstractmethod
    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        """Generate harness configuration and 0600 .env files inside profile.config_dir."""

    @abstractmethod
    def build_launch_spec(
        self,
        profile: HarnessProfile,
        task_prompt: Optional[str] = None,
    ) -> HarnessLaunchSpec:
        """Build the subprocess command and scrubbed environment for launching the harness."""
