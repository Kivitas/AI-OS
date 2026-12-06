from __future__ import annotations

import importlib.util
import inspect
import json
import os
import resource
import sys
import traceback
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from aios.core.errors import AIOSError, ExitCode
from aios.plugins.base import AIOSPlugin

_SENSITIVE_ENV_EXACT: frozenset[str] = frozenset(
    {
        "AIOS_WALLET_PASSPHRASE",
        "AIOS_AGENT_TOKEN",
        "AIOS_TOKEN",
        "AIOS_DAEMON_TOKEN",
    }
)
_SENSITIVE_ENV_MARKERS: tuple[str, ...] = ("SECRET", "KEY", "TOKEN", "PASSPHRASE", "PASSWORD")


def scrub_environment(env: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Scrub sensitive environment variables from the plugin worker process."""
    target = os.environ if env is None else env
    removed: list[str] = []
    for var_name in list(target.keys()):
        upper = var_name.upper()
        if upper in _SENSITIVE_ENV_EXACT or any(marker in upper for marker in _SENSITIVE_ENV_MARKERS):
            target.pop(var_name, None)
            removed.append(var_name)
    return {"removed_count": len(removed)}


def apply_resource_limits(cpu_seconds: int = 30, max_files: int = 128) -> None:
    """Apply conservative CPU and open-file rlimits inside the worker subprocess."""
    try:
        soft_cpu, hard_cpu = resource.getrlimit(resource.RLIMIT_CPU)
        new_hard = cpu_seconds if hard_cpu == resource.RLIM_INFINITY else min(hard_cpu, cpu_seconds)
        new_soft = min(new_hard, cpu_seconds) if soft_cpu == resource.RLIM_INFINITY else min(soft_cpu, new_hard)
        resource.setrlimit(resource.RLIMIT_CPU, (new_soft, new_hard))
    except (OSError, ValueError):
        pass

    try:
        soft_nofile, hard_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)
        new_hard = max_files if hard_nofile == resource.RLIM_INFINITY else min(hard_nofile, max_files)
        new_soft = min(new_hard, max_files) if soft_nofile == resource.RLIM_INFINITY else min(soft_nofile, new_hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, new_hard))
    except (OSError, ValueError):
        pass


@dataclass
class _WorkerContext:
    agent_id: str = "root"
    trace_id: str = ""


class _LocalCommandCaptureRegistry:
    """Lightweight registry used inside the worker to collect a plugin's CommandSpecs."""

    def __init__(self) -> None:
        self.specs: dict[str, Any] = {}

    def register(self, spec: Any) -> None:
        self.specs[spec.name] = spec

    def get(self, name: str) -> Any:
        return self.specs.get(name)


def _load_plugin_from_file(plugin_path: Path) -> AIOSPlugin:
    resolved = plugin_path.resolve()
    module_name = f"aios_worker_plugin_{resolved.stem}_{abs(hash(str(resolved)))}"
    spec = importlib.util.spec_from_file_location(module_name, resolved)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module spec for {resolved}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)

    candidate = getattr(module, "PLUGIN", None)
    if isinstance(candidate, AIOSPlugin):
        return candidate
    factory = getattr(module, "create_plugin", None)
    if callable(factory):
        created = factory()
        if not isinstance(created, AIOSPlugin):
            raise TypeError(
                f"create_plugin() in {resolved} did not return an AIOSPlugin instance."
            )
        return created
    raise TypeError(f"Plugin file '{resolved}' defines neither PLUGIN nor create_plugin().")


def _invoke_register(plugin: AIOSPlugin, registry: _LocalCommandCaptureRegistry) -> None:
    sig = inspect.signature(plugin.register)
    positional = [
        p
        for p in sig.parameters.values()
        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
    ]
    has_var_args = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
    if has_var_args or len(positional) >= 2:
        plugin.register(registry, None)
    else:
        plugin.register(registry)


def _serialize_spec(spec: Any) -> dict[str, Any]:
    args_model = getattr(spec, "args_model", None)
    schema = args_model.model_json_schema() if args_model is not None else {"type": "object", "properties": {}}
    return {
        "name": spec.name,
        "tool_name": getattr(spec, "tool_name", ""),
        "description": getattr(spec, "description", ""),
        "required_capability": getattr(spec, "required_capability", None),
        "requires_daemon": bool(getattr(spec, "requires_daemon", False)),
        "read_only": bool(getattr(spec, "read_only", False)),
        "redact_fields": sorted(getattr(spec, "redact_fields", set()) or ()),
        "args_schema": schema,
    }


def _emit(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, default=str) + "\n")
    sys.stdout.flush()


def main(argv: Optional[list[str]] = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        _emit(
            {
                "ok": False,
                "error": {
                    "code": "ERR_USAGE",
                    "exit_code": int(ExitCode.ERR_USAGE),
                    "message": "Usage: python -m aios.plugins.worker <plugin_file>",
                },
            }
        )
        return 2

    scrub_environment()
    apply_resource_limits()

    plugin_file = Path(args[0])
    capture = _LocalCommandCaptureRegistry()
    try:
        plugin = _load_plugin_from_file(plugin_file)
        _invoke_register(plugin, capture)
    except Exception as exc:
        _emit(
            {
                "ok": False,
                "error": {
                    "code": "ERR_INTERNAL",
                    "exit_code": int(ExitCode.ERR_INTERNAL),
                    "message": f"Failed to load plugin '{plugin_file}': {exc}",
                    "traceback": traceback.format_exc(),
                },
            }
        )
        return 1

    _emit(
        {
            "ok": True,
            "event": "ready",
            "meta": plugin.meta.model_dump(mode="json"),
            "commands": [_serialize_spec(spec) for spec in capture.specs.values()],
        }
    )

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        req_id: Any = None
        try:
            req = json.loads(line)
            req_id = req.get("id")
            action = req.get("action")
            if action == "shutdown":
                _emit({"id": req_id, "ok": True, "result": {"shutdown": True}})
                break
            if action == "describe":
                _emit(
                    {
                        "id": req_id,
                        "ok": True,
                        "result": {
                            "meta": plugin.meta.model_dump(mode="json"),
                            "commands": [_serialize_spec(spec) for spec in capture.specs.values()],
                        },
                    }
                )
                continue
            if action != "run":
                _emit(
                    {
                        "id": req_id,
                        "ok": False,
                        "error": {
                            "code": "ERR_USAGE",
                            "exit_code": int(ExitCode.ERR_USAGE),
                            "message": f"Unsupported worker action '{action}'",
                        },
                    }
                )
                continue

            command_name = req.get("command")
            spec = capture.get(command_name)
            if spec is None:
                _emit(
                    {
                        "id": req_id,
                        "ok": False,
                        "error": {
                            "code": "ERR_NOT_FOUND",
                            "exit_code": int(ExitCode.ERR_NOT_FOUND),
                            "message": f"Unknown plugin command '{command_name}'",
                        },
                    }
                )
                continue

            raw_args = req.get("args") or {}
            args_model = getattr(spec, "args_model", None)
            validated = args_model.model_validate(raw_args) if args_model is not None else raw_args
            worker_ctx = _WorkerContext(
                agent_id=str(req.get("agent_id") or "root"),
                trace_id=str(req.get("trace_id") or ""),
            )
            result = spec.handler(worker_ctx, validated)
            if inspect.isawaitable(result):
                import asyncio

                result = asyncio.run(result)
            _emit({"id": req_id, "ok": True, "result": result})
        except AIOSError as exc:
            _emit(
                {
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "code": exc.code,
                        "exit_code": int(exc.exit_code),
                        "message": exc.message,
                        "details": exc.details,
                    },
                }
            )
        except Exception as exc:
            _emit(
                {
                    "id": req_id,
                    "ok": False,
                    "error": {
                        "code": "ERR_INTERNAL",
                        "exit_code": int(ExitCode.ERR_INTERNAL),
                        "message": str(exc) or exc.__class__.__name__,
                        "traceback": traceback.format_exc(),
                    },
                }
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
