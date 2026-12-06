from __future__ import annotations

import importlib
import importlib.util
import inspect
import keyword
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import ConflictError, InternalError, NotFoundError, UsageError
from aios.core.models import utc_now_iso
from aios.plugins.base import AIOSPlugin, PluginMeta
from aios.plugins.sandbox import SandboxedPluginRunner, is_trusted_inproc_plugin
from aios.store.sqlite_store import SQLiteStore

BUILTIN_PLUGIN_MODULES: tuple[str, ...] = (
    "aios.plugins.builtin.echo_plugin",
    "aios.plugins.builtin.http_fetch_plugin",
)


@dataclass
class _DiscoveredPlugin:
    meta: PluginMeta
    source: str
    plugin: Optional[AIOSPlugin] = None
    runner: Optional[SandboxedPluginRunner] = None
    sandboxed: bool = False


class _RecordingRegistry:
    """Proxy registry tracking which command names a plugin registers."""

    def __init__(self, target: Any) -> None:
        self._target = target
        self.registered_names: list[str] = []

    def register(self, spec: Any) -> None:
        self._target.register(spec)
        self.registered_names.append(spec.name)

    def get(self, name: str) -> Any:
        return self._target.get(name)

    def __getattr__(self, item: str) -> Any:
        return getattr(self._target, item)


class PluginLoader:
    """Discovers, tracks, enables/disables, sandboxes, hot-reloads, and scaffolds AIOS plugins."""

    def __init__(self, store: SQLiteStore, plugins_dir: Path | str) -> None:
        self.store = store
        self.plugins_dir = Path(plugins_dir)
        self._registry: Any = None
        self._ctx: Any = None
        self._loaded_commands: dict[str, list[str]] = {}
        self._sandbox_runners: dict[str, SandboxedPluginRunner] = {}

    def _discover_plugins(self) -> tuple[list[_DiscoveredPlugin], list[dict[str, Any]]]:
        discovered: list[_DiscoveredPlugin] = []
        errors: list[dict[str, Any]] = []
        seen_names: set[str] = set()

        for mod_name in BUILTIN_PLUGIN_MODULES:
            try:
                module = importlib.import_module(mod_name)
                plugin = self._extract_plugin(module)
                if plugin is not None and plugin.meta.name not in seen_names:
                    seen_names.add(plugin.meta.name)
                    discovered.append(
                        _DiscoveredPlugin(
                            meta=plugin.meta,
                            source="builtin",
                            plugin=plugin,
                            sandboxed=False,
                        )
                    )
            except Exception as exc:
                errors.append({"source": mod_name, "error": str(exc), "loaded": False})

        if self.plugins_dir.exists() and self.plugins_dir.is_dir():
            for path in sorted(self.plugins_dir.glob("*.py")):
                if path.name.startswith("_"):
                    continue
                try:
                    if is_trusted_inproc_plugin(path):
                        module = self._load_module_from_path(path)
                        plugin = self._extract_plugin(module)
                        if plugin is not None and plugin.meta.name not in seen_names:
                            seen_names.add(plugin.meta.name)
                            discovered.append(
                                _DiscoveredPlugin(
                                    meta=plugin.meta,
                                    source=str(path),
                                    plugin=plugin,
                                    sandboxed=False,
                                )
                            )
                    else:
                        runner = SandboxedPluginRunner(path)
                        meta = runner.start()
                        if meta.name not in seen_names:
                            seen_names.add(meta.name)
                            discovered.append(
                                _DiscoveredPlugin(
                                    meta=meta,
                                    source=str(path),
                                    runner=runner,
                                    sandboxed=True,
                                )
                            )
                        else:
                            runner.stop()
                except Exception as exc:
                    errors.append(
                        {"name": path.stem, "source": str(path), "error": str(exc), "loaded": False}
                    )

        return discovered, errors

    @staticmethod
    def _load_module_from_path(path: Path) -> Any:
        resolved = path.resolve()
        module_name = f"aios_dynamic_plugin_{resolved.stem}_{abs(hash(str(resolved)))}"
        spec = importlib.util.spec_from_file_location(module_name, resolved)
        if spec is None or spec.loader is None:
            raise ImportError(f"Could not create module spec for {resolved}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module
        spec.loader.exec_module(module)
        return module

    @staticmethod
    def _extract_plugin(module: Any) -> Optional[AIOSPlugin]:
        candidate = getattr(module, "PLUGIN", None)
        if isinstance(candidate, AIOSPlugin):
            return candidate
        factory = getattr(module, "create_plugin", None)
        if callable(factory):
            created = factory()
            if not isinstance(created, AIOSPlugin):
                raise TypeError(
                    f"create_plugin() in {module.__name__} did not return an AIOSPlugin instance."
                )
            return created
        return None

    def _ensure_state_row(self, name: str, default_enabled: bool = True) -> bool:
        row = self.store.fetchone(
            "SELECT enabled FROM plugins_state WHERE name = ?",
            (name,),
        )
        if row is not None:
            return bool(row["enabled"])
        now_iso = utc_now_iso()
        with self.store.transaction(immediate=True):
            self.store.execute(
                """
                INSERT OR IGNORE INTO plugins_state (name, enabled, config_json, updated_at)
                VALUES (?, ?, '{}', ?)
                """,
                (name, 1 if default_enabled else 0, now_iso),
            )
            row = self.store.fetchone(
                "SELECT enabled FROM plugins_state WHERE name = ?",
                (name,),
            )
        return bool(row["enabled"]) if row is not None else default_enabled

    @staticmethod
    def _invoke_register(plugin: AIOSPlugin, registry: Any, ctx: Any) -> None:
        sig = inspect.signature(plugin.register)
        positional = [
            p
            for p in sig.parameters.values()
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        ]
        has_var_args = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
        if has_var_args or len(positional) >= 2:
            plugin.register(registry, ctx)
        else:
            plugin.register(registry)

    @staticmethod
    def _plugin_dict(
        meta: PluginMeta,
        *,
        source: str,
        enabled: bool,
        sandboxed: bool = False,
        loaded: Optional[bool] = None,
    ) -> dict[str, Any]:
        info: dict[str, Any] = {
            "name": meta.name,
            "version": meta.version,
            "description": meta.description,
            "author": meta.author,
            "builtin": meta.builtin,
            "enabled": enabled,
            "sandboxed": sandboxed,
            "source": source,
        }
        if loaded is not None:
            info["loaded"] = loaded
        return info

    def _unregister_plugin_commands(self, name: str, registry: Any = None) -> int:
        target_reg = registry if registry is not None else self._registry
        removed = 0
        tracked = self._loaded_commands.pop(name, [])
        if target_reg is not None:
            for cmd_name in tracked:
                if hasattr(target_reg, "unregister"):
                    if target_reg.unregister(cmd_name):
                        removed += 1
                else:
                    spec = getattr(target_reg, "_specs", {}).pop(cmd_name, None)
                    if spec is not None:
                        getattr(target_reg, "_by_tool_name", {}).pop(spec.tool_name, None)
                        removed += 1
            # Also clean up conventional plugin.<name>.* prefix if any remain.
            prefix = f"plugin.{name}."
            if hasattr(target_reg, "unregister_prefix"):
                removed += target_reg.unregister_prefix(prefix)
            else:
                specs_dict = getattr(target_reg, "_specs", {})
                by_tool = getattr(target_reg, "_by_tool_name", {})
                for cmd_name in [k for k in list(specs_dict.keys()) if k.startswith(prefix)]:
                    spec = specs_dict.pop(cmd_name, None)
                    if spec is not None:
                        by_tool.pop(spec.tool_name, None)
                        removed += 1

        old_runner = self._sandbox_runners.pop(name, None)
        if old_runner is not None:
            old_runner.stop()
        return removed

    def _register_entry(self, entry: _DiscoveredPlugin, registry: Any, ctx: Any) -> None:
        name = entry.meta.name
        self._unregister_plugin_commands(name, registry=registry)
        recorder = _RecordingRegistry(registry)
        if entry.sandboxed and entry.runner is not None:
            for spec in entry.runner.build_command_specs():
                recorder.register(spec)
            self._sandbox_runners[name] = entry.runner
        elif entry.plugin is not None:
            self._invoke_register(entry.plugin, recorder, ctx)
        self._loaded_commands[name] = recorder.registered_names

    def shutdown(self) -> None:
        """Stop all active sandboxed plugin subprocess workers."""
        for name in list(self._sandbox_runners.keys()):
            runner = self._sandbox_runners.pop(name, None)
            if runner is not None:
                runner.stop()

    def load_all(self, registry: Any, ctx: Any = None) -> list[dict[str, Any]]:
        self._registry = registry
        self._ctx = ctx
        discovered, errors = self._discover_plugins()
        results: list[dict[str, Any]] = []
        for entry in discovered:
            enabled = self._ensure_state_row(entry.meta.name, default_enabled=True)
            loaded = False
            if enabled:
                self._register_entry(entry, registry, ctx)
                loaded = True
            elif entry.runner is not None:
                entry.runner.stop()
            results.append(
                self._plugin_dict(
                    entry.meta,
                    source=entry.source,
                    enabled=enabled,
                    sandboxed=entry.sandboxed,
                    loaded=loaded,
                )
            )
        results.extend(errors)
        return results

    def reload(self, registry: Any = None, ctx: Any = None) -> list[dict[str, Any]]:
        """Unregister dynamic plugin commands and re-load all enabled plugins from disk."""
        target_reg = registry if registry is not None else self._registry
        target_ctx = ctx if ctx is not None else self._ctx
        if target_reg is None:
            raise InternalError("CommandRegistry is not available for plugin reload.")
        for name in list(self._loaded_commands.keys()):
            self._unregister_plugin_commands(name, registry=target_reg)
        return self.load_all(target_reg, ctx=target_ctx)

    def list_plugins(self) -> list[dict[str, Any]]:
        discovered, _ = self._discover_plugins()
        results: list[dict[str, Any]] = []
        for entry in discovered:
            enabled = self._ensure_state_row(entry.meta.name, default_enabled=True)
            if entry.runner is not None and entry.meta.name not in self._sandbox_runners:
                entry.runner.stop()
            results.append(
                self._plugin_dict(
                    entry.meta,
                    source=entry.source,
                    enabled=enabled,
                    sandboxed=entry.sandboxed,
                )
            )
        return results

    def set_enabled(
        self,
        name: str,
        enabled: bool,
        registry: Any = None,
        ctx: Any = None,
    ) -> dict[str, Any]:
        target_reg = registry if registry is not None else self._registry
        target_ctx = ctx if ctx is not None else self._ctx
        discovered, _ = self._discover_plugins()
        matched: Optional[_DiscoveredPlugin] = None
        for item in discovered:
            if item.meta.name == name:
                matched = item
            elif item.runner is not None:
                item.runner.stop()

        row = self.store.fetchone("SELECT name FROM plugins_state WHERE name = ?", (name,))
        if matched is None and row is None:
            raise NotFoundError(f"Plugin not found: {name}", details={"name": name})

        now_iso = utc_now_iso()
        with self.store.transaction(immediate=True):
            self.store.execute(
                """
                INSERT INTO plugins_state (name, enabled, config_json, updated_at)
                VALUES (?, ?, '{}', ?)
                ON CONFLICT(name) DO UPDATE SET
                    enabled = excluded.enabled,
                    updated_at = excluded.updated_at
                """,
                (name, 1 if enabled else 0, now_iso),
            )

        if target_reg is not None:
            if enabled:
                if matched is not None:
                    self._register_entry(matched, target_reg, target_ctx)
            else:
                self._unregister_plugin_commands(name, registry=target_reg)
                if matched is not None and matched.runner is not None:
                    matched.runner.stop()
        elif matched is not None and matched.runner is not None:
            matched.runner.stop()

        if matched is not None:
            return self._plugin_dict(
                matched.meta,
                source=matched.source,
                enabled=enabled,
                sandboxed=matched.sandboxed,
            )
        return {
            "name": name,
            "version": "unknown",
            "description": "",
            "author": "unknown",
            "builtin": False,
            "enabled": enabled,
            "sandboxed": False,
            "source": "state",
        }

    def scaffold(self, name: str, description: str = "") -> Path:
        if not name or not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", name) or keyword.iskeyword(name):
            raise UsageError(
                f"Invalid plugin name '{name}'. Must be a valid Python identifier.",
                details={"name": name},
            )

        from aios.plugins.templates import render_plugin_template

        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        target_path = self.plugins_dir / f"{name}.py"
        if target_path.exists():
            raise ConflictError(
                f"Plugin file already exists: {target_path}",
                details={"path": str(target_path)},
            )

        desc = description or f"Custom AIOS plugin: {name}"
        content = render_plugin_template(name=name, description=desc)
        target_path.write_text(content, encoding="utf-8")
        return target_path


class PluginManager(PluginLoader):
    """KernelContext-compatible PluginLoader wrapper that loads enabled plugins at startup."""

    def __init__(self, config: Any, store: SQLiteStore, registry: Any) -> None:
        super().__init__(store=store, plugins_dir=config.plugins_dir)
        self.load_all(registry, ctx=None)


class PluginListArgs(BaseModel):
    pass


class PluginToggleArgs(BaseModel):
    name: str = Field(..., description="Plugin name")


class PluginScaffoldArgs(BaseModel):
    name: str = Field(..., description="Plugin module/identifier name")
    description: str = Field("", description="Plugin description")


class PluginReloadArgs(BaseModel):
    pass


def _resolve_plugin_loader(ctx: Any) -> PluginLoader:
    for attr in ("plugin_loader", "plugins"):
        loader = getattr(ctx, attr, None)
        if isinstance(loader, PluginLoader):
            return loader
    store = getattr(ctx, "store", None)
    config = getattr(ctx, "config", None)
    if store is not None and config is not None and hasattr(config, "plugins_dir"):
        return PluginLoader(store=store, plugins_dir=config.plugins_dir)
    plugins_dir = getattr(ctx, "plugins_dir", None)
    if store is not None and plugins_dir is not None:
        return PluginLoader(store=store, plugins_dir=plugins_dir)
    raise InternalError("PluginLoader is not available in command context.")


def _coerce_args(args: Any, model: type[BaseModel]) -> Any:
    if isinstance(args, model):
        return args
    if isinstance(args, dict):
        return model(**args)
    if isinstance(args, BaseModel):
        return model(**args.model_dump())
    return args


def _build_command_spec(
    spec_cls: type[Any],
    *,
    name: str,
    description: str,
    args_model: type[BaseModel],
    handler: Any,
    required_capability: str,
) -> Any:
    fields = getattr(spec_cls, "model_fields", {})
    if "required_capability" in fields or "args_model" in fields:
        kwargs: dict[str, Any] = {
            "name": name,
            "description": description,
            "args_model": args_model,
            "handler": handler,
            "required_capability": required_capability,
            "requires_daemon": False,
            "tool_name": "aios_" + name.replace(".", "_").replace("-", "_"),
        }
        return spec_cls(**{k: v for k, v in kwargs.items() if k in fields})
    return spec_cls(
        name=name,
        capability=required_capability,
        handler=handler,
        description=description,
    )


def register_plugin_commands(registry: Any) -> None:
    from aios.kernel.registry import CommandSpec

    def handle_list(ctx: Any, args: PluginListArgs) -> list[dict[str, Any]]:
        _coerce_args(args, PluginListArgs)
        loader = _resolve_plugin_loader(ctx)
        return loader.list_plugins()

    def handle_enable(ctx: Any, args: PluginToggleArgs) -> dict[str, Any]:
        parsed: PluginToggleArgs = _coerce_args(args, PluginToggleArgs)
        loader = _resolve_plugin_loader(ctx)
        return loader.set_enabled(
            parsed.name,
            True,
            registry=getattr(ctx, "registry", None),
            ctx=ctx,
        )

    def handle_disable(ctx: Any, args: PluginToggleArgs) -> dict[str, Any]:
        parsed: PluginToggleArgs = _coerce_args(args, PluginToggleArgs)
        loader = _resolve_plugin_loader(ctx)
        return loader.set_enabled(
            parsed.name,
            False,
            registry=getattr(ctx, "registry", None),
            ctx=ctx,
        )

    def handle_scaffold(ctx: Any, args: PluginScaffoldArgs) -> dict[str, Any]:
        parsed: PluginScaffoldArgs = _coerce_args(args, PluginScaffoldArgs)
        loader = _resolve_plugin_loader(ctx)
        path = loader.scaffold(name=parsed.name, description=parsed.description)
        return {"name": parsed.name, "path": str(path)}

    def handle_reload(ctx: Any, args: PluginReloadArgs) -> dict[str, Any]:
        _coerce_args(args, PluginReloadArgs)
        loader = _resolve_plugin_loader(ctx)
        loaded = loader.reload(registry=getattr(ctx, "registry", None), ctx=ctx)
        return {"plugins": loaded, "count": len(loaded)}

    specs = [
        ("plugin.list", "List discovered plugins and their enabled state", PluginListArgs, handle_list, "plugin.read"),
        ("plugin.enable", "Enable a plugin by name", PluginToggleArgs, handle_enable, "plugin.manage"),
        ("plugin.disable", "Disable a plugin by name", PluginToggleArgs, handle_disable, "plugin.manage"),
        ("plugin.scaffold", "Scaffold a new custom plugin file", PluginScaffoldArgs, handle_scaffold, "plugin.manage"),
        ("plugin.reload", "Reload plugins and refresh command registrations", PluginReloadArgs, handle_reload, "plugin.manage"),
    ]
    for name, description, args_model, handler, cap in specs:
        if registry.get(name) is None:
            registry.register(
                _build_command_spec(
                    CommandSpec,
                    name=name,
                    description=description,
                    args_model=args_model,
                    handler=handler,
                    required_capability=cap,
                )
            )
