from __future__ import annotations

from typing import Any, Callable, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator

from aios.core.errors import ConflictError, UsageError


class CommandSpec(BaseModel):
    model_config = ConfigDict(arbitrary_types_allowed=True)

    name: str
    tool_name: str = ""
    description: str
    args_model: type[BaseModel]
    required_capability: Optional[str] = None
    requires_daemon: bool = False
    redact_fields: set[str] = Field(default_factory=set)
    read_only: bool = False
    untrusted_output: bool = False
    handler: Callable[..., Any]

    @model_validator(mode="after")
    def _derive_tool_name(self) -> "CommandSpec":
        if not self.tool_name:
            self.tool_name = "aios_" + self.name.replace(".", "_").replace("-", "_")
        return self


class CommandRegistry:
    """Registry of kernel commands and tool-schema exporters."""

    def __init__(self) -> None:
        self._specs: dict[str, CommandSpec] = {}
        self._by_tool_name: dict[str, CommandSpec] = {}

    def register(self, spec: CommandSpec) -> None:
        if spec.name in self._specs:
            raise ConflictError(
                f"Command '{spec.name}' is already registered",
                details={"command": spec.name},
            )
        if spec.tool_name in self._by_tool_name:
            raise ConflictError(
                f"Tool name '{spec.tool_name}' is already registered",
                details={"tool_name": spec.tool_name, "command": spec.name},
            )
        self._specs[spec.name] = spec
        self._by_tool_name[spec.tool_name] = spec

    def unregister(self, name: str) -> bool:
        spec = self._specs.pop(name, None)
        if spec is None:
            return False
        self._by_tool_name.pop(spec.tool_name, None)
        return True

    def unregister_prefix(self, prefix: str) -> int:
        names = [name for name in self._specs if name.startswith(prefix)]
        for name in names:
            self.unregister(name)
        return len(names)

    def get(self, name: str) -> Optional[CommandSpec]:
        return self._specs.get(name)

    def get_by_tool_name(self, tool_name: str) -> Optional[CommandSpec]:
        return self._by_tool_name.get(tool_name)

    def list_specs(self, prefix: Optional[str] = None) -> list[CommandSpec]:
        specs = list(self._specs.values())
        if prefix:
            specs = [s for s in specs if s.name.startswith(prefix)]
        specs.sort(key=lambda s: s.name)
        return specs

    def export_schemas(
        self,
        fmt: str = "openai",
        prefix: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        normalized_fmt = fmt.strip().lower()
        if normalized_fmt not in {"openai", "mcp", "anthropic", "raw"}:
            raise UsageError(
                f"Unsupported schema format '{fmt}'. Expected one of: openai, mcp, anthropic, raw",
                details={"format": fmt},
            )

        results: list[dict[str, Any]] = []
        for spec in self.list_specs(prefix=prefix):
            json_schema = spec.args_model.model_json_schema()
            if normalized_fmt == "openai":
                results.append(
                    {
                        "type": "function",
                        "function": {
                            "name": spec.tool_name,
                            "description": spec.description,
                            "parameters": json_schema,
                        },
                    }
                )
            elif normalized_fmt == "mcp":
                from aios.mcp.schemas import build_mcp_tool

                results.append(build_mcp_tool(spec))
            elif normalized_fmt == "anthropic":
                results.append(
                    {
                        "name": spec.tool_name,
                        "description": spec.description,
                        "input_schema": json_schema,
                    }
                )
            else:
                results.append(
                    {
                        "name": spec.name,
                        "tool_name": spec.tool_name,
                        "description": spec.description,
                        "required_capability": spec.required_capability,
                        "requires_daemon": spec.requires_daemon,
                        "parameters": json_schema,
                    }
                )
        return results
