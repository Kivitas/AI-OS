from typing import Any, Dict
from pydantic import BaseModel, Field
from aios.plugins.base import AIOSPlugin, PluginMeta
from aios.kernel.registry import CommandSpec

class Args(BaseModel):
    message: str = Field(..., description="Message to echo")
    uppercase: bool = Field(False, description="Whether to uppercase the message")

class EchoPlugin(AIOSPlugin):
    def __init__(self):
        super().__init__(
            PluginMeta(
                name="echo",
                version="0.1.0",
                description="Diagnostic echo plugin",
                builtin=True
            )
        )

    def register(self, registry: Any, ctx: Any = None) -> None:
        def handle(ctx: Any, args: Args) -> Dict[str, Any]:
            msg = args.message.upper() if args.uppercase else args.message
            return {
                "echo": msg,
                "length": len(msg),
                "agent_id": getattr(ctx, "agent_id", "unknown")
            }

        registry.register(
            CommandSpec(
                name="plugin.echo.run",
                args_model=Args,
                required_capability="plugin.run",
                handler=handle,
                description="Diagnostic echo plugin"
            )
        )

def create_plugin() -> AIOSPlugin:
    return EchoPlugin()
