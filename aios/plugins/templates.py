def render_plugin_template(name: str, description: str = "Custom AIOS plugin") -> str:
    """Returns a clean, ready-to-run Python plugin module defining a Pydantic `Args` model,
    an `AIOSPlugin` subclass with `PluginMeta`, and `create_plugin()`, registering
    `plugin.<name>.run` on the `CommandRegistry`.
    """
    class_name = "".join(part.capitalize() for part in name.split("_")) + "Plugin"
    
    return f'''from typing import Any, Dict
from pydantic import BaseModel, Field
from aios.plugins.base import AIOSPlugin, PluginMeta
from aios.kernel.registry import CommandSpec

class Args(BaseModel):
    message: str = Field(..., description="Input message for plugin")

class {class_name}(AIOSPlugin):
    def __init__(self):
        super().__init__(
            PluginMeta(
                name="{name}",
                version="0.1.0",
                description="{description}",
                builtin=False
            )
        )

    def register(self, registry: Any, ctx: Any = None) -> None:
        def handle(ctx: Any, args: Args) -> Dict[str, Any]:
            msg = args.message
            return {{
                "plugin": "{name}",
                "message": msg,
                "agent_id": getattr(ctx, "agent_id", "unknown")
            }}

        registry.register(
            CommandSpec(
                name="plugin.{name}.run",
                args_model=Args,
                required_capability="plugin.run",
                handler=handle,
                description="{description}"
            )
        )

def create_plugin() -> AIOSPlugin:
    return {class_name}()
'''
