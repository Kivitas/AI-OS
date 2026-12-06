from __future__ import annotations

from typing import Any, Dict

from pydantic import BaseModel, Field

from aios.kernel.network_guard import safe_http_get
from aios.kernel.registry import CommandSpec
from aios.plugins.base import AIOSPlugin, PluginMeta


class Args(BaseModel):
    url: str = Field(..., description="URL to fetch")
    timeout: float = Field(10.0, description="Request timeout in seconds")
    max_bytes: int = Field(65536, description="Maximum bytes to read")


class HttpFetchPlugin(AIOSPlugin):
    def __init__(self) -> None:
        super().__init__(
            PluginMeta(
                name="http_fetch",
                version="0.2.0",
                description="Policy-guarded HTTP fetch plugin",
                builtin=True,
            )
        )

    def register(self, registry: Any, ctx: Any = None) -> None:
        def handle(ctx: Any, args: Args) -> Dict[str, Any]:
            policy_engine = getattr(ctx, "policy", None)
            agent_id = getattr(ctx, "agent_id", "default_agent")
            return safe_http_get(
                policy_engine=policy_engine,
                agent_id=agent_id,
                url=args.url,
                timeout=args.timeout,
                max_bytes=args.max_bytes,
                headers={"User-Agent": "AIOS-HttpFetchPlugin/0.2.0"},
            )

        registry.register(
            CommandSpec(
                name="plugin.http_fetch.get",
                args_model=Args,
                required_capability="plugin.run",
                handler=handle,
                description="Policy-guarded HTTP fetch plugin",
            )
        )


def create_plugin() -> AIOSPlugin:
    return HttpFetchPlugin()

