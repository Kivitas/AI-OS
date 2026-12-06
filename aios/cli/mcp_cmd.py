from __future__ import annotations

from typing import Any, Optional

import click

from aios.cli.common import (
    get_state,
    global_options,
)
from aios.core.config import AIOSConfig
from aios.mcp.server import serve_stdio


@click.group(name="mcp")
@global_options
def mcp() -> None:
    """Model Context Protocol (MCP) server commands."""
    pass


@mcp.command("serve")
@click.option("--prefix", help="Tool/resource name prefix.")
@global_options
def mcp_serve(prefix: Optional[str]) -> None:
    """Start MCP server on stdio transport."""
    ctx = click.get_current_context()
    st = get_state(ctx)
    cfg = AIOSConfig.from_env(st.home)
    serve_stdio(cfg, agent_id=st.agent_id, prefix=prefix, token=st.token)
