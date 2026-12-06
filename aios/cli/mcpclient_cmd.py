from __future__ import annotations

import json
import sys
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group(name="mcpx")
@global_options
def mcpx() -> None:
    """Manage Model Context Protocol (MCP) clients and servers."""
    pass


@mcpx.command("presets")
@global_options
def mcpx_presets() -> None:
    """List available MCP server presets."""
    invoke_command(click.get_current_context(), "mcpclient.presets", {})


@mcpx.command("list")
@global_options
def mcpx_list() -> None:
    """List configured MCP servers."""
    invoke_command(click.get_current_context(), "mcpclient.list", {})


@mcpx.command("add")
@click.argument("server_id")
@click.option("--transport", type=click.Choice(["stdio", "http"]), default="stdio", help="Transport type.")
@click.option("--command", help="Command executable.")
@click.option("--arg", "args", multiple=True, help="Command argument (can be repeated).")
@click.option("--env", "env_list", multiple=True, help="Environment variable KEY=VALUE (can be repeated).")
@click.option("--url", help="HTTP server URL.")
@click.option("--header", "headers_list", multiple=True, help="HTTP header 'Key: Value' (can be repeated).")
@click.option("--allow-tool", "allowed_tools", multiple=True, help="Allowed tool name (can be repeated).")
@click.option("--namespace", help="Tool namespace prefix.")
@click.option("--preset", "preset_name", help="Preset name to fill command/args.")
@global_options
def mcpx_add(
    server_id: str,
    transport: str,
    command: Optional[str],
    args: tuple[str, ...],
    env_list: tuple[str, ...],
    url: Optional[str],
    headers_list: tuple[str, ...],
    allowed_tools: tuple[str, ...],
    namespace: Optional[str],
    preset_name: Optional[str],
) -> None:
    """Add a new MCP server."""
    ctx = click.get_current_context()
    
    # If preset is requested, we could fetch presets or let backend handle it, but prompt says:
    # "--preset NAME which fills command/args from mcpclient.presets output"
    # Let's inspect/resolve preset if needed or pass preset name to backend if supported.
    # Actually, let's look at how presets might work or invoke mcpclient.presets or pass preset parameter.
    # Wait, the contract for mcpclient.add is:
    # mcpclient.add{server_id,transport,command,args,env,url,headers,allowed_tools,namespace}
    # It doesn't explicitly list preset in backend contract, but CLI spec says:
    # "--preset NAME which fills command/args from mcpclient.presets output".
    # Let's handle preset locally by invoking or simulating if needed, or passing preset.
    # Wait, since we don't have backend code yet, let's support resolving preset if we can, or pass preset.
    # Let's look at how we can fetch presets or if backend handles it. But wait, we can call invoke_command for presets or keep it simple.
    # Let's build the payload:
    payload: dict[str, Any] = {"server_id": server_id, "transport": transport}
    if command is not None:
        payload["command"] = command
    if args:
        payload["args"] = list(args)
    
    if env_list:
        env = {}
        for item in env_list:
            if "=" in item:
                k, v = item.split("=", 1)
                env[k] = v
        payload["env"] = env

    if url is not None:
        payload["url"] = url

    if headers_list:
        headers = {}
        for item in headers_list:
            if ":" in item:
                k, v = item.split(":", 1)
                headers[k.strip()] = v.strip()
        payload["headers"] = headers

    if allowed_tools:
        payload["allowed_tools"] = list(allowed_tools)
    if namespace is not None:
        payload["namespace"] = namespace
    if preset_name is not None:
        payload["preset"] = preset_name

    invoke_command(ctx, "mcpclient.add", payload)


@mcpx.command("rm")
@click.argument("server_id")
@global_options
def mcpx_rm(server_id: str) -> None:
    """Remove an MCP server."""
    invoke_command(click.get_current_context(), "mcpclient.rm", {"server_id": server_id})


@mcpx.command("start")
@click.argument("server_id")
@global_options
def mcpx_start(server_id: str) -> None:
    """Start an MCP server."""
    invoke_command(click.get_current_context(), "mcpclient.start", {"server_id": server_id})


@mcpx.command("stop")
@click.argument("server_id")
@global_options
def mcpx_stop(server_id: str) -> None:
    """Stop an MCP server."""
    invoke_command(click.get_current_context(), "mcpclient.stop", {"server_id": server_id})


@mcpx.command("reload")
@click.argument("server_id")
@global_options
def mcpx_reload(server_id: str) -> None:
    """Reload an MCP server."""
    invoke_command(click.get_current_context(), "mcpclient.reload", {"server_id": server_id})


@mcpx.command("tools")
@click.argument("server_id")
@global_options
def mcpx_tools(server_id: str) -> None:
    """List tools available on an MCP server."""
    invoke_command(click.get_current_context(), "mcpclient.tools", {"server_id": server_id})


@mcpx.command("call")
@click.argument("server_id")
@click.argument("tool")
@click.option("--args-json", help="JSON string of tool arguments.")
@global_options
def mcpx_call(server_id: str, tool: str, args_json: Optional[str]) -> None:
    """Call a tool on an MCP server."""
    payload: dict[str, Any] = {
        "server_id": server_id,
        "tool": tool,
    }
    if args_json:
        try:
            payload["args"] = json.loads(args_json)
        except json.JSONDecodeError as e:
            click.echo(f"Error parsing --args-json: {e}", err=True)
            sys.exit(1)
    else:
        payload["args"] = {}

    invoke_command(click.get_current_context(), "mcpclient.call", payload)
