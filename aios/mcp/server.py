from __future__ import annotations

import asyncio
import json
import sys
from typing import Any, Optional
from urllib.parse import unquote

import aios
from aios.core.config import AIOSConfig
from aios.core.errors import NotFoundError, PolicyDeniedError
from aios.core.models import CommandResult
from aios.kernel.context import KernelContext, build_kernel
from aios.kernel.dispatcher import CommandDispatcher

MCP_PROTOCOL_VERSION = "2025-03-26"

_STATIC_RESOURCES: list[dict[str, Any]] = [
    {
        "uri": "aios://status",
        "name": "AIOS Kernel Status",
        "description": "Overall AIOS kernel status, version, and active subsystems.",
        "mimeType": "application/json",
    },
    {
        "uri": "aios://agents",
        "name": "Registered Agents",
        "description": "List of registered AIOS agents and their statuses.",
        "mimeType": "application/json",
    },
    {
        "uri": "aios://wallet/accounts",
        "name": "Wallet Accounts",
        "description": "Wallet status and unlocked account list.",
        "mimeType": "application/json",
    },
    {
        "uri": "aios://events/recent",
        "name": "Recent Kernel Events",
        "description": "Most recent events from the AIOS kernel event bus.",
        "mimeType": "application/json",
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": result,
    }


def _jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": err,
    }


def _command_result_to_mcp(res: CommandResult) -> dict[str, Any]:
    payload = res.model_dump(mode="json")
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, default=str),
            }
        ],
        "isError": not res.ok,
    }


class MCPServer:
    """JSON-RPC 2.0 Model Context Protocol server backed by AIOS KernelContext and CommandDispatcher."""

    def __init__(
        self,
        ctx: KernelContext,
        dispatcher: CommandDispatcher,
        prefix: Optional[str] = None,
    ) -> None:
        self.ctx = ctx
        self.dispatcher = dispatcher
        self.prefix = prefix

    def _list_tools(self) -> dict[str, Any]:
        tools = self.ctx.registry.export_schemas(fmt="mcp", prefix=self.prefix)
        return {"tools": tools}

    def _list_resources(self) -> dict[str, Any]:
        return {
            "resources": list(_STATIC_RESOURCES),
            "resourceTemplates": [
                {
                    "uriTemplate": "aios://memory/{namespace}/{key}",
                    "name": "Kernel Memory KV Entry",
                    "description": "Read a key-value entry from AIOS kernel memory.",
                    "mimeType": "application/json",
                }
            ],
        }

    def _read_resource(self, uri: str, agent_id: str) -> dict[str, Any]:
        if uri == "aios://status":
            if agent_id != "root":
                self.ctx.policy.authorize(agent_id, "system.read", resource=uri)
            agents = self.ctx.agents.list_agents()
            payload: Any = {
                "version": aios.__version__,
                "home_dir": str(self.ctx.config.home_dir),
                "db_path": str(self.ctx.config.db_path),
                "agents_total": len(agents),
                "agents_active": sum(1 for a in agents if a.status == "active"),
                "commands_registered": len(self.ctx.registry.list_specs()),
                "subsystems": {
                    "memory": self.ctx.memory is not None,
                    "bus": self.ctx.bus is not None,
                    "wallet": self.ctx.wallet is not None,
                    "browser": self.ctx.browser is not None,
                    "plugins": self.ctx.plugins is not None,
                },
            }
        elif uri == "aios://agents":
            self.ctx.policy.authorize(agent_id, "agent.read", resource=uri)
            agents = self.ctx.agents.list_agents()
            payload = {"agents": [a.model_dump(mode="json") for a in agents]}
        elif uri == "aios://wallet/accounts":
            self.ctx.policy.authorize(agent_id, "wallet.read", resource=uri)
            if self.ctx.wallet is None:
                payload = {"initialized": False, "unlocked": False, "accounts": []}
            else:
                status = self.ctx.wallet.status()
                accounts = (
                    [a.model_dump(mode="json") for a in self.ctx.wallet.list_accounts()]
                    if status.get("unlocked")
                    else []
                )
                payload = {**status, "accounts": accounts}
        elif uri == "aios://events/recent":
            self.ctx.policy.authorize(agent_id, "bus.read", resource=uri)
            if self.ctx.bus is None:
                payload = {"events": []}
            else:
                events = self.ctx.bus.history(topic="*", limit=50)
                if agent_id != "root":
                    filtered = []
                    for ev in events:
                        try:
                            self.ctx.policy.check_bus_topic(agent_id, ev.topic)
                            filtered.append(ev.model_dump(mode="json"))
                        except PolicyDeniedError:
                            continue
                    payload = {"events": filtered}
                else:
                    payload = {"events": [ev.model_dump(mode="json") for ev in events]}
        elif uri.startswith("aios://memory/"):
            rest = uri[len("aios://memory/") :]
            if "/" not in rest:
                raise NotFoundError(f"Invalid memory resource URI '{uri}'", details={"uri": uri})
            ns_raw, key_raw = rest.split("/", 1)
            namespace = unquote(ns_raw)
            key = unquote(key_raw)
            if not namespace or not key:
                raise NotFoundError(f"Invalid memory resource URI '{uri}'", details={"uri": uri})
            self.ctx.policy.authorize(agent_id, "memory.read", resource=uri)
            self.ctx.policy.check_memory_namespace(agent_id, namespace)
            if self.ctx.memory is None:
                raise NotFoundError("Memory subsystem is not initialized", details={"uri": uri})
            payload = self.ctx.memory.get_kv(namespace, key)
        else:
            raise NotFoundError(f"Unknown resource URI '{uri}'", details={"uri": uri})

        return {
            "contents": [
                {
                    "uri": uri,
                    "mimeType": "application/json",
                    "text": json.dumps(payload, default=str),
                }
            ]
        }

    async def handle_message_async(
        self,
        message: Any,
        agent_id: str = "root",
        via: str = "mcp",
        allow_agent_override: bool = False,
    ) -> Optional[Any]:
        if isinstance(message, list):
            if not message:
                return _jsonrpc_error(None, -32600, "Invalid Request: empty batch")
            responses: list[dict[str, Any]] = []
            for item in message:
                resp = await self._handle_single_async(
                    item,
                    agent_id=agent_id,
                    via=via,
                    allow_agent_override=allow_agent_override,
                )
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None

        return await self._handle_single_async(
            message,
            agent_id=agent_id,
            via=via,
            allow_agent_override=allow_agent_override,
        )

    def handle_message(
        self,
        message: Any,
        agent_id: str = "root",
        via: str = "mcp",
        allow_agent_override: bool = False,
    ) -> Optional[Any]:
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return asyncio.run(
                self.handle_message_async(
                    message,
                    agent_id=agent_id,
                    via=via,
                    allow_agent_override=allow_agent_override,
                )
            )
        raise RuntimeError("handle_message() cannot run inside an active event loop; use handle_message_async()")

    async def _handle_single_async(
        self,
        request: Any,
        agent_id: str,
        via: str,
        allow_agent_override: bool,
    ) -> Optional[dict[str, Any]]:
        if not isinstance(request, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request")

        req_id = request.get("id")
        is_notification = "id" not in request or req_id is None
        method = request.get("method")
        if not isinstance(method, str) or not method:
            if is_notification:
                return None
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

        params = request.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            if is_notification:
                return None
            return _jsonrpc_error(req_id, -32602, "Invalid params: must be an object")

        if method == "notifications/initialized" or method.startswith("notifications/"):
            return None

        if method == "initialize":
            from aios import __version__ as _aios_version
            result = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": True},
                    "resources": {"subscribe": False},
                },
                "serverInfo": {
                    "name": "aios",
                    "version": _aios_version,
                },
            }
            return None if is_notification else _jsonrpc_result(req_id, result)

        if method == "ping":
            return None if is_notification else _jsonrpc_result(req_id, {})

        if method == "tools/list":
            result = self._list_tools()
            return None if is_notification else _jsonrpc_result(req_id, result)

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                if is_notification:
                    return None
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required")

            raw_args = params.get("arguments")
            if raw_args is None:
                raw_args = {}
            elif not isinstance(raw_args, dict):
                if is_notification:
                    return None
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")

            args_copy = dict(raw_args)
            eff_agent_id = agent_id
            if allow_agent_override and isinstance(params.get("agent_id"), str) and params["agent_id"].strip():
                eff_agent_id = params["agent_id"].strip()

            spec = self.ctx.registry.get_by_tool_name(tool_name)
            if spec is None:
                # Allow direct command name lookup as a convenient fallback if matching
                spec = self.ctx.registry.get(tool_name)
            if spec is None:
                if is_notification:
                    return None
                return _jsonrpc_error(req_id, -32602, f"Unknown tool '{tool_name}'")

            cmd_res = await self.dispatcher.dispatch_async(
                spec.name,
                args_copy,
                agent_id=eff_agent_id,
                via=via,
            )
            mcp_res = _command_result_to_mcp(cmd_res)
            return None if is_notification else _jsonrpc_result(req_id, mcp_res)

        if method == "resources/list":
            result = self._list_resources()
            return None if is_notification else _jsonrpc_result(req_id, result)

        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                if is_notification:
                    return None
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'uri' is required")
            try:
                result = self._read_resource(uri, agent_id=agent_id)
            except NotFoundError as exc:
                return None if is_notification else _jsonrpc_error(req_id, -32002, exc.message, data=exc.details)
            except PolicyDeniedError as exc:
                return None if is_notification else _jsonrpc_error(req_id, -32001, exc.message, data=exc.details)
            except Exception as exc:
                return None if is_notification else _jsonrpc_error(req_id, -32603, str(exc))
            return None if is_notification else _jsonrpc_result(req_id, result)

        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def _forward_mcp_to_daemon(
    config: AIOSConfig,
    payload: Any,
    token: Optional[str] = None,
) -> tuple[bool, Any]:
    from aios.daemon.client import DaemonClient

    client = DaemonClient(config, token=token)
    if not client.is_running():
        return False, None

    auth_token = client._get_token()
    if not auth_token:
        return False, None

    from aios.daemon.client import UnixHTTPConnection

    socket_path = client._get_socket_path()
    conn = UnixHTTPConnection(socket_path, timeout=client.timeout)
    try:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-AIOS-Token": auth_token,
        }
        body = json.dumps(payload).encode("utf-8")
        conn.request("POST", "/mcp", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status == 204 or not raw.strip():
            return True, None
        if resp.status >= 400:
            return True, _jsonrpc_error(
                payload.get("id") if isinstance(payload, dict) else None,
                -32000,
                f"Daemon /mcp returned HTTP {resp.status}: {raw}",
            )
        return True, json.loads(raw)
    finally:
        conn.close()


def serve_stdio(
    config: AIOSConfig,
    agent_id: str = "root",
    prefix: Optional[str] = None,
    stdin: Optional[Any] = None,
    stdout: Optional[Any] = None,
    token: Optional[str] = None,
) -> int:
    """Serve MCP over newline-delimited JSON-RPC 2.0 on stdin/stdout."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout

    local_ctx: Optional[KernelContext] = None
    local_server: Optional[MCPServer] = None

    def _get_local_server() -> MCPServer:
        nonlocal local_ctx, local_server
        if local_server is None:
            local_ctx = build_kernel(config, enable_browser=False)
            dispatcher = CommandDispatcher(local_ctx)
            local_server = MCPServer(local_ctx, dispatcher, prefix=prefix)
        return local_server

    try:
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError as exc:
                err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(err) + "\n")
                out_stream.flush()
                continue

            routed_response: Any = None
            forwarded = False
            try:
                # Only route to daemon if prefix filter isn't overriding local filtering,
                # or let daemon handle standard requests when running.
                if prefix is None:
                    forwarded, routed_response = _forward_mcp_to_daemon(config, message, token=token)
            except Exception:
                forwarded = False

            if not forwarded:
                srv = _get_local_server()
                routed_response = srv.handle_message(
                    message,
                    agent_id=agent_id,
                    via="mcp_stdio",
                    allow_agent_override=True,
                )

            if routed_response is not None:
                out_stream.write(json.dumps(routed_response, default=str) + "\n")
                out_stream.flush()
    finally:
        if local_ctx is not None:
            try:
                if local_ctx.plugins is not None and hasattr(local_ctx.plugins, "shutdown"):
                    local_ctx.plugins.shutdown()
            except Exception:
                pass
            try:
                local_ctx.store.close()
            except Exception:
                pass
    return 0
