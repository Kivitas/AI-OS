# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Dedicated JSON-RPC 2.0 MCP Server exposing AIOS Brain tools with per-agent ACL enforcement."""

from __future__ import annotations

import json
import sys
from typing import Any, Optional, TYPE_CHECKING

from aios.core.errors import AIOSError, NotFoundError, PolicyDeniedError, UsageError

if TYPE_CHECKING:
    from aios.brain.manager import BrainManager

MCP_PROTOCOL_VERSION = "2025-03-26"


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


def _mcp_tool_ok(data: Any) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps({"ok": True, "data": data}, default=str),
            }
        ],
        "isError": False,
    }


def _mcp_tool_error(code: str, message: str, details: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "ok": False,
        "error": {
            "code": code,
            "message": message,
            "details": details or {},
        },
    }
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, default=str),
            }
        ],
        "isError": True,
    }


_BRAIN_TOOLS: list[dict[str, Any]] = [
    {
        "name": "brain.search",
        "description": "Hybrid search across Brain notes (BM25 + vector cosine + 1-hop graph + recency RRF) filtered by caller ACL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query text."},
                "space": {"type": "string", "description": "Optional Brain space filter."},
                "kind": {"type": "string", "description": "Optional note kind filter."},
                "tag": {"type": "string", "description": "Optional tag filter."},
                "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100},
            },
            "required": ["query"],
        },
    },
    {
        "name": "brain.read",
        "description": "Read a Brain Markdown note with front matter, wikilinks, and backlinks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string", "description": "Node ID (space/slug), slug, or path."},
                "space": {"type": "string", "description": "Optional space hint when using a slug."},
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "brain.write",
        "description": "Write or update an Obsidian-compatible Markdown note in the Brain vault.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "title": {"type": "string", "description": "Note title."},
                "body": {"type": "string", "description": "Markdown body content."},
                "space": {"type": "string", "default": "shared"},
                "kind": {"type": "string", "default": "note"},
                "slug": {"type": "string"},
                "tags": {"type": "array", "items": {"type": "string"}},
                "props": {"type": "object"},
                "pinned": {"type": "boolean", "default": False},
                "valid_from": {"type": "string"},
                "valid_to": {"type": "string"},
            },
            "required": ["title", "body"],
        },
    },
    {
        "name": "brain.link",
        "description": "Create a typed directed edge between two Brain nodes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "src": {"type": "string", "description": "Source node ID or slug."},
                "dst": {"type": "string", "description": "Destination node ID or slug."},
                "rel": {"type": "string", "default": "relates_to"},
                "weight": {"type": "number", "default": 1.0},
                "valid_from": {"type": "string"},
                "valid_to": {"type": "string"},
            },
            "required": ["src", "dst"],
        },
    },
    {
        "name": "brain.backlinks",
        "description": "List incoming edges (backlinks) pointing to a Brain node.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string"},
                "space": {"type": "string"},
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "brain.neighbors",
        "description": "Traverse graph neighbors up to depth hops (1..3) around a Brain node.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string"},
                "space": {"type": "string"},
                "depth": {"type": "integer", "default": 1, "minimum": 1, "maximum": 3},
            },
            "required": ["node_id"],
        },
    },
    {
        "name": "brain.timeline",
        "description": "Return chronological lossless brain_events timeline filtered by caller ACL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "space": {"type": "string"},
                "kind": {"type": "string"},
                "since": {"type": "string"},
                "until": {"type": "string"},
                "limit": {"type": "integer", "default": 50, "minimum": 0, "maximum": 500},
            },
        },
    },
    {
        "name": "brain.query",
        "description": "Structured hybrid + graph edge query across Brain nodes and edges.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "space": {"type": "string"},
                "kind": {"type": "string"},
                "tag": {"type": "string"},
                "rel": {"type": "string"},
                "limit": {"type": "integer", "default": 20, "minimum": 1, "maximum": 200},
            },
        },
    },
    {
        "name": "brain.recent",
        "description": "List recently updated Brain notes accessible to caller.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "space": {"type": "string"},
                "kind": {"type": "string"},
                "limit": {"type": "integer", "default": 20, "minimum": 0, "maximum": 200},
                "pinned_first": {"type": "boolean", "default": True},
            },
        },
    },
    {
        "name": "brain.pin",
        "description": "Pin or unpin a Brain note so it is prioritized in context assembly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "node_id": {"type": "string"},
                "pinned": {"type": "boolean", "default": True},
                "space": {"type": "string"},
            },
            "required": ["node_id"],
        },
    },
]

_TOOL_NAME_ALIASES: dict[str, str] = {
    t["name"]: t["name"] for t in _BRAIN_TOOLS
}
for _t in _BRAIN_TOOLS:
    _TOOL_NAME_ALIASES[_t["name"].replace(".", "_")] = _t["name"]
    _TOOL_NAME_ALIASES[_t["name"].replace(".", "__")] = _t["name"]


class BrainMCPServer:
    """JSON-RPC 2.0 MCP server backed by ``BrainManager`` with strict caller ``agent_id`` ACLs.

    Supports both in-process/HTTP invocation via ``handle_request(payload, agent_id)``
    and stdio transport via ``serve_stdio(agent_id)`` for Hermes, OpenClaw, Claude Code,
    Codex, and Obsidian MCP clients.
    """

    def __init__(
        self,
        brain: BrainManager,
        server_name: str = "aios-brain",
        server_version: str = "5.0.0",
    ) -> None:
        self.brain = brain
        self.server_name = server_name
        self.server_version = server_version

    @staticmethod
    def _require_agent_id(agent_id: Any) -> str:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise UsageError("agent_id is required")
        return agent_id.strip()

    def _call_tool(self, tool_name: str, arguments: dict[str, Any], agent_id: str) -> dict[str, Any]:
        canonical = _TOOL_NAME_ALIASES.get(tool_name)
        if canonical is None:
            raise UsageError(f"Unknown Brain MCP tool '{tool_name}'.", details={"tool": tool_name})

        args = dict(arguments or {})
        eff_agent = self._require_agent_id(agent_id)

        if canonical == "brain.search":
            q = args.get("query")
            if not isinstance(q, str) or not q.strip():
                raise UsageError("'query' must be a non-empty string.")
            res = self.brain.search(
                query=q,
                space=args.get("space"),
                kind=args.get("kind"),
                tag=args.get("tag"),
                limit=int(args.get("limit", 10)),
                agent_id=eff_agent,
            )
            return {"results": res, "count": len(res)}

        if canonical == "brain.read":
            nid = args.get("node_id") or args.get("id") or args.get("slug")
            if not isinstance(nid, str) or not nid.strip():
                raise UsageError("'node_id' is required.")
            return self.brain.read_note(
                node_id=nid,
                space=args.get("space"),
                agent_id=eff_agent,
            )

        if canonical == "brain.write":
            title = args.get("title")
            body = args.get("body", "")
            if not isinstance(title, str) or not title.strip():
                raise UsageError("'title' must be a non-empty string.")
            return self.brain.write_note(
                title=title,
                body=str(body),
                space=str(args.get("space") or "shared"),
                kind=str(args.get("kind") or "note"),
                slug=args.get("slug"),
                tags=args.get("tags"),
                props=args.get("props"),
                pinned=bool(args.get("pinned", False)),
                valid_from=args.get("valid_from"),
                valid_to=args.get("valid_to"),
                agent_id=eff_agent,
            )

        if canonical == "brain.link":
            src = args.get("src")
            dst = args.get("dst")
            if not isinstance(src, str) or not src.strip() or not isinstance(dst, str) or not dst.strip():
                raise UsageError("'src' and 'dst' are required.")
            return self.brain.link_nodes(
                src=src,
                dst=dst,
                rel=str(args.get("rel") or "relates_to"),
                weight=float(args.get("weight", 1.0)),
                valid_from=args.get("valid_from"),
                valid_to=args.get("valid_to"),
                agent_id=eff_agent,
            )

        if canonical == "brain.backlinks":
            nid = args.get("node_id") or args.get("id")
            if not isinstance(nid, str) or not nid.strip():
                raise UsageError("'node_id' is required.")
            bl = self.brain.backlinks(
                node_id=nid,
                space=args.get("space"),
                agent_id=eff_agent,
            )
            return {"node_id": nid, "backlinks": bl, "count": len(bl)}

        if canonical == "brain.neighbors":
            nid = args.get("node_id") or args.get("id")
            if not isinstance(nid, str) or not nid.strip():
                raise UsageError("'node_id' is required.")
            return self.brain.neighbors(
                node_id=nid,
                space=args.get("space"),
                depth=int(args.get("depth", 1)),
                agent_id=eff_agent,
            )

        if canonical == "brain.timeline":
            events = self.brain.timeline(
                space=args.get("space"),
                kind=args.get("kind"),
                since=args.get("since"),
                until=args.get("until"),
                limit=int(args.get("limit", 50)),
                agent_id=eff_agent,
            )
            return {"events": events, "count": len(events)}

        if canonical == "brain.query":
            return self.brain.query(
                query=args.get("query"),
                space=args.get("space"),
                kind=args.get("kind"),
                tag=args.get("tag"),
                rel=args.get("rel"),
                limit=int(args.get("limit", 20)),
                agent_id=eff_agent,
            )

        if canonical == "brain.recent":
            notes = self.brain.recent(
                space=args.get("space"),
                kind=args.get("kind"),
                limit=int(args.get("limit", 20)),
                pinned_first=bool(args.get("pinned_first", True)),
                agent_id=eff_agent,
            )
            return {"notes": notes, "count": len(notes)}

        if canonical == "brain.pin":
            nid = args.get("node_id") or args.get("id")
            if not isinstance(nid, str) or not nid.strip():
                raise UsageError("'node_id' is required.")
            return self.brain.pin_note(
                node_id=nid,
                pinned=bool(args.get("pinned", True)),
                space=args.get("space"),
                agent_id=eff_agent,
            )

        raise UsageError(f"Unsupported Brain MCP tool '{canonical}'.")

    def _handle_single(self, request: Any, agent_id: str) -> Optional[dict[str, Any]]:
        if not isinstance(request, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request")

        req_id = request.get("id")
        is_notification = "id" not in request or req_id is None
        method = request.get("method")
        if not isinstance(method, str) or not method:
            return None if is_notification else _jsonrpc_error(req_id, -32600, "Invalid Request: missing method")

        params = request.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return None if is_notification else _jsonrpc_error(req_id, -32602, "Invalid params: must be an object")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            result = {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {"listChanged": False},
                },
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version,
                },
            }
            return None if is_notification else _jsonrpc_result(req_id, result)

        if method == "ping":
            return None if is_notification else _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return None if is_notification else _jsonrpc_result(req_id, {"tools": list(_BRAIN_TOOLS)})

        if method == "tools/call":
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or not tool_name:
                return None if is_notification else _jsonrpc_error(req_id, -32602, "Invalid params: 'name' is required")

            raw_args = params.get("arguments")
            if raw_args is None:
                raw_args = {}
            elif not isinstance(raw_args, dict):
                return (
                    None
                    if is_notification
                    else _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object")
                )

            if tool_name not in _TOOL_NAME_ALIASES:
                return None if is_notification else _jsonrpc_error(req_id, -32602, f"Unknown tool '{tool_name}'")

            try:
                data = self._call_tool(tool_name, raw_args, agent_id=agent_id)
                mcp_res = _mcp_tool_ok(data)
            except PolicyDeniedError as exc:
                mcp_res = _mcp_tool_error(exc.code, exc.message, exc.details)
            except NotFoundError as exc:
                mcp_res = _mcp_tool_error(exc.code, exc.message, exc.details)
            except UsageError as exc:
                mcp_res = _mcp_tool_error(exc.code, exc.message, exc.details)
            except AIOSError as exc:
                mcp_res = _mcp_tool_error(exc.code, exc.message, exc.details)
            except Exception as exc:
                mcp_res = _mcp_tool_error("ERR_INTERNAL", str(exc))

            return None if is_notification else _jsonrpc_result(req_id, mcp_res)

        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def handle_request(
        self,
        payload: Any,
        agent_id: str = "root",
    ) -> Optional[Any]:
        """Handle a JSON-RPC 2.0 request (or batch) directly in-process or from an HTTP route."""
        eff_agent = self._require_agent_id(agent_id)
        if isinstance(payload, list):
            if not payload:
                return _jsonrpc_error(None, -32600, "Invalid Request: empty batch")
            responses: list[dict[str, Any]] = []
            for item in payload:
                resp = self._handle_single(item, agent_id=eff_agent)
                if resp is not None:
                    responses.append(resp)
            return responses if responses else None

        return self._handle_single(payload, agent_id=eff_agent)

    def serve_stdio(
        self,
        agent_id: str = "root",
        stdin: Optional[Any] = None,
        stdout: Optional[Any] = None,
    ) -> None:
        """Serve JSON-RPC 2.0 MCP messages over newline-delimited stdio."""
        eff_agent = self._require_agent_id(agent_id)
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError as exc:
                err_resp = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(err_resp) + "\n")
                out_stream.flush()
                continue

            resp = self.handle_request(msg, agent_id=eff_agent)
            if resp is not None:
                out_stream.write(json.dumps(resp, default=str) + "\n")
                out_stream.flush()
