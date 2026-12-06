#!/usr/bin/env python3
# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Standalone stdlib-only in-box AIOS Agent CLI shim (``aios-agent``).

Installed inside ``aios-box:latest`` at ``/usr/local/bin/aios-agent`` and also
runnable on the host as ``python3 -m aios.box.agent_shim``.

Communicates exclusively with the host ``BoxGatewayServer`` over
``AIOS_GATEWAY_SOCK`` (default ``/run/aios/gateway.sock``) using a per-box
scoped bearer token loaded from ``AIOS_GATEWAY_TOKEN`` or
``AIOS_GATEWAY_TOKEN_FILE`` (default ``/run/aios/gateway.token``).

Also provides ``proxy-bridge``, a lightweight local TCP (``127.0.0.1:<port>``)
to Unix domain socket (``/run/aios/egress.sock``) forwarder so in-box tools
(``curl``, ``python3``, ``node``) can transparently use ``HTTP_PROXY``/``HTTPS_PROXY``.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import selectors
import signal
import socket
import socketserver
import sys
import threading
from typing import Any, Optional

DEFAULT_GATEWAY_SOCK = "/run/aios/gateway.sock"
DEFAULT_GATEWAY_TOKEN_FILE = "/run/aios/gateway.token"
DEFAULT_EGRESS_SOCK = "/run/aios/egress.sock"
DEFAULT_PROXY_HOST = "127.0.0.1"
DEFAULT_PROXY_PORT = 3128
DEFAULT_TIMEOUT_S = 30.0
DEFAULT_MAX_BRIDGE_CONNECTIONS = 128
RELAY_CHUNK_BYTES = 16384


class _UnixHTTPConnection(http.client.HTTPConnection):
    """stdlib HTTPConnection that connects over an AF_UNIX domain socket."""

    def __init__(self, socket_path: str, timeout: float = DEFAULT_TIMEOUT_S) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def load_gateway_token(
    explicit_token: Optional[str] = None,
    token_file: Optional[str] = None,
) -> str:
    """Load the per-box scoped gateway bearer token from arg, env, or 0600 file."""
    if explicit_token and explicit_token.strip():
        return explicit_token.strip()
    env_tok = os.environ.get("AIOS_GATEWAY_TOKEN", "").strip()
    if env_tok:
        return env_tok
    path = token_file or os.environ.get("AIOS_GATEWAY_TOKEN_FILE") or DEFAULT_GATEWAY_TOKEN_FILE
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def gateway_request(
    method: str,
    path: str,
    *,
    socket_path: str,
    token: str = "",
    body: Optional[dict[str, Any]] = None,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> tuple[int, dict[str, Any]]:
    """Send an HTTP JSON request over the Unix-domain gateway socket."""
    headers: dict[str, str] = {"Accept": "application/json"}
    payload_bytes: Optional[bytes] = None
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if body is not None:
        payload_bytes = json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
        headers["Content-Length"] = str(len(payload_bytes))

    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request(method.upper(), path, body=payload_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        status = int(resp.status)
    finally:
        conn.close()

    if not raw:
        return status, {"ok": 200 <= status < 300}
    try:
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if isinstance(parsed, dict):
            return status, parsed
        return status, {"ok": 200 <= status < 300, "data": parsed}
    except json.JSONDecodeError:
        return status, {"ok": False, "error": {"code": "ERR_BAD_RESPONSE", "message": raw.decode("utf-8", errors="replace")}}


def _relay_tcp_uds(
    client_sock: socket.socket,
    uds_sock: socket.socket,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> None:
    """Bidirectionally forward raw bytes between local TCP client and AF_UNIX egress proxy."""
    with selectors.DefaultSelector() as sel:
        sel.register(client_sock, selectors.EVENT_READ, data="client")
        sel.register(uds_sock, selectors.EVENT_READ, data="uds")
        while sel.get_map():
            try:
                events = sel.select(timeout=timeout)
            except (OSError, ValueError):
                break
            if not events:
                break
            for key, _mask in events:
                s = key.fileobj
                assert isinstance(s, socket.socket)
                dst = uds_sock if key.data == "client" else client_sock
                try:
                    data = s.recv(RELAY_CHUNK_BYTES)
                except OSError:
                    data = b""
                if not data:
                    try:
                        sel.unregister(s)
                    except (KeyError, ValueError):
                        pass
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    continue
                try:
                    dst.sendall(data)
                except OSError:
                    return


class _ProxyBridgeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        egress_socket_path: str,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_connections: int = DEFAULT_MAX_BRIDGE_CONNECTIONS,
    ) -> None:
        self.egress_socket_path = egress_socket_path
        self.bridge_timeout = timeout
        self.conn_semaphore = threading.BoundedSemaphore(max(1, int(max_connections)))
        super().__init__(server_address, _ProxyBridgeHandler)


class _ProxyBridgeHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sem: threading.BoundedSemaphore = self.server.conn_semaphore  # type: ignore[attr-defined]
        if not sem.acquire(blocking=False):
            msg = b"Too many concurrent proxy bridge connections.\n"
            resp = (
                b"HTTP/1.1 503 Service Unavailable\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n"
                + f"Content-Length: {len(msg)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + msg
            )
            try:
                self.request.sendall(resp)
            except OSError:
                pass
            return

        try:
            uds_path: str = self.server.egress_socket_path  # type: ignore[attr-defined]
            timeout: float = self.server.bridge_timeout  # type: ignore[attr-defined]
            self.request.settimeout(timeout)

            uds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            uds.settimeout(timeout)
            try:
                uds.connect(uds_path)
            except OSError as exc:
                msg = f"Egress proxy unavailable: {exc}\n".encode("utf-8", errors="replace")
                resp = (
                    b"HTTP/1.1 502 Bad Gateway\r\n"
                    b"Content-Type: text/plain; charset=utf-8\r\n"
                    + f"Content-Length: {len(msg)}\r\n".encode("ascii")
                    + b"Connection: close\r\n\r\n"
                    + msg
                )
                try:
                    self.request.sendall(resp)
                except OSError:
                    pass
                uds.close()
                return

            try:
                _relay_tcp_uds(self.request, uds, timeout=timeout)
            finally:
                try:
                    uds.close()
                except OSError:
                    pass
        finally:
            sem.release()


def run_proxy_bridge(
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    socket_path: str = DEFAULT_EGRESS_SOCK,
    timeout: float = DEFAULT_TIMEOUT_S,
) -> int:
    """Run the local TCP -> AF_UNIX egress proxy bridge until SIGTERM/SIGINT."""
    server = _ProxyBridgeServer((host, port), socket_path, timeout=timeout)
    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    except ValueError:
        # Not main thread (e.g., unit test)
        pass

    try:
        server.serve_forever(poll_interval=0.1)
    finally:
        server.server_close()
    return 0


def _parse_kv_args(kv_list: list[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for item in kv_list:
        if "=" not in item:
            raise ValueError(f"Expected key=value argument, got {item!r}")
        k, v = item.split("=", 1)
        k = k.strip()
        if not k:
            raise ValueError(f"Empty key in argument {item!r}")
        try:
            out[k] = json.loads(v)
        except json.JSONDecodeError:
            out[k] = v
    return out


def _print_result(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(json.dumps(payload, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aios-agent",
        description="AIOS in-box agent shim communicating with the host BoxGatewayServer.",
    )
    parser.add_argument(
        "--socket",
        default=os.environ.get("AIOS_GATEWAY_SOCK", DEFAULT_GATEWAY_SOCK),
        help="Path to host gateway Unix socket (default: $AIOS_GATEWAY_SOCK or /run/aios/gateway.sock).",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Scoped box gateway bearer token (defaults to $AIOS_GATEWAY_TOKEN or $AIOS_GATEWAY_TOKEN_FILE).",
    )
    parser.add_argument(
        "--token-file",
        default=None,
        help="Path to 0600 file containing the scoped box gateway token.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        help="Request timeout in seconds.",
    )
    parser.add_argument(
        "--json",
        dest="pretty_json",
        action="store_true",
        help="Pretty-print JSON output.",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # status
    p_status = sub.add_parser("status", help="Check host gateway health and box identity.")
    p_status.add_argument("--json", dest="pretty_json", action="store_true")

    # brain
    p_brain = sub.add_parser("brain", help="Interact with the host AIOS Brain over the gateway.")
    brain_sub = p_brain.add_subparsers(dest="brain_cmd", required=True)

    p_bq = brain_sub.add_parser("query", help="Query/search Brain notes.")
    p_bq.add_argument("query", help="Search query string.")
    p_bq.add_argument("--space", default=None)
    p_bq.add_argument("--kind", default=None)
    p_bq.add_argument("--tag", default=None)
    p_bq.add_argument("--limit", type=int, default=10)
    p_bq.add_argument("--json", dest="pretty_json", action="store_true")

    p_bp = brain_sub.add_parser("put", help="Write a note to the Brain.")
    p_bp.add_argument("--title", required=True, help="Note title.")
    p_bp.add_argument("--body", "--content", dest="body", default=None, help="Note body/content (reads stdin if omitted).")
    p_bp.add_argument("--space", default="shared")
    p_bp.add_argument("--kind", default="note")
    p_bp.add_argument("--slug", default=None)
    p_bp.add_argument("--tags", default="", help="Comma-separated tags.")
    p_bp.add_argument("--pinned", action="store_true")
    p_bp.add_argument("--json", dest="pretty_json", action="store_true")

    # rpc
    p_rpc = sub.add_parser("rpc", help="Invoke an allowlisted host gateway RPC command.")
    p_rpc.add_argument("method", help="Gateway RPC command name (e.g. brain.search, task.list).")
    p_rpc.add_argument("--json", dest="json_args", default=None, help="JSON object of command arguments.")
    p_rpc.add_argument("--arg", action="append", default=[], help="Key=value argument (repeatable).")

    # proxy-bridge
    p_pb = sub.add_parser(
        "proxy-bridge",
        help="Run a local TCP -> AF_UNIX egress proxy forwarder for in-box HTTP_PROXY/HTTPS_PROXY.",
    )
    p_pb.add_argument("--host", default=DEFAULT_PROXY_HOST, help="Local bind host (default: 127.0.0.1).")
    p_pb.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT, help="Local bind port (default: 3128).")
    p_pb.add_argument(
        "--socket",
        dest="egress_socket",
        default=os.environ.get("AIOS_EGRESS_SOCK", DEFAULT_EGRESS_SOCK),
        help="Path to host egress proxy Unix socket (default: $AIOS_EGRESS_SOCK or /run/aios/egress.sock).",
    )

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "proxy-bridge":
        return run_proxy_bridge(
            host=args.host,
            port=args.port,
            socket_path=args.egress_socket,
            timeout=args.timeout,
        )

    sock_path = args.socket
    token = load_gateway_token(args.token, args.token_file)

    try:
        if args.command == "status":
            status_code, payload = gateway_request(
                "GET",
                "/health",
                socket_path=sock_path,
                timeout=args.timeout,
            )
            payload["gateway_socket"] = sock_path
            payload["egress_socket_present"] = os.path.exists(
                os.environ.get("AIOS_EGRESS_SOCK", DEFAULT_EGRESS_SOCK)
            )
            payload["token_configured"] = bool(token)
            _print_result(payload, args.pretty_json)
            return 0 if (200 <= status_code < 300 and payload.get("ok")) else 1

        if args.command == "brain":
            if args.brain_cmd == "query":
                body: dict[str, Any] = {"query": args.query, "limit": args.limit}
                if args.space:
                    body["space"] = args.space
                if args.kind:
                    body["kind"] = args.kind
                if args.tag:
                    body["tag"] = args.tag
                status_code, payload = gateway_request(
                    "POST",
                    "/v1/brain/search",
                    socket_path=sock_path,
                    token=token,
                    body=body,
                    timeout=args.timeout,
                )
                _print_result(payload, args.pretty_json)
                return 0 if (200 <= status_code < 300 and payload.get("ok")) else 1

            if args.brain_cmd == "put":
                note_body = args.body
                if note_body is None:
                    note_body = sys.stdin.read()
                tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
                body = {
                    "title": args.title,
                    "body": note_body,
                    "space": args.space,
                    "kind": args.kind,
                    "tags": tags,
                    "pinned": bool(args.pinned),
                }
                if args.slug:
                    body["slug"] = args.slug
                status_code, payload = gateway_request(
                    "POST",
                    "/v1/brain/write",
                    socket_path=sock_path,
                    token=token,
                    body=body,
                    timeout=args.timeout,
                )
                _print_result(payload, args.pretty_json)
                return 0 if (200 <= status_code < 300 and payload.get("ok")) else 1

        if args.command == "rpc":
            rpc_args: dict[str, Any] = {}
            if args.json_args:
                parsed = json.loads(args.json_args)
                if not isinstance(parsed, dict):
                    raise ValueError("--json must decode to a JSON object.")
                rpc_args.update(parsed)
            if args.arg:
                rpc_args.update(_parse_kv_args(args.arg))
            status_code, payload = gateway_request(
                "POST",
                "/v1/rpc",
                socket_path=sock_path,
                token=token,
                body={"command": args.method, "args": rpc_args},
                timeout=args.timeout,
            )
            _print_result(payload, True)
            return 0 if (200 <= status_code < 300 and payload.get("ok")) else 1

    except (OSError, ValueError, json.JSONDecodeError) as exc:
        err = {"ok": False, "error": {"code": "ERR_AGENT_SHIM", "message": str(exc)}}
        print(json.dumps(err), file=sys.stderr)
        return 1

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
