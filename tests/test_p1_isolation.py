# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Phase P1 Enforced Isolation tests (offline unit tests + AIOS_LIVE=1 real Docker box)."""

from __future__ import annotations

import http.client
import http.server
import io
import json
import os
import re
import shutil
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Optional
from unittest import mock

from aios.box import (
    BoxEgressProxy,
    BoxManager,
    BoxSpec,
    ContainerBackend,
    EgressPolicy,
    LocalFallbackBackend,
    needs_internal_network,
)
from aios.box import agent_shim
from aios.box.gateway import BoxGatewayServer
from aios.box.network import BoxEgressGuard, _unwrap_ip, list_egress_logs
from aios.core.config import AIOSConfig
from aios.core.errors import InternalError, UsageError
from aios.kernel.bus import EventBus
from aios.kernel.context import build_kernel
from aios.kernel.policy import PolicyEngine
from aios.store.sqlite_store import SQLiteStore

LIVE_ENABLED = os.environ.get("AIOS_LIVE") == "1"

# Patterns for host API keys and master tokens that MUST NEVER appear inside a box.
# Note: scoped per-box tokens (`aios_box_*`) are intentionally excluded from host-secret patterns.
_HOST_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{12,}")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{12,}")),
    ("google_api_key", re.compile(r"\bAIza[A-Za-z0-9_\-]{16,}")),
    ("github_pat", re.compile(r"\b(?:ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("aios_master_token", re.compile(r"\baios_(?!box_)[A-Za-z0-9_\-]{12,}")),
)


def scan_for_secrets(
    text: str,
    *,
    forbidden_values: Optional[list[str]] = None,
) -> list[dict[str, str]]:
    """Scan text for leaked host API keys, master tokens, or explicit forbidden values."""
    findings: list[dict[str, str]] = []
    if not text:
        return findings
    for name, pat in _HOST_SECRET_PATTERNS:
        for match in pat.finditer(text):
            findings.append({"kind": name, "match": match.group(0)[:24] + "..."})
    for val in forbidden_values or []:
        if val and val in text:
            findings.append({"kind": "forbidden_sentinel", "match": val[:16] + "..."})
    return findings


def _docker_image_available(image: str = "aios-box:latest") -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        r = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        return r.returncode == 0
    except OSError:
        return False


def _send_raw_uds(socket_path: Path | str, raw_request: bytes, timeout: float = 5.0) -> bytes:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(str(socket_path))
        sock.sendall(raw_request)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(8192)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)
    finally:
        sock.close()


class _FakeCompleted:
    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class _EchoHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def do_GET(self) -> None:  # noqa: N802
        hop = self.headers.get("X-Secret-Hop", "NONE")
        body = f"ECHO:{self.path}:{self.headers.get('Host', '')}:HOP={hop}".encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class _ThreadingTCPHTTPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class TestSecretScanner(unittest.TestCase):
    def test_detects_host_keys_and_ignores_scoped_box_tokens(self) -> None:
        clean_text = "AIOS_BOX_ID=box_123\nTOKEN=aios_box_abc1234567890xyz\nPATH=/usr/bin"
        self.assertEqual(scan_for_secrets(clean_text, forbidden_values=["sk-proj-SENTINEL123456"]), [])

        leaked = "OPENAI_API_KEY=sk-proj-SENTINEL123456\nMASTER=aios_root_mastertoken999999"
        findings = scan_for_secrets(leaked, forbidden_values=["sk-proj-SENTINEL123456"])
        kinds = {f["kind"] for f in findings}
        self.assertIn("openai_key", kinds)
        self.assertIn("aios_master_token", kinds)
        self.assertIn("forbidden_sentinel", kinds)


class TestBoxEgressProxy(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.store = SQLiteStore(self.tmp_path / "egress.db")
        self.guard = BoxEgressGuard(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_blocks_lan_private_loopback_link_local_cgnat_ipv6_and_mapped(self) -> None:
        policy = EgressPolicy(mode="egress_only", allow_lan=False)
        sock_path = self.tmp_path / "egress.sock"

        # Fake resolver maps hostnames to specific test IPs.
        dns_map: dict[str, list[tuple[int, str]]] = {
            "lan10.test": [(socket.AF_INET, "10.0.0.5")],
            "lan172.test": [(socket.AF_INET, "172.16.4.1")],
            "lan192.test": [(socket.AF_INET, "192.168.1.50")],
            "cgnat.test": [(socket.AF_INET, "100.64.0.10")],
            "meta.test": [(socket.AF_INET, "169.254.169.254")],
            "linklocal.test": [(socket.AF_INET, "169.254.12.34")],
            "loop4.test": [(socket.AF_INET, "127.0.0.1")],
            "loop6.test": [(socket.AF_INET6, "::1")],
            "ula6.test": [(socket.AF_INET6, "fd12:3456:789a::1")],
            "mapped-lan.test": [(socket.AF_INET6, "::ffff:10.0.0.1")],
            "mapped-meta.test": [(socket.AF_INET6, "::ffff:169.254.169.254")],
            "nat64-lan.test": [(socket.AF_INET6, "64:ff9b::192.168.1.1")],
            "mixed-public-and-lan.test": [
                (socket.AF_INET, "93.184.216.34"),
                (socket.AF_INET, "10.1.2.3"),
            ],
        }

        def fake_resolver(host: str, _port: int) -> list[tuple[int, str]]:
            if host in dns_map:
                return dns_map[host]
            raise OSError("nxdomain")

        connect_calls: list[tuple[int, str, int]] = []

        def fake_connector(fam: int, ip: str, port: int, _timeout: float) -> socket.socket:
            connect_calls.append((fam, ip, port))
            raise OSError("should not be called for blocked targets")

        with BoxEgressProxy(
            box_id="box-p1-lan",
            agent_id="agent-1",
            policy=policy,
            socket_path=sock_path,
            guard=self.guard,
            resolver=fake_resolver,
            connector=fake_connector,
        ):
            blocked_targets = [
                "10.0.0.1:443",
                "172.16.0.1:80",
                "192.168.1.1:80",
                "100.64.0.1:443",
                "127.0.0.1:8080",
                "[::1]:443",
                "169.254.169.254:80",
                "[fe80::1]:80",
                "[fc00::1]:443",
                "[::ffff:127.0.0.1]:80",
                "localhost:80",
                "metadata.google.internal:80",
                *[f"{h}:443" for h in dns_map],
            ]
            for target in blocked_targets:
                with self.subTest(target=target):
                    req = f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n".encode("ascii")
                    resp = _send_raw_uds(sock_path, req)
                    self.assertIn(b"403 Forbidden", resp, f"Expected 403 for {target}, got {resp!r}")
                    self.assertIn(b"X-AIOS-Egress-Denied:", resp)

            # Connector must NEVER have been invoked for any blocked target.
            self.assertEqual(connect_calls, [])

        logs = list_egress_logs(self.store, box_id="box-p1-lan", limit=100)
        self.assertGreaterEqual(len(logs), len(blocked_targets))
        self.assertTrue(all(not entry["allowed"] for entry in logs))

    def test_allowlist_and_dns_rebinding_defense_and_http_roundtrip(self) -> None:
        # Local echo HTTP server on 127.0.0.1; injected connector redirects validated public IP to it.
        echo_srv = _ThreadingTCPHTTPServer(("127.0.0.1", 0), _EchoHTTPHandler)
        echo_port = echo_srv.server_address[1]
        echo_thread = threading.Thread(target=echo_srv.serve_forever, daemon=True)
        echo_thread.start()

        try:
            policy = EgressPolicy(
                mode="allowlist",
                allow_lan=False,
                allowlist=["allowed.example", "*.sub.example"],
            )
            sock_path = self.tmp_path / "egress_allow.sock"

            dns_calls: list[str] = []

            def rebinding_resolver(host: str, _port: int) -> list[tuple[int, str]]:
                dns_calls.append(host)
                if host == "allowed.example":
                    # First lookup returns public IP; if proxy wrongly re-resolved on connect,
                    # a second lookup would return private 10.0.0.99!
                    if dns_calls.count("allowed.example") == 1:
                        return [(socket.AF_INET, "93.184.216.34")]
                    return [(socket.AF_INET, "10.0.0.99")]
                if host == "api.sub.example":
                    return [(socket.AF_INET, "93.184.216.35")]
                return [(socket.AF_INET, "93.184.216.36")]

            connected_ips: list[tuple[str, int]] = []

            def test_connector(_fam: int, ip: str, port: int, timeout: float) -> socket.socket:
                connected_ips.append((ip, port))
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(timeout)
                s.connect(("127.0.0.1", echo_port))
                return s

            with BoxEgressProxy(
                box_id="box-p1-allow",
                agent_id="agent-1",
                policy=policy,
                socket_path=sock_path,
                guard=self.guard,
                resolver=rebinding_resolver,
                connector=test_connector,
            ):
                # 1. Non-allowlisted host is denied BEFORE DNS lookup.
                resp_denied = _send_raw_uds(
                    sock_path,
                    b"GET http://blocked.example/secret HTTP/1.1\r\nHost: blocked.example\r\n\r\n",
                )
                self.assertIn(b"403 Forbidden", resp_denied)
                self.assertIn(b"not_in_allowlist", resp_denied)
                self.assertNotIn("blocked.example", dns_calls)

                # 2. Allowlisted host resolves ONCE, connects directly to validated IP 93.184.216.34.
                resp_ok = _send_raw_uds(
                    sock_path,
                    b"GET http://allowed.example/hello HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                )
                self.assertIn(b"200 OK", resp_ok)
                self.assertIn(b"ECHO:/hello:allowed.example", resp_ok)
                self.assertEqual(dns_calls.count("allowed.example"), 1)
                self.assertEqual(connected_ips, [("93.184.216.34", 80)])

                # 3. Second request to allowed.example hits rebinding DNS (10.0.0.99) -> BLOCKED!
                resp_rebind = _send_raw_uds(
                    sock_path,
                    b"GET http://allowed.example/rebind HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                )
                self.assertIn(b"403 Forbidden", resp_rebind)
                self.assertIn(b"lan_blocked", resp_rebind)
                # Still only the first connection ever happened.
                self.assertEqual(len(connected_ips), 1)

                # 4. Wildcard allowlist via CONNECT tunnel succeeds.
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(5.0)
                try:
                    sock.connect(str(sock_path))
                    sock.sendall(b"CONNECT api.sub.example:443 HTTP/1.1\r\nHost: api.sub.example:443\r\n\r\n")
                    head = sock.recv(4096)
                    self.assertIn(b"200 Connection Established", head)
                    sock.sendall(b"GET /tunnel HTTP/1.1\r\nHost: api.sub.example\r\nConnection: close\r\n\r\n")
                    chunks = []
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        chunks.append(chunk)
                    tunnel_resp = b"".join(chunks)
                    self.assertIn(b"ECHO:/tunnel:api.sub.example", tunnel_resp)
                finally:
                    sock.close()
                self.assertEqual(connected_ips[-1], ("93.184.216.35", 443))
        finally:
            echo_srv.shutdown()
            echo_srv.server_close()


class TestContainerBackendIsolationFlags(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_internal_network_and_run_mount_for_allowlist_and_egress_only(self) -> None:
        self.assertFalse(needs_internal_network("offline", False))
        self.assertFalse(needs_internal_network("offline", True))
        self.assertTrue(needs_internal_network("allowlist", False))
        self.assertTrue(needs_internal_network("egress_only", False))
        self.assertTrue(needs_internal_network("open", False))
        self.assertTrue(needs_internal_network("open", True))
        self.assertTrue(needs_internal_network("logged", True))

        calls: list[list[str]] = []

        def fake_runner(argv: list[str], **_kwargs: Any) -> _FakeCompleted:
            calls.append(list(argv))
            if argv[:2] == ["docker", "info"]:
                return _FakeCompleted(0, "ok\n")
            if argv[:2] == ["docker", "create"]:
                return _FakeCompleted(0, "cid_allow\n")
            return _FakeCompleted(0, "")

        be = ContainerBackend(self.home, runtime="docker", runner=fake_runner)  # type: ignore[arg-type]

        for mode in ("allowlist", "egress_only"):
            calls.clear()
            spec = BoxSpec(
                box_id=f"iso-{mode}",
                agent_id="ag1",
                network_mode=mode,
                allow_lan=False,
                allowlist_domains=["example.com"] if mode == "allowlist" else [],
                home_dir=str(self.home),
            )
            created = be.create(spec)
            net_name = ContainerBackend.internal_network_name(spec.box_id)
            self.assertEqual(created["internal_network"], net_name)

            # Verify --internal network was created before container create.
            net_create_cmds = [c for c in calls if c[:3] == ["docker", "network", "create"]]
            self.assertEqual(len(net_create_cmds), 1)
            self.assertIn("--internal", net_create_cmds[0])
            self.assertIn(net_name, net_create_cmds[0])

            create_cmd = [c for c in calls if c[:2] == ["docker", "create"]][0]
            self.assertIn("--network", create_cmd)
            self.assertEqual(create_cmd[create_cmd.index("--network") + 1], net_name)
            expected_run_mount = f"{(self.home / 'boxes' / spec.box_id / 'run').resolve()}:/run/aios:ro"
            self.assertIn(expected_run_mount, create_cmd)
            self.assertIn("AIOS_GATEWAY_SOCK=/run/aios/gateway.sock", create_cmd)
            self.assertIn("AIOS_GATEWAY_TOKEN_FILE=/run/aios/gateway.token", create_cmd)
            self.assertIn("AIOS_EGRESS_SOCK=/run/aios/egress.sock", create_cmd)
            self.assertIn("HTTP_PROXY=http://127.0.0.1:3128", create_cmd)
            self.assertIn("HTTPS_PROXY=http://127.0.0.1:3128", create_cmd)
            self.assertIn("proxy-bridge", " ".join(create_cmd))

            # meta.json has 0600 permissions.
            meta_path = self.home / "boxes" / spec.box_id / "meta.json"
            self.assertEqual(stat.S_IMODE(meta_path.stat().st_mode), 0o600)

            # Remove cleans up internal network.
            be.remove(spec.box_id)
            net_rm_cmds = [c for c in calls if c[:3] == ["docker", "network", "rm"]]
            self.assertTrue(any(net_name in c for c in net_rm_cmds))

    def test_audit_hardening_reserved_labels_and_root_uid_fallback(self) -> None:
        def fake_runner(argv: list[str], **_kwargs: Any) -> _FakeCompleted:
            return _FakeCompleted(0, "ok\n")

        be = ContainerBackend(self.home, runtime="docker", runner=fake_runner)  # type: ignore[arg-type]

        # Caller cannot spoof aios.* labels.
        bad_spec = BoxSpec(
            box_id="bad-lbl",
            network_mode="offline",
            labels={"aios.managed": "false"},
            home_dir=str(self.home),
        )
        with self.assertRaises(UsageError):
            be.build_create_args(bad_spec, binary="docker")

        # When host uid == 0, still drops to --user 1000:1000 with bounded tmpfs.
        spec = BoxSpec(box_id="root-check", network_mode="offline", home_dir=str(self.home))
        with mock.patch("os.getuid", return_value=0), mock.patch("os.getgid", return_value=0):
            argv = be.build_create_args(spec, binary="docker")
        self.assertIn("--user", argv)
        self.assertEqual(argv[argv.index("--user") + 1], "1000:1000")
        tmpfs_val = argv[argv.index("--tmpfs") + 1]
        self.assertIn("size=128m", tmpfs_val)
        self.assertIn("uid=1000,gid=1000", tmpfs_val)


class TestAgentShimAndManagerLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.home = Path(self._tmp.name) / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.ctx = build_kernel(AIOSConfig(home_dir=self.home))
        self.local_be = LocalFallbackBackend(self.home)
        self.mgr = BoxManager(
            config=self.ctx.config,
            store=self.ctx.store,
            policy=self.ctx.policy,
            bus=self.ctx.bus,
            backends={"local": self.local_be},
            default_backend="local",
            gateway_ctx=self.ctx,
        )

    def tearDown(self) -> None:
        self.mgr.shutdown()
        self.ctx.store.close()
        self._tmp.cleanup()

    def test_manager_starts_and_stops_gateway_and_egress_proxy_and_shim_works(self) -> None:
        box = self.mgr.create_box(
            box_id="shim-box",
            agent_id="root",
            network_mode="allowlist",
            allow_lan=False,
            allowlist_domains=["example.com"],
            start=True,
        )
        self.assertEqual(box["status"], "running")

        run_dir = self.home / "boxes" / "shim-box" / "run"
        gw_sock = run_dir / "gateway.sock"
        tok_file = run_dir / "gateway.token"
        egress_sock = run_dir / "egress.sock"

        self.assertTrue(gw_sock.exists())
        self.assertTrue(tok_file.exists())
        self.assertTrue(egress_sock.exists())
        self.assertEqual(stat.S_IMODE(tok_file.stat().st_mode), 0o600)
        token_text = tok_file.read_text(encoding="utf-8").strip()
        self.assertTrue(token_text.startswith("aios_box_"))

        # 1. aios-agent status over real Unix socket
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = agent_shim.main(
                ["--socket", str(gw_sock), "--token-file", str(tok_file), "status", "--json"]
            )
        self.assertEqual(rc, 0)
        status_data = json.loads(buf.getvalue())
        self.assertTrue(status_data["ok"])
        self.assertEqual(status_data["box_id"], "shim-box")
        self.assertEqual(status_data["agent_id"], "root")
        self.assertTrue(status_data["token_configured"])

        # 2. aios-agent brain put + brain query over real Unix socket
        buf_put = io.StringIO()
        with redirect_stdout(buf_put):
            rc_put = agent_shim.main(
                [
                    "--socket",
                    str(gw_sock),
                    "--token-file",
                    str(tok_file),
                    "brain",
                    "put",
                    "--title",
                    "P1 Isolation Note",
                    "--body",
                    "Verified unix socket gateway end to end.",
                    "--tags",
                    "p1,isolation",
                ]
            )
        self.assertEqual(rc_put, 0, buf_put.getvalue())
        put_data = json.loads(buf_put.getvalue())
        self.assertTrue(put_data["ok"])

        buf_q = io.StringIO()
        with redirect_stdout(buf_q):
            rc_q = agent_shim.main(
                [
                    "--socket",
                    str(gw_sock),
                    "--token-file",
                    str(tok_file),
                    "brain",
                    "query",
                    "unix socket gateway",
                ]
            )
        self.assertEqual(rc_q, 0, buf_q.getvalue())
        q_data = json.loads(buf_q.getvalue())
        self.assertTrue(q_data["ok"])
        self.assertIn("P1 Isolation Note", json.dumps(q_data))

        # 3. aios-agent rpc denied command fails with 403
        buf_deny = io.StringIO()
        with redirect_stdout(buf_deny):
            rc_deny = agent_shim.main(
                [
                    "--socket",
                    str(gw_sock),
                    "--token-file",
                    str(tok_file),
                    "rpc",
                    "wallet.export",
                ]
            )
        self.assertNotEqual(rc_deny, 0)
        self.assertIn("ERR_POLICY_DENIED", buf_deny.getvalue())

        # 4. proxy-bridge forwards TCP -> egress.sock and enforces policy (blocks 169.254.169.254)
        bridge_srv = agent_shim._ProxyBridgeServer(("127.0.0.1", 0), str(egress_sock), timeout=5.0)
        bridge_port = bridge_srv.server_address[1]
        bridge_thread = threading.Thread(target=bridge_srv.serve_forever, daemon=True)
        bridge_thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", bridge_port, timeout=5.0)
            conn.request("GET", "http://169.254.169.254/latest/meta-data/")
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            self.assertEqual(resp.status, 403, body)
        finally:
            bridge_srv.shutdown()
            bridge_srv.server_close()

        # 5. Stopping box stops & unlinks gateway.sock, gateway.token, egress.sock
        self.mgr.stop_box("shim-box")
        self.assertFalse(gw_sock.exists())
        self.assertFalse(tok_file.exists())
        self.assertFalse(egress_sock.exists())
        self.assertIsNone(self.mgr.get_box_gateway("shim-box"))
        self.assertIsNone(self.mgr.get_box_egress_proxy("shim-box"))

        # Offline box starts gateway.sock but NO egress.sock
        self.mgr.create_box(box_id="off-box", agent_id="root", network_mode="offline", start=True)
        off_run = self.home / "boxes" / "off-box" / "run"
        self.assertTrue((off_run / "gateway.sock").exists())
        self.assertFalse((off_run / "egress.sock").exists())
        self.mgr.destroy("off-box", force=True)
        self.assertFalse((off_run / "gateway.sock").exists())


class TestP1AuditRemediations(unittest.TestCase):
    """Regression tests for Phase P1 Isolation Security Audit findings 1-7 and 9."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self._tmp.name)
        self.home = self.tmp_path / "aios_home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.store = SQLiteStore(self.tmp_path / "audit.db")
        self.guard = BoxEgressGuard(self.store)

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    def test_finding1_all_networked_modes_use_internal_network_and_proxy(self) -> None:
        for mode in ("open", "logged", "allowlist", "egress_only"):
            for allow_lan in (False, True):
                self.assertTrue(
                    needs_internal_network(mode, allow_lan),
                    f"Expected internal network for mode={mode}, allow_lan={allow_lan}",
                )
        self.assertFalse(needs_internal_network("offline", False))
        self.assertFalse(needs_internal_network("offline", True))

        ctx = build_kernel(AIOSConfig(home_dir=self.home))
        mgr = BoxManager(
            config=ctx.config,
            store=ctx.store,
            policy=ctx.policy,
            bus=ctx.bus,
            backends={"local": LocalFallbackBackend(self.home)},
            default_backend="local",
            gateway_ctx=ctx,
        )
        try:
            mgr.create_box(
                box_id="open-lan",
                agent_id="root",
                network_mode="open",
                allow_lan=True,
                start=True,
            )
            self.assertIsNotNone(mgr.get_box_egress_proxy("open-lan"))
            self.assertTrue((self.home / "boxes" / "open-lan" / "run" / "egress.sock").exists())
            mgr.destroy("open-lan", force=True)
        finally:
            mgr.shutdown()
            ctx.store.close()

    def test_finding2_http_smuggling_and_bare_lf_and_connection_strip(self) -> None:
        echo_srv = _ThreadingTCPHTTPServer(("127.0.0.1", 0), _EchoHTTPHandler)
        echo_port = echo_srv.server_address[1]
        threading.Thread(target=echo_srv.serve_forever, daemon=True).start()
        sock_path = self.tmp_path / "egress_f2.sock"

        def fake_resolver(_host: str, _port: int) -> list[tuple[int, str]]:
            return [(socket.AF_INET, "93.184.216.34")]

        def test_connector(_fam: int, _ip: str, _port: int, timeout: float) -> socket.socket:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(("127.0.0.1", echo_port))
            return s

        policy = EgressPolicy(mode="allowlist", allow_lan=False, allowlist=["allowed.example"])
        try:
            with BoxEgressProxy(
                box_id="box-f2",
                agent_id="ag1",
                policy=policy,
                socket_path=sock_path,
                guard=self.guard,
                resolver=fake_resolver,
                connector=test_connector,
            ):
                bad_400_requests = [
                    # Bare LF in header
                    b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\nX-Smug: 1\r\n\r\n",
                    # Bare CR in header
                    b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\rX-Smug: 1\r\n\r\n",
                    # NUL byte in header
                    b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\x00\r\n\r\n",
                    # Invalid HTTP method token
                    b"G:ET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                    # Invalid HTTP version
                    b"GET http://allowed.example/ HTTP/2.0\r\nHost: allowed.example\r\n\r\n",
                    # Duplicate Content-Length
                    b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\nbody",
                    # Negative Content-Length
                    b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: -5\r\n\r\n",
                    # Invalid Content-Length
                    b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: abc\r\n\r\n",
                    # Simultaneous Content-Length + Transfer-Encoding
                    b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n",
                ]
                for raw_req in bad_400_requests:
                    with self.subTest(raw_req=raw_req):
                        resp = _send_raw_uds(sock_path, raw_req)
                        self.assertIn(b"400 Bad Request", resp, f"Expected 400 for {raw_req!r}, got {resp!r}")

                # Unsupported Transfer-Encoding cleanly rejected with 501
                te_resp = _send_raw_uds(
                    sock_path,
                    b"POST http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n",
                )
                self.assertIn(b"501 Not Implemented", te_resp)

                # Connection-nominated header is stripped before forwarding upstream
                conn_resp = _send_raw_uds(
                    sock_path,
                    (
                        b"GET http://allowed.example/hop HTTP/1.1\r\n"
                        b"Host: allowed.example\r\n"
                        b"Connection: X-Secret-Hop\r\n"
                        b"X-Secret-Hop: leaked\r\n\r\n"
                    ),
                )
                self.assertIn(b"200 OK", conn_resp)
                self.assertIn(b"ECHO:/hop:allowed.example:HOP=NONE", conn_resp)
        finally:
            echo_srv.shutdown()
            echo_srv.server_close()

    def test_finding3_absolute_uri_enforces_host_header(self) -> None:
        echo_srv = _ThreadingTCPHTTPServer(("127.0.0.1", 0), _EchoHTTPHandler)
        echo_port = echo_srv.server_address[1]
        threading.Thread(target=echo_srv.serve_forever, daemon=True).start()
        sock_path = self.tmp_path / "egress_f3.sock"

        def fake_resolver(_host: str, _port: int) -> list[tuple[int, str]]:
            return [(socket.AF_INET, "93.184.216.34")]

        def test_connector(_fam: int, _ip: str, _port: int, timeout: float) -> socket.socket:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(("127.0.0.1", echo_port))
            return s

        policy = EgressPolicy(mode="allowlist", allow_lan=False, allowlist=["allowed.example"])
        try:
            with BoxEgressProxy(
                box_id="box-f3",
                agent_id="ag1",
                policy=policy,
                socket_path=sock_path,
                guard=self.guard,
                resolver=fake_resolver,
                connector=test_connector,
            ):
                # Attacker supplies mismatched Host: evil.internal on an allowlisted absolute URI.
                resp = _send_raw_uds(
                    sock_path,
                    b"GET http://allowed.example/vhost HTTP/1.1\r\nHost: evil.internal\r\n\r\n",
                )
                self.assertIn(b"200 OK", resp)
                self.assertIn(b"ECHO:/vhost:allowed.example:", resp)
                self.assertNotIn(b"evil.internal", resp)
        finally:
            echo_srv.shutdown()
            echo_srv.server_close()

    def test_finding4_allowed_ports_enforcement(self) -> None:
        dns_calls: list[str] = []

        def fake_resolver(host: str, _port: int) -> list[tuple[int, str]]:
            dns_calls.append(host)
            return [(socket.AF_INET, "93.184.216.34")]

        def fail_connector(_fam: int, _ip: str, _port: int, _timeout: float) -> socket.socket:
            raise OSError("connector should not be called")

        policy = EgressPolicy(mode="open", allow_lan=False)
        self.assertEqual(policy.allowed_ports, frozenset({80, 443}))

        sock_path = self.tmp_path / "egress_f4.sock"
        with BoxEgressProxy(
            box_id="box-f4",
            agent_id="ag1",
            policy=policy,
            socket_path=sock_path,
            guard=self.guard,
            resolver=fake_resolver,
            connector=fail_connector,
        ):
            for req in (
                b"CONNECT example.com:22 HTTP/1.1\r\nHost: example.com:22\r\n\r\n",
                b"GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
            ):
                resp = _send_raw_uds(sock_path, req)
                self.assertIn(b"403 Forbidden", resp)
                self.assertIn(b"port_not_allowed", resp)
            # Disallowed ports must not leak DNS lookups.
            self.assertEqual(dns_calls, [])

        # Direct evaluate_egress port restriction
        ok_443, _ = self.guard.evaluate_egress(
            "box-f4", "ag1", "example.com", 443, ["93.184.216.34"], "open", False, [], allowed_ports={443}
        )
        self.assertTrue(ok_443)
        ok_80, reason_80 = self.guard.evaluate_egress(
            "box-f4", "ag1", "example.com", 80, ["93.184.216.34"], "open", False, [], allowed_ports={443}
        )
        self.assertFalse(ok_80)
        self.assertEqual(reason_80, "port_not_allowed")

    def test_finding5_lifecycle_lock_and_partial_start_rollback(self) -> None:
        ctx = build_kernel(AIOSConfig(home_dir=self.home))
        mgr = BoxManager(
            config=ctx.config,
            store=ctx.store,
            policy=ctx.policy,
            bus=ctx.bus,
            backends={"local": LocalFallbackBackend(self.home)},
            default_backend="local",
            gateway_ctx=ctx,
        )
        try:
            mgr.create_box(
                box_id="rb-box",
                agent_id="root",
                network_mode="allowlist",
                allowlist_domains=["example.com"],
                start=False,
            )
            # Simulate BoxEgressProxy.start raising AFTER BoxGatewayServer.start succeeded.
            with mock.patch("aios.box.egress_proxy.BoxEgressProxy.start", side_effect=RuntimeError("proxy boom")):
                with self.assertRaises(RuntimeError):
                    mgr.start_box("rb-box")

            # Gateway and token/socket files must have been rolled back cleanly.
            self.assertIsNone(mgr.get_box_gateway("rb-box"))
            self.assertIsNone(mgr.get_box_egress_proxy("rb-box"))
            run_dir = self.home / "boxes" / "rb-box" / "run"
            self.assertFalse((run_dir / "gateway.sock").exists())
            self.assertFalse((run_dir / "gateway.token").exists())
            self.assertFalse((run_dir / "egress.sock").exists())
        finally:
            mgr.shutdown()
            ctx.store.close()

    def test_finding6_multicast_reserved_unspecified_and_ipv6_unwrap(self) -> None:
        import ipaddress

        # Verify _unwrap_ip unwraps 64:ff9b:1::/48 and ::ffff:0:0:0/96
        unwrapped_nat64_local = _unwrap_ip(ipaddress.ip_address("64:ff9b:1::10.0.0.1"))
        self.assertIn(ipaddress.IPv4Address("10.0.0.1"), unwrapped_nat64_local)

        unwrapped_v4_trans = _unwrap_ip(ipaddress.ip_address("::ffff:0:127.0.0.1"))
        self.assertIn(ipaddress.IPv4Address("127.0.0.1"), unwrapped_v4_trans)

        always_blocked_ips = [
            ("224.0.0.1", "multicast_blocked"),
            ("ff02::1", "multicast_blocked"),
            ("240.0.0.1", "reserved_ip_blocked"),
            ("198.18.0.1", "reserved_ip_blocked"),
            ("192.0.0.1", "reserved_ip_blocked"),
            ("0.0.0.0", "loopback_blocked"),
            ("::", "loopback_blocked"),
            ("::ffff:0:127.0.0.1", "loopback_blocked"),
            ("64:ff9b:1::169.254.169.254", "cloud_metadata_blocked"),
            ("64:ff9b:1::10.0.0.1", "reserved_ip_blocked"),
        ]
        for ip_str, expected_reason in always_blocked_ips:
            with self.subTest(ip=ip_str):
                allowed, reason = self.guard.evaluate_egress(
                    "box-f6", "ag1", ip_str, 443, [ip_str], "open", True, []
                )
                self.assertFalse(allowed, f"Expected {ip_str} blocked even with open+allow_lan=True")
                self.assertEqual(reason, expected_reason)

    def test_finding7_env_ordering_reserved_prefix_internal_verify_and_nofollow(self) -> None:
        # 1. Reserved AIOS_* env key rejected
        be = ContainerBackend(self.home, runtime="docker", runner=lambda *_a, **_k: _FakeCompleted(0, "ok\n"))  # type: ignore[arg-type]
        bad_env_spec = BoxSpec(
            box_id="bad-env",
            network_mode="offline",
            env={"AIOS_GATEWAY_SOCK": "/tmp/evil.sock"},
            home_dir=str(self.home),
        )
        with self.assertRaises(UsageError):
            be.build_create_args(bad_env_spec, binary="docker")

        # 2. Caller spec.env emitted BEFORE AIOS-managed env vars
        spec = BoxSpec(
            box_id="env-order",
            network_mode="allowlist",
            allowlist_domains=["example.com"],
            env={"HTTP_PROXY": "http://attacker:9999", "APP_MODE": "dev"},
            home_dir=str(self.home),
        )
        argv = be.build_create_args(spec, binary="docker")
        idx_caller = argv.index("HTTP_PROXY=http://attacker:9999")
        idx_aios = argv.index("HTTP_PROXY=http://127.0.0.1:3128")
        self.assertLess(idx_caller, idx_aios, "Caller env must precede AIOS-managed env vars")

        # 3. Reused network name MUST be verified Internal: true
        def fake_non_internal_runner(argv_cmd: list[str], **_kw: Any) -> _FakeCompleted:
            if argv_cmd[:3] == ["docker", "network", "create"]:
                return _FakeCompleted(1, "", "network with name already exists")
            if argv_cmd[:3] == ["docker", "network", "inspect"]:
                return _FakeCompleted(0, "false\n", "")
            return _FakeCompleted(0, "ok\n", "")

        be_bad_net = ContainerBackend(self.home, runtime="docker", runner=fake_non_internal_runner)  # type: ignore[arg-type]
        with self.assertRaises(InternalError):
            be_bad_net._ensure_internal_network("reused-net", binary="docker")

        # 4. O_NOFOLLOW blocks symlink at meta.json and gateway.token
        if hasattr(os, "O_NOFOLLOW"):
            target_file = self.tmp_path / "host_target.txt"
            target_file.write_text("original", encoding="utf-8")

            box_dir = self.home / "boxes" / "sym-meta"
            box_dir.mkdir(parents=True, exist_ok=True)
            (box_dir / "meta.json").symlink_to(target_file)
            sym_spec = BoxSpec(box_id="sym-meta", network_mode="offline", home_dir=str(self.home))
            with self.assertRaises(OSError):
                be.create(sym_spec)
            self.assertEqual(target_file.read_text(encoding="utf-8"), "original")

            ctx = build_kernel(AIOSConfig(home_dir=self.home))
            mgr = BoxManager(
                config=ctx.config,
                store=ctx.store,
                policy=ctx.policy,
                bus=ctx.bus,
                backends={"local": LocalFallbackBackend(self.home)},
                default_backend="local",
                gateway_ctx=ctx,
            )
            try:
                tok_dir = self.home / "boxes" / "sym-tok" / "run"
                tok_dir.mkdir(parents=True, exist_ok=True)
                tok_link = tok_dir / "gateway.token"
                tok_link.symlink_to(target_file)
                with self.assertRaises(OSError):
                    mgr._write_gateway_token_file(tok_link, "aios_box_secret")
                self.assertEqual(target_file.read_text(encoding="utf-8"), "original")
            finally:
                mgr.shutdown()
                ctx.store.close()

    def test_finding9_connect_leftover_and_connection_cap(self) -> None:
        echo_srv = _ThreadingTCPHTTPServer(("127.0.0.1", 0), _EchoHTTPHandler)
        echo_port = echo_srv.server_address[1]
        threading.Thread(target=echo_srv.serve_forever, daemon=True).start()
        sock_path = self.tmp_path / "egress_f9.sock"

        def fake_resolver(_host: str, _port: int) -> list[tuple[int, str]]:
            return [(socket.AF_INET, "93.184.216.34")]

        def test_connector(_fam: int, _ip: str, _port: int, timeout: float) -> socket.socket:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect(("127.0.0.1", echo_port))
            return s

        policy = EgressPolicy(mode="allowlist", allow_lan=False, allowlist=["allowed.example"])
        try:
            with BoxEgressProxy(
                box_id="box-f9",
                agent_id="ag1",
                policy=policy,
                socket_path=sock_path,
                guard=self.guard,
                resolver=fake_resolver,
                connector=test_connector,
                max_connections=1,
            ) as proxy:
                # 1. Pipelined bytes immediately following CONNECT head are forwarded.
                pipelined = (
                    b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n"
                    b"GET /pipelined HTTP/1.1\r\nHost: allowed.example\r\nConnection: close\r\n\r\n"
                )
                resp = _send_raw_uds(sock_path, pipelined)
                self.assertIn(b"200 Connection Established", resp)
                self.assertIn(b"ECHO:/pipelined:allowed.example:", resp)

                # 2. When semaphore is exhausted, new connection receives 503.
                self.assertTrue(proxy._conn_semaphore.acquire(timeout=2.0))
                try:
                    busy_resp = _send_raw_uds(
                        sock_path,
                        b"GET http://allowed.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
                    )
                    self.assertIn(b"503 Service Unavailable", busy_resp)
                finally:
                    proxy._conn_semaphore.release()
        finally:
            echo_srv.shutdown()
            echo_srv.server_close()


@unittest.skipUnless(LIVE_ENABLED, "Set AIOS_LIVE=1 to run P1 live Docker isolation tests")
class TestP1LiveDockerIsolation(unittest.TestCase):
    """Real Docker box end-to-end isolation, gateway, proxy, and secret-scan test."""

    def test_live_docker_allowlist_gateway_proxy_and_secret_scan(self) -> None:
        if not _docker_image_available("aios-box:latest"):
            self.skipTest("Docker or aios-box:latest image not available")

        tmp = Path(tempfile.mkdtemp(prefix="aios_p1_live_"))
        box_id = f"p1live{int(time.time()) % 100000}"
        ctx = None
        mgr = None
        sentinels = {
            "OPENAI_API_KEY": "sk-proj-SENTINELHOSTOPENAI999999",
            "ANTHROPIC_API_KEY": "sk-ant-SENTINELHOSTANTHROPIC8888",
            "AIOS_DAEMON_TOKEN": "aios_master_SENTINELMASTER777777",
        }
        try:
            with mock.patch.dict(os.environ, sentinels):
                ctx = build_kernel(AIOSConfig(home_dir=tmp))
                docker_be = ContainerBackend(tmp, runtime="docker")
                mgr = BoxManager(
                    config=ctx.config,
                    store=ctx.store,
                    policy=ctx.policy,
                    bus=ctx.bus,
                    backends={"container": docker_be},
                    default_backend="container",
                    gateway_ctx=ctx,
                )

                mgr.create_box(
                    box_id=box_id,
                    agent_id="root",
                    backend="container",
                    image="aios-box:latest",
                    network_mode="allowlist",
                    allow_lan=False,
                    allowlist_domains=["example.com"],
                    start=True,
                )

                # Wait briefly for in-box proxy-bridge (PID 1) to bind 127.0.0.1:3128.
                ready = False
                for _ in range(25):
                    probe = mgr.exec_in_box(
                        box_id,
                        [
                            "python3",
                            "-c",
                            "import socket; s=socket.create_connection(('127.0.0.1', 3128), 0.5); s.close(); print('READY')",
                        ],
                        timeout_s=5.0,
                    )
                    if probe["exit_code"] == 0 and "READY" in probe["stdout"]:
                        ready = True
                        break
                    time.sleep(0.2)
                self.assertTrue(ready, "In-box aios-agent proxy-bridge did not start on 127.0.0.1:3128")

                # (a) Direct outbound & LAN/metadata IPs MUST FAIL (internal network has no external route).
                direct_out = mgr.exec_in_box(
                    box_id,
                    ["curl", "--noproxy", "*", "-sS", "--max-time", "3", "https://example.com"],
                    timeout_s=10.0,
                )
                self.assertNotEqual(
                    direct_out["exit_code"],
                    0,
                    f"Direct outbound bypassed --internal network! stdout={direct_out['stdout'][:200]}",
                )

                direct_meta = mgr.exec_in_box(
                    box_id,
                    ["curl", "--noproxy", "*", "-sS", "--max-time", "2", "http://169.254.169.254/"],
                    timeout_s=10.0,
                )
                self.assertNotEqual(direct_meta["exit_code"], 0, "Direct metadata IP succeeded!")

                proxy_meta = mgr.exec_in_box(
                    box_id,
                    [
                        "curl",
                        "-sS",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "5",
                        "http://169.254.169.254/",
                    ],
                    timeout_s=10.0,
                )
                self.assertEqual(proxy_meta["stdout"].strip(), "403", f"Expected 403 for metadata via proxy: {proxy_meta}")

                proxy_lan = mgr.exec_in_box(
                    box_id,
                    [
                        "curl",
                        "-sS",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "5",
                        "http://10.0.0.1/",
                    ],
                    timeout_s=10.0,
                )
                self.assertEqual(proxy_lan["stdout"].strip(), "403", f"Expected 403 for RFC1918 LAN via proxy: {proxy_lan}")

                # (b) aios-agent status + brain put/query succeed over /run/aios/gateway.sock.
                st_res = mgr.exec_in_box(box_id, ["aios-agent", "status", "--json"], timeout_s=10.0)
                self.assertEqual(st_res["exit_code"], 0, st_res["stderr"] or st_res["stdout"])
                st_json = json.loads(st_res["stdout"])
                self.assertTrue(st_json["ok"])
                self.assertEqual(st_json["box_id"], box_id)
                self.assertTrue(st_json["egress_socket_present"])
                self.assertTrue(st_json["token_configured"])

                bp_res = mgr.exec_in_box(
                    box_id,
                    [
                        "aios-agent",
                        "brain",
                        "put",
                        "--title",
                        "Live Box Note",
                        "--body",
                        "Hello from isolated Docker container",
                    ],
                    timeout_s=10.0,
                )
                self.assertEqual(bp_res["exit_code"], 0, bp_res["stderr"] or bp_res["stdout"])
                self.assertTrue(json.loads(bp_res["stdout"])["ok"])

                # (c) Allowlisted host succeeds via proxy; non-allowlisted host is blocked.
                ok_res = mgr.exec_in_box(
                    box_id,
                    [
                        "curl",
                        "-sS",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "10",
                        "https://example.com",
                    ],
                    timeout_s=15.0,
                )
                self.assertEqual(ok_res["exit_code"], 0, ok_res["stderr"])
                self.assertEqual(ok_res["stdout"].strip(), "200", f"Allowlisted example.com failed: {ok_res}")

                deny_res = mgr.exec_in_box(
                    box_id,
                    [
                        "curl",
                        "-sS",
                        "-o",
                        "/dev/null",
                        "-w",
                        "%{http_code}",
                        "--max-time",
                        "10",
                        "http://iana.org",
                    ],
                    timeout_s=15.0,
                )
                self.assertEqual(deny_res["stdout"].strip(), "403", f"Non-allowlisted iana.org was not blocked: {deny_res}")

                # (d) Live secret scan of env, /proc/1/environ, /work, /tmp, /run/aios.
                scan_script = (
                    "import os, pathlib\n"
                    "chunks = []\n"
                    "chunks.append('\\n'.join(f'{k}={v}' for k, v in sorted(os.environ.items())))\n"
                    "try:\n"
                    "    chunks.append(pathlib.Path('/proc/1/environ').read_bytes().replace(b'\\x00', b'\\n').decode('utf-8', 'replace'))\n"
                    "except Exception:\n"
                    "    pass\n"
                    "for root in ('/work', '/tmp', '/run/aios'):\n"
                    "    p = pathlib.Path(root)\n"
                    "    if not p.exists():\n"
                    "        continue\n"
                    "    for item in p.rglob('*'):\n"
                    "        if item.is_file() and item.stat().st_size < 1024 * 1024:\n"
                    "            try:\n"
                    "                chunks.append(item.read_text('utf-8', 'replace'))\n"
                    "            except Exception:\n"
                    "                pass\n"
                    "print('\\n---\\n'.join(chunks))\n"
                )
                scan_res = mgr.exec_in_box(box_id, ["python3", "-c", scan_script], timeout_s=15.0)
                self.assertEqual(scan_res["exit_code"], 0, scan_res["stderr"])
                leaks = scan_for_secrets(scan_res["stdout"], forbidden_values=list(sentinels.values()))
                self.assertEqual(leaks, [], f"Host secrets leaked into box! {leaks}")

                # Cleanly stop & destroy box and verify container + internal network are removed.
                mgr.remove_box(box_id, force=True)
                cname = ContainerBackend.container_name(box_id)
                net_name = ContainerBackend.internal_network_name(box_id)
                c_chk = subprocess.run(["docker", "inspect", cname], capture_output=True, check=False)
                n_chk = subprocess.run(["docker", "network", "inspect", net_name], capture_output=True, check=False)
                self.assertNotEqual(c_chk.returncode, 0, f"Container {cname} still exists after remove")
                self.assertNotEqual(n_chk.returncode, 0, f"Network {net_name} still exists after remove")
        finally:
            if mgr is not None:
                try:
                    mgr.shutdown()
                except Exception:
                    pass
            subprocess.run(
                ["docker", "rm", "-f", ContainerBackend.container_name(box_id)],
                capture_output=True,
                check=False,
            )
            subprocess.run(
                ["docker", "network", "rm", ContainerBackend.internal_network_name(box_id)],
                capture_output=True,
                check=False,
            )
            if ctx is not None:
                ctx.store.close()
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
