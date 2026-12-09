# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Tier-2 security and functional tests for Box `/work` file browser daemon routes."""

from __future__ import annotations

import asyncio
import base64
import http.client
import io
import json
import os
import socket
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from typing import Any, Optional
from unittest import mock
from urllib.parse import urlencode

import uvicorn
from fastapi import FastAPI

from aios.core.config import AIOSConfig
from aios.daemon import routes_box_files
from aios.daemon.routes_box_files import register_box_file_routes
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy


class _TinyBoxFilesAppServer:
    """Ephemeral FastAPI + uvicorn server mounting only routes_box_files on a real KernelContext."""

    def __init__(self, config: AIOSConfig, token: str) -> None:
        self.config = config
        self.token = token
        self.ctx = build_kernel(config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

        self.app = FastAPI(title="AIOS Tier2 Box Files Test")
        self.app.state.config = config
        self.app.state.token = token
        self.app.state.ctx = self.ctx
        self.app.state.dispatcher = self.dispatcher
        self.app.state.ui_sessions = {}
        self.app.state.auth_tickets = {}

        @self.app.get("/v1/health")
        async def _health() -> dict[str, Any]:
            return {"status": "ok"}

        register_box_file_routes(self.app)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]

        uv_cfg = uvicorn.Config(
            self.app,
            host="127.0.0.1",
            port=self.port,
            log_level="error",
            access_log=False,
        )
        self._server = uvicorn.Server(uv_cfg)
        self._thread = threading.Thread(
            target=lambda: asyncio.run(self._server.serve()),
            daemon=True,
        )

    def __enter__(self) -> "_TinyBoxFilesAppServer":
        self._thread.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                st, _, _ = self.request("GET", "/v1/health")
                if st == 200:
                    return self
            except OSError:
                pass
            time.sleep(0.03)
        raise RuntimeError("Tiny box files test server did not start within timeout")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)
        self.ctx.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Optional[dict[str, Any]] = None,
        headers: Optional[dict[str, str]] = None,
        json_body: Any = None,
    ) -> tuple[int, dict[str, str], bytes]:
        full_path = f"{path}?{urlencode(params)}" if params else path
        req_headers = dict(headers or {})
        body_bytes: Optional[bytes] = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15.0)
        try:
            conn.request(method, full_path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()


class TestBoxFilesRoutes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_t2_box_files_")
        self.home = Path(self._tmp.name)
        self.cfg = AIOSConfig(home_dir=self.home)
        self.root_token = "root-box-files-token"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_auth_tenant_isolation_and_permissions(self) -> None:
        with _TinyBoxFilesAppServer(self.cfg, self.root_token) as srv:
            ctx = srv.ctx
            ctx.agents.register(agent_id="alice", name="Alice", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(agent_id="alice", capabilities=["box.read", "box.write", "box.exec"])
            )
            alice_rw_tok = ctx.auth.issue_token(
                "alice", scopes=["box.read", "box.write", "box.exec"]
            )["token"]
            alice_ro_tok = ctx.auth.issue_token("alice", scopes=["box.read"])["token"]

            ctx.agents.register(agent_id="bob", name="Bob", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(agent_id="bob", capabilities=["box.read", "box.write", "box.exec"])
            )
            bob_tok = ctx.auth.issue_token("bob", scopes=["box.read", "box.write", "box.exec"])["token"]

            ctx.agents.register(agent_id="paused_ag", name="Paused", role="worker")
            ctx.policy.set_policy(
                AgentPolicy(agent_id="paused_ag", capabilities=["box.read", "box.write", "box.exec"])
            )
            paused_tok = ctx.auth.issue_token(
                "paused_ag", scopes=["box.read", "box.write", "box.exec"]
            )["token"]
            ctx.agents.set_status("paused_ag", "paused")

            box = ctx.boxes.create_box(
                box_id="box_alice",
                agent_id="alice",
                backend="local",
                caller_agent="alice",
            )
            work = Path(box["meta"]["work_dir"])
            (work / "readme.txt").write_text("alice secret file\n", encoding="utf-8")

            # 1. Unauthenticated -> 401
            for method, path, body in (
                ("GET", "/v1/boxes/box_alice/files", None),
                ("GET", "/v1/boxes/box_alice/files/read?path=readme.txt", None),
                ("GET", "/v1/boxes/box_alice/files/download?path=readme.txt", None),
                ("POST", "/v1/boxes/box_alice/files/upload", {"path": "x.txt", "content_base64": ""}),
                ("DELETE", "/v1/boxes/box_alice/files?path=readme.txt", None),
            ):
                st, _, _ = srv.request(method, path, json_body=body)
                self.assertEqual(st, 401, f"Expected 401 for {method} {path}")

            # 2. Cross-agent (bob) -> 403 on all operations
            for method, path, body in (
                ("GET", "/v1/boxes/box_alice/files", None),
                ("GET", "/v1/boxes/box_alice/files/read?path=readme.txt", None),
                ("GET", "/v1/boxes/box_alice/files/download?path=readme.txt", None),
                ("POST", "/v1/boxes/box_alice/files/upload", {"path": "x.txt", "content_base64": ""}),
                ("DELETE", "/v1/boxes/box_alice/files?path=readme.txt", None),
            ):
                st, _, _ = srv.request(
                    method, path, headers={"X-AIOS-Token": bob_tok}, json_body=body
                )
                self.assertEqual(st, 403, f"Expected 403 for bob on {method} {path}")

            # 3. Suspended agent -> 403
            st_paused, _, _ = srv.request(
                "POST",
                "/v1/boxes/box_alice/files/upload",
                headers={"X-AIOS-Token": paused_tok},
                json_body={"path": "x.txt", "content_base64": ""},
            )
            self.assertEqual(st_paused, 403)

            # 4. Read-only token can list/read/download, cannot upload or delete
            st_ls, _, _ = srv.request(
                "GET", "/v1/boxes/box_alice/files", headers={"X-AIOS-Token": alice_ro_tok}
            )
            self.assertEqual(st_ls, 200)
            st_up_ro, _, _ = srv.request(
                "POST",
                "/v1/boxes/box_alice/files/upload",
                headers={"X-AIOS-Token": alice_ro_tok},
                json_body={"path": "new.txt", "content_base64": base64.b64encode(b"hi").decode()},
            )
            self.assertEqual(st_up_ro, 403)
            st_del_ro, _, _ = srv.request(
                "DELETE",
                "/v1/boxes/box_alice/files",
                params={"path": "readme.txt"},
                headers={"X-AIOS-Token": alice_ro_tok},
            )
            self.assertEqual(st_del_ro, 403)

            # 5. Missing box -> 404
            st_nf, _, _ = srv.request(
                "GET",
                "/v1/boxes/box_does_not_exist/files",
                headers={"X-AIOS-Token": alice_rw_tok},
            )
            self.assertEqual(st_nf, 404)

    def test_symlink_traversal_upload_download_preview_and_delete(self) -> None:
        with _TinyBoxFilesAppServer(self.cfg, self.root_token) as srv:
            ctx = srv.ctx
            box = ctx.boxes.create_box(
                box_id="box_sec",
                agent_id="root",
                backend="local",
                caller_agent="root",
            )
            work = Path(box["meta"]["work_dir"])

            # Populate files, subdirectories, binary, large file, and symlinks
            (work / "alpha.txt").write_text("hello world\n", encoding="utf-8")
            (work / "subdir").mkdir()
            (work / "subdir" / "nested.py").write_text("print('ok')\n", encoding="utf-8")
            (work / "bin.dat").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01\x02\xff")
            big_text = ("0123456789abcdef" * 17000)  # ~272 KiB > 256 KiB preview cap
            (work / "large.log").write_text(big_text, encoding="utf-8")

            # Symlinks attempting host escape & internal symlink
            os.symlink("/etc/passwd", work / "escape")
            os.symlink("/etc", work / "dir_escape")
            os.symlink(str(work / "alpha.txt"), work / "local_link")

            hdrs = {"X-AIOS-Token": self.root_token}

            # 1. Listing skips all symlinks & puts dirs first
            st, _, raw = srv.request("GET", "/v1/boxes/box_sec/files", headers=hdrs)
            self.assertEqual(st, 200)
            listing = json.loads(raw.decode("utf-8"))
            names = [e["name"] for e in listing["entries"]]
            self.assertEqual(names[0], "subdir")
            self.assertTrue(listing["entries"][0]["is_dir"])
            self.assertNotIn("escape", names)
            self.assertNotIn("dir_escape", names)
            self.assertNotIn("local_link", names)
            self.assertIn("alpha.txt", names)

            # 2. Symlink escape rejected with 403 on read, list, download, upload, delete
            for method, path, params, body in (
                ("GET", "/v1/boxes/box_sec/files", {"path": "dir_escape"}, None),
                ("GET", "/v1/boxes/box_sec/files/read", {"path": "escape"}, None),
                ("GET", "/v1/boxes/box_sec/files/read", {"path": "dir_escape/passwd"}, None),
                ("GET", "/v1/boxes/box_sec/files/read", {"path": "local_link"}, None),
                ("GET", "/v1/boxes/box_sec/files/download", {"path": "escape"}, None),
                (
                    "POST",
                    "/v1/boxes/box_sec/files/upload",
                    None,
                    {"path": "escape", "content_base64": base64.b64encode(b"x").decode()},
                ),
                (
                    "POST",
                    "/v1/boxes/box_sec/files/upload",
                    None,
                    {"path": "dir_escape/pwn", "content_base64": base64.b64encode(b"x").decode()},
                ),
                ("DELETE", "/v1/boxes/box_sec/files", {"path": "escape"}, None),
            ):
                st_sym, _, _ = srv.request(method, path, params=params, headers=hdrs, json_body=body)
                self.assertEqual(st_sym, 403, f"Expected 403 for symlink on {method} {path} {params}")

            # 3. Path traversal ('..', leading '/', '\', NUL) rejected with 400 or 403
            for bad_path in ("../aios.db", "subdir/../../etc/passwd", "/etc/passwd", "a\\b", "bad\x00name"):
                st_bad, _, _ = srv.request(
                    "GET", "/v1/boxes/box_sec/files/read", params={"path": bad_path}, headers=hdrs
                )
                self.assertIn(st_bad, (400, 403), f"Expected 400/403 for {bad_path!r}, got {st_bad}")

            # 4. Read preview: text, truncated > 256 KiB, and binary
            st, _, raw = srv.request(
                "GET", "/v1/boxes/box_sec/files/read", params={"path": "alpha.txt"}, headers=hdrs
            )
            self.assertEqual(st, 200)
            prev = json.loads(raw.decode("utf-8"))
            self.assertFalse(prev["is_binary"])
            self.assertFalse(prev["truncated"])
            self.assertEqual(prev["content"], "hello world\n")

            st, _, raw = srv.request(
                "GET", "/v1/boxes/box_sec/files/read", params={"path": "large.log"}, headers=hdrs
            )
            self.assertEqual(st, 200)
            prev_big = json.loads(raw.decode("utf-8"))
            self.assertFalse(prev_big["is_binary"])
            self.assertTrue(prev_big["truncated"])
            self.assertEqual(prev_big["size"], len(big_text))
            self.assertEqual(len(prev_big["content"].encode("utf-8")), 256 * 1024)

            st, _, raw = srv.request(
                "GET", "/v1/boxes/box_sec/files/read", params={"path": "bin.dat"}, headers=hdrs
            )
            self.assertEqual(st, 200)
            prev_bin = json.loads(raw.decode("utf-8"))
            self.assertTrue(prev_bin["is_binary"])
            self.assertEqual(prev_bin["content"], "")

            # 5. Download single file -> nosniff + attachment + exact bytes
            st, dl_hdrs, dl_bytes = srv.request(
                "GET",
                "/v1/boxes/box_sec/files/download",
                params={"path": "subdir/nested.py"},
                headers=hdrs,
            )
            self.assertEqual(st, 200)
            self.assertEqual(dl_bytes, b"print('ok')\n")
            self.assertEqual(dl_hdrs.get("x-content-type-options"), "nosniff")
            self.assertIn("attachment", dl_hdrs.get("content-disposition", ""))
            self.assertIn('filename="nested.py"', dl_hdrs.get("content-disposition", ""))

            # 6. Download directory archive -> valid zip, nosniff, attachment, symlinks skipped
            st, zip_hdrs, zip_bytes = srv.request(
                "GET",
                "/v1/boxes/box_sec/files/download",
                params={"path": "", "archive": "1"},
                headers=hdrs,
            )
            self.assertEqual(st, 200)
            self.assertEqual(zip_hdrs.get("x-content-type-options"), "nosniff")
            self.assertIn("attachment", zip_hdrs.get("content-disposition", ""))
            with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
                znames = zf.namelist()
                self.assertIn("alpha.txt", znames)
                self.assertIn("subdir/nested.py", znames)
                self.assertNotIn("escape", znames)
                self.assertNotIn("dir_escape", znames)
                self.assertNotIn("local_link", znames)
                for zn in znames:
                    self.assertFalse(zn.startswith("/"))
                    self.assertNotIn("..", zn.split("/"))

            # 7. Upload valid nested file + reject > 5 MiB + reject root/empty + reject overwrite dir
            payload_data = b"new file body\n"
            st, _, raw = srv.request(
                "POST",
                "/v1/boxes/box_sec/files/upload",
                headers=hdrs,
                json_body={
                    "path": "deep/dir/uploaded.txt",
                    "content_base64": base64.b64encode(payload_data).decode("ascii"),
                },
            )
            self.assertEqual(st, 200, raw)
            self.assertEqual((work / "deep" / "dir" / "uploaded.txt").read_bytes(), payload_data)

            oversize_bytes = b"Z" * (5 * 1024 * 1024 + 1)
            st_big_up, _, _ = srv.request(
                "POST",
                "/v1/boxes/box_sec/files/upload",
                headers=hdrs,
                json_body={
                    "path": "too_big.bin",
                    "content_base64": base64.b64encode(oversize_bytes).decode("ascii"),
                },
            )
            self.assertEqual(st_big_up, 413)

            for bad_up_path in ("", ".", "subdir"):
                st_bad_up, _, _ = srv.request(
                    "POST",
                    "/v1/boxes/box_sec/files/upload",
                    headers=hdrs,
                    json_body={"path": bad_up_path, "content_base64": ""},
                )
                self.assertEqual(st_bad_up, 400)

            # 8. Delete regular file works; deleting root or dir fails 400
            st_del, _, _ = srv.request(
                "DELETE",
                "/v1/boxes/box_sec/files",
                params={"path": "deep/dir/uploaded.txt"},
                headers=hdrs,
            )
            self.assertEqual(st_del, 200)
            self.assertFalse((work / "deep" / "dir" / "uploaded.txt").exists())

            for bad_del in ("", ".", "subdir"):
                st_bdel, _, _ = srv.request(
                    "DELETE",
                    "/v1/boxes/box_sec/files",
                    params={"path": bad_del},
                    headers=hdrs,
                )
                self.assertEqual(st_bdel, 400)

    def test_archive_bounds_and_listing_cap_and_filename_sanitization(self) -> None:
        self.assertEqual(
            routes_box_files._safe_download_filename('evil"\r\n;/path\\name.txt'),
            "evil__path_name.txt",
        )
        with tempfile.TemporaryDirectory(prefix="aios_t2_zipcap_") as td:
            d = Path(td)
            (d / "f1.txt").write_bytes(b"a" * 100)
            (d / "f2.txt").write_bytes(b"b" * 100)

            with mock.patch.object(routes_box_files, "_MAX_DOWNLOAD_BYTES", 150):
                with self.assertRaises(Exception) as exc_ctx:
                    routes_box_files._build_bounded_zip(d)
                self.assertEqual(getattr(exc_ctx.exception, "status_code", None), 413)

            with mock.patch.object(routes_box_files, "_MAX_ARCHIVE_FILES", 1):
                with self.assertRaises(Exception) as exc_ctx2:
                    routes_box_files._build_bounded_zip(d)
                self.assertEqual(getattr(exc_ctx2.exception, "status_code", None), 413)

            # Listing cap at 500 entries
            many_dir = d / "many"
            many_dir.mkdir()
            for i in range(505):
                (many_dir / f"file_{i:04d}.txt").write_bytes(b"x")
            _, entries = routes_box_files._list_directory_entries(d, many_dir)
            self.assertEqual(len(entries), 500)

    def test_workspace_dir_variants_and_dir_download_without_archive_param(self) -> None:
        with _TinyBoxFilesAppServer(self.cfg, self.root_token) as srv:
            ctx = srv.ctx
            box = ctx.boxes.create_box(
                box_id="box_ws_var",
                agent_id="root",
                backend="local",
                caller_agent="root",
            )
            work = Path(box["meta"]["work_dir"])
            (work / "docs").mkdir()
            (work / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")

            hdrs = {"X-AIOS-Token": self.root_token}

            # Directory download with default archive=0 still streams a bounded zip
            st, dl_hdrs, dl_bytes = srv.request(
                "GET",
                "/v1/boxes/box_ws_var/files/download",
                params={"path": "docs"},
                headers=hdrs,
            )
            self.assertEqual(st, 200)
            self.assertEqual(dl_hdrs.get("x-content-type-options"), "nosniff")
            self.assertIn("attachment", dl_hdrs.get("content-disposition", ""))
            with zipfile.ZipFile(io.BytesIO(dl_bytes), "r") as zf:
                self.assertEqual(zf.namelist(), ["guide.md"])

            # Box metadata with explicit meta.workspace_dir works
            with ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE boxes SET meta_json = ? WHERE box_id = ?",
                    (json.dumps({"workspace_dir": str(work)}), "box_ws_var"),
                )
            st_ws, _, raw_ws = srv.request(
                "GET", "/v1/boxes/box_ws_var/files", headers=hdrs
            )
            self.assertEqual(st_ws, 200)
            self.assertEqual(json.loads(raw_ws.decode("utf-8"))["entries"][0]["name"], "docs")

            # Missing workspace_dir / work_dir -> 400 or 404
            with ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE boxes SET meta_json = ? WHERE box_id = ?",
                    ("{}", "box_ws_var"),
                )
            st_missing, _, _ = srv.request(
                "GET", "/v1/boxes/box_ws_var/files", headers=hdrs
            )
            self.assertIn(st_missing, (400, 404))


if __name__ == "__main__":
    unittest.main()
