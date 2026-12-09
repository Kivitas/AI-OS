# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Tier-3 full Playwright E2E tests for Wave 3 UI/UX consolidation, themes, PTY, Files, and Brain."""

from __future__ import annotations

import http.client
import json
import socket
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

import uvicorn
from playwright.sync_api import sync_playwright

from aios.brain.context_assembler import BrainContextAssembler
from aios.core.config import AIOSConfig
from aios.daemon.server import create_app


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockOpenAIHTTPServer:
    """Real loopback OpenAI-compatible HTTP + SSE server for deterministic chat E2E."""

    def __init__(self, reply_markdown: str) -> None:
        self.reply_markdown = reply_markdown
        self.requests: list[dict[str, Any]] = []
        self._lock = threading.Lock()

        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.rstrip("/").endswith("/models"):
                    body = json.dumps(
                        {
                            "object": "list",
                            "data": [
                                {"id": "gpt-4o", "object": "model", "owned_by": "mock-openai"},
                            ],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length > 0 else b"{}"
                req_json = json.loads(raw.decode("utf-8"))
                with parent._lock:
                    parent.requests.append(req_json)

                if req_json.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()

                    text = parent.reply_markdown
                    midpoint = max(1, len(text) // 2)
                    chunks = [text[:midpoint], text[midpoint:]]
                    for idx, part in enumerate(chunks):
                        evt: dict[str, Any] = {
                            "id": "chatcmpl-tier3-e2e",
                            "object": "chat.completion.chunk",
                            "model": "gpt-4o",
                            "choices": [
                                {
                                    "index": 0,
                                    "delta": {"content": part},
                                    "finish_reason": None,
                                }
                            ],
                        }
                        if idx == len(chunks) - 1:
                            evt["choices"][0]["finish_reason"] = "stop"
                            evt["usage"] = {
                                "prompt_tokens": 12,
                                "completion_tokens": 18,
                                "total_tokens": 30,
                            }
                        line = f"data: {json.dumps(evt)}\n\n".encode("utf-8")
                        self.wfile.write(line)
                        self.wfile.flush()
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    return

                body = json.dumps(
                    {
                        "id": "chatcmpl-tier3-e2e",
                        "object": "chat.completion",
                        "model": "gpt-4o",
                        "choices": [
                            {
                                "index": 0,
                                "message": {"role": "assistant", "content": parent.reply_markdown},
                                "finish_reason": "stop",
                            }
                        ],
                        "usage": {"prompt_tokens": 12, "completion_tokens": 18, "total_tokens": 30},
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.host, self.port = self._server.server_address
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}/v1"

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=3.0)


class TestTier3UIUXE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp = tempfile.TemporaryDirectory(prefix="aios_t3_e2e_")
        cls.home_dir = Path(cls._tmp.name) / "aios_home"
        cls.home_dir.mkdir(parents=True, exist_ok=True)
        cls.token = "tier3-e2e-root-token"

        cls.mock_openai = _MockOpenAIHTTPServer(
            reply_markdown=(
                "# Greeting Snippet\n\n"
                "Run this Python snippet:\n\n"
                "```python\n"
                "print('AIOS_CODE_BLOCK_OK')\n"
                "```\n\n"
                "Reference: [[Alpha Architecture]]"
            )
        )
        cls.mock_openai.start()

        cls.app = create_app(
            AIOSConfig(home_dir=cls.home_dir),
            token=cls.token,
            enable_browser=False,
        )

        # Retry port selection cleanly in case a parallel worker claims an ephemeral port
        last_err: Optional[Exception] = None
        for _ in range(5):
            cls.port = _find_free_port()
            uv_config = uvicorn.Config(
                cls.app,
                host="127.0.0.1",
                port=cls.port,
                log_level="error",
                access_log=False,
                ws="wsproto",
            )
            cls.server = uvicorn.Server(uv_config)
            cls.thread = threading.Thread(target=cls.server.run, daemon=True)
            cls.thread.start()

            deadline = time.monotonic() + 10.0
            started = False
            while time.monotonic() < deadline:
                if not cls.thread.is_alive():
                    break
                try:
                    st, _, _ = cls._http_request_cls("GET", "/v1/health")
                    if st == 200:
                        started = True
                        break
                except OSError:
                    time.sleep(0.05)
            if started:
                break
            cls.server.should_exit = True
            cls.thread.join(timeout=2.0)
            last_err = RuntimeError(f"Failed binding port {cls.port}")
        else:
            cls.mock_openai.stop()
            cls._tmp.cleanup()
            raise RuntimeError(f"Uvicorn server failed to start for Tier 3 E2E: {last_err}")

        # Seed provider + model + Brain note + Librarian extracted fact for full E2E checks
        ctx = cls.app.state.ctx
        ctx.providers.add_provider(
            "openai",
            kind="openai_compat",
            base_url=cls.mock_openai.base_url,
            api_key="sk-tier3-mock",
        )
        ctx.providers.sync_models("openai")
        ctx.router.set_profile("root", default_model="openai:gpt-4o")

        ctx.brain.write_note(
            title="Alpha Architecture",
            body="Core control-plane graph architecture note.",
            space="global",
            kind="note",
            tags=["architecture"],
            agent_id="root",
        )

        assembler = BrainContextAssembler(ctx.brain)
        assembler.capture_turn(
            agent_id="root",
            run_id="run_tier3_lib",
            role="user",
            content="recovery_code: DELTA-7788-OK",
            space="shared",
        )
        lib_res = ctx.librarian.run_pass()
        if lib_res["notes_created"] < 1:
            raise RuntimeError(f"Expected librarian pass to create >= 1 note, got {lib_res}")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.should_exit = True
        cls.thread.join(timeout=8.0)
        try:
            cls.app.state.ctx.close()
        except Exception:
            pass
        try:
            cls.mock_openai.stop()
        except Exception:
            pass
        cls._tmp.cleanup()

    @classmethod
    def _http_request_cls(
        cls,
        method: str,
        path: str,
        token: Optional[str] = None,
        body: Optional[dict[str, Any]] = None,
    ) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=15.0)
        try:
            headers: dict[str, str] = {}
            raw_body: Optional[bytes] = None
            if token:
                headers["X-AIOS-Token"] = token
            if body is not None:
                headers["Content-Type"] = "application/json"
                raw_body = json.dumps(body).encode("utf-8")
            conn.request(method, path, body=raw_body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
        finally:
            conn.close()

    def _http_request(
        self,
        method: str,
        path: str,
        token: Optional[str] = None,
        body: Optional[dict[str, Any]] = None,
    ) -> tuple[int, dict[str, str], str]:
        return self._http_request_cls(method, path, token=token, body=body)

    def _mint_auth_url(self) -> str:
        st, _, raw = self._http_request("POST", "/v1/auth/ticket", token=self.token, body={})
        self.assertEqual(st, 200, raw)
        code = json.loads(raw)["code"]
        return f"http://127.0.0.1:{self.port}/v1/auth/exchange?code={code}"

    def _nav_workspace(self, page: Any, workspace: str, subview: Optional[str] = None) -> None:
        mobile_btn = page.locator("#mobile-nav-btn")
        if mobile_btn.is_visible():
            nav_rail = page.locator("#nav-rail")
            classes = (nav_rail.get_attribute("class") or "").split()
            if "open" not in classes:
                mobile_btn.click()
        ws_item = page.locator(f'#nav-rail .nav-item[data-workspace="{workspace}"]')
        ws_item.wait_for(state="visible", timeout=10000)
        ws_item.click()
        if subview:
            subtab = page.locator(f'#workspace-subtabs [data-view="{subview}"]')
            subtab.wait_for(state="visible", timeout=10000)
            if subtab.get_attribute("aria-selected") != "true":
                subtab.click()
            page.wait_for_function(
                f"""() => {{
                    const root = document.querySelector('#view-root');
                    const tab = document.querySelector('#workspace-subtabs [data-view="{subview}"]');
                    return root && tab && tab.getAttribute('aria-selected') === 'true'
                        && !root.innerText.includes('Loading {subview} view');
                }}""",
                timeout=10000,
            )

    def _assert_no_horizontal_overflow(self, page: Any, label: str) -> None:
        metrics = page.evaluate(
            """() => ({
                scrollWidth: document.documentElement.scrollWidth,
                clientWidth: document.documentElement.clientWidth,
                innerWidth: window.innerWidth,
            })"""
        )
        self.assertLessEqual(
            metrics["scrollWidth"],
            metrics["clientWidth"],
            f"Horizontal overflow at {label}: {metrics}",
        )
        self.assertLessEqual(
            metrics["scrollWidth"],
            metrics["innerWidth"],
            f"Horizontal overflow vs innerWidth at {label}: {metrics}",
        )

    def test_tier3_full_ui_ux_workflows(self) -> None:
        auth_url = self._mint_auth_url()
        console_errors: list[str] = []
        page_errors: list[str] = []
        http_errors: list[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1440, "height": 900},
                accept_downloads=True,
            )
            page = context.new_page()
            page.on(
                "console",
                lambda msg: console_errors.append(f"[console.{msg.type}] {msg.text}")
                if msg.type == "error"
                else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))
            page.on(
                "response",
                lambda resp: http_errors.append(f"{resp.status} {resp.url}")
                if resp.status >= 400
                else None,
            )

            try:
                # 1) Authenticate -> 6-workspace consolidation & sub-tab switching & V5.0.0
                page.goto(auth_url, wait_until="networkidle", timeout=20000)
                page.wait_for_function("() => window.location.pathname === '/ui'", timeout=10000)

                nav_items = page.locator("#nav-rail .nav-item")
                nav_items.first.wait_for(state="visible", timeout=10000)
                self.assertEqual(nav_items.count(), 6)
                workspaces = [
                    nav_items.nth(i).get_attribute("data-workspace")
                    for i in range(nav_items.count())
                ]
                self.assertEqual(
                    workspaces,
                    ["chat", "brain", "boxes", "agents", "governance", "system"],
                )
                self.assertEqual(page.locator("#aios-version").inner_text().strip(), "V5.0.0")

                # Verify sub-tab switching across workspaces
                self._nav_workspace(page, "system", "costs")
                page.locator("#costs-kpis").wait_for(state="visible", timeout=10000)
                self.assertEqual(
                    page.locator('#workspace-subtabs [data-view="costs"]').get_attribute("aria-selected"),
                    "true",
                )
                self.assertIn(
                    "active",
                    (page.locator('#nav-rail .nav-item[data-workspace="system"]').get_attribute("class") or "").split(),
                )

                self._nav_workspace(page, "system", "overview")
                page.locator("h2", has_text="Mission Control Overview").wait_for(state="visible", timeout=10000)

                self._nav_workspace(page, "chat", "tasks")
                page.locator("#view-root").wait_for(state="visible", timeout=10000)
                self._nav_workspace(page, "chat", "home")
                page.locator("#home-composer-input").wait_for(state="visible", timeout=10000)

                # 2) Persistent Chat Thread on #home + Markdown code block + Save to Brain
                composer = page.locator("#home-composer-input")
                composer.fill("Provide a Python greeting snippet")
                composer.press("Enter")

                copy_btn = page.locator(".chat-turn-assistant .code-block [data-copy-code]").first
                copy_btn.wait_for(state="visible", timeout=15000)
                copy_btn.click()

                page.locator("#home-threads-panel .home-thread-item").first.wait_for(
                    state="visible", timeout=10000
                )
                thread_count_before = page.locator("#home-threads-panel .home-thread-item").count()
                self.assertGreaterEqual(thread_count_before, 1)

                # Navigate to #brain and back to #home; thread persists
                self._nav_workspace(page, "brain", "brain")
                page.locator("#brain-graph-canvas").wait_for(state="visible", timeout=15000)

                self._nav_workspace(page, "chat", "home")
                page.locator(".chat-turn-assistant .code-block [data-copy-code]").first.wait_for(
                    state="visible", timeout=15000
                )
                self.assertIn(
                    "AIOS_CODE_BLOCK_OK",
                    page.locator(".chat-turn-assistant .code-block-pre").first.inner_text(),
                )

                # Click "Save to Brain" -> creates a real note in Brain
                save_brain_btn = page.locator(".chat-save-brain-btn").first
                save_brain_btn.wait_for(state="visible", timeout=10000)
                save_brain_btn.click()
                page.wait_for_function(
                    """() => {
                        const btn = document.querySelector('.chat-save-brain-btn');
                        return btn && btn.disabled && btn.textContent.includes('Saved to Brain');
                    }""",
                    timeout=10000,
                )

                ctx = self.app.state.ctx
                recent_notes = ctx.brain.recent(limit=20, agent_id="root")
                self.assertTrue(
                    any("chat-saved" in (n.get("tags") or []) for n in recent_notes),
                    f"Expected chat-saved note in Brain, got {recent_notes}",
                )

                # 3) Box Workbench #box: create/start local box -> live PTY + ANSI + XSS + Files tab
                self._nav_workspace(page, "boxes", "box")
                new_box_btn = page.locator("#box-new-btn")
                new_box_btn.wait_for(state="visible", timeout=10000)
                new_box_btn.click()

                page.locator("#nb-name").fill("tier3-local-box")
                page.select_option("#nb-backend", "local")
                page.locator("#nb-submit").click()

                page.locator("#box-pty-status", has_text="PTY: connected (local)").wait_for(
                    state="visible", timeout=15000
                )

                # Send colored ANSI output + XSS payload via live WebSocket PTY (POSIX octal escapes for dash)
                term_input = page.locator("#box-term-input")
                term_input.fill(
                    "printf '\\033[32mANSI_OK\\033[0m \\074script\\076window.__xss=1\\074/script\\076\\n'"
                )
                term_input.press("Enter")

                page.locator("#box-pty-stream .ansi-fg-green", has_text="ANSI_OK").first.wait_for(
                    state="visible", timeout=15000
                )
                page.wait_for_function(
                    """() => {
                        const s = document.querySelector('#box-pty-stream');
                        return s && s.textContent.includes('<script>window.__xss=1</script>');
                    }""",
                    timeout=15000,
                )
                self.assertEqual(page.locator("#box-pty-stream script").count(), 0)
                self.assertTrue(page.evaluate("() => window.__xss === undefined"))
                fg_color = page.locator("#box-pty-stream .ansi-fg-green", has_text="ANSI_OK").first.evaluate(
                    "el => getComputedStyle(el).color"
                )
                self.assertNotEqual(fg_color, "rgb(230, 237, 243)")

                # Switch to Files tab -> upload, list, preview, download
                page.locator('[data-box-tab="files"]').click()
                page.locator("#box-files-upload-btn").wait_for(state="visible", timeout=10000)
                file_bytes = b"AIOS Tier3 Box File Content\nLine 2\n"
                page.locator("#box-files-upload-input").set_input_files(
                    [
                        {
                            "name": "tier3_note.txt",
                            "mimeType": "text/plain",
                            "buffer": file_bytes,
                        }
                    ]
                )

                file_row_btn = page.locator('[data-file-preview="tier3_note.txt"]').first
                file_row_btn.wait_for(state="visible", timeout=15000)
                file_row_btn.click()

                page.locator("#box-files-preview", has_text="AIOS Tier3 Box File Content").wait_for(
                    state="visible", timeout=10000
                )

                with page.expect_download(timeout=10000) as dl_info:
                    page.locator('[data-file-download="tier3_note.txt"]').first.click()
                download = dl_info.value
                self.assertEqual(download.suggested_filename, "tier3_note.txt")
                dl_path = download.path()
                self.assertIsNotNone(dl_path)
                self.assertEqual(Path(str(dl_path)).read_bytes(), file_bytes)

                # 4) Brain #brain: [[ wikilink autocomplete, Split live preview (no focus steal), Librarian & Undo
                self._nav_workspace(page, "brain", "brain")
                page.locator("#brain-new-note-btn").wait_for(state="visible", timeout=10000)
                page.locator("#brain-new-note-btn").click()

                page.locator('[data-editor-mode="split"]').click()
                note_body = page.locator("#brain-note-body")
                md_preview = page.locator("#brain-md-preview")
                note_body.wait_for(state="visible", timeout=10000)
                md_preview.wait_for(state="visible", timeout=10000)

                note_body.click()
                note_body.press_sequentially("Link to [[")

                wiki_pop = page.locator("#brain-wikilink-popover")
                wiki_pop.wait_for(state="visible", timeout=10000)
                wiki_pop.locator(".wikilink-popover-item").first.wait_for(state="visible", timeout=10000)

                # Dismiss popover and continue typing in Split mode; textarea must retain focus
                note_body.press("Escape")
                note_body.press_sequentially("Alpha Architecture]]\n\n## Split Heading\n\n**LiveSplitBody**")
                active_id = page.evaluate("() => document.activeElement ? document.activeElement.id : ''")
                self.assertEqual(active_id, "brain-note-body")
                md_preview.locator("h2.md-h2", has_text="Split Heading").wait_for(
                    state="visible", timeout=10000
                )
                self.assertIn("LiveSplitBody", md_preview.inner_text())

                # Librarian Activity panel lists real extracted note and supports lossless Undo
                lib_item = page.locator(".librarian-activity-item", has_text="recovery_code").first
                lib_item.wait_for(state="visible", timeout=10000)
                undo_btn = lib_item.locator("[data-lib-undo]")
                undo_btn.click()

                page.locator(".brain-librarian-panel .badge", has_text="1 undone").wait_for(
                    state="visible", timeout=10000
                )
                self.assertTrue(ctx.brain.verify_event_chain()["valid"])

                # 5) Responsive & Theme check across 1440x900 (dark/light), 768x1024, 390x844 across all 16 views
                views_to_check = [
                    ("chat", "home"),
                    ("chat", "missions"),
                    ("chat", "tasks"),
                    ("brain", "brain"),
                    ("brain", "memory"),
                    ("boxes", "box"),
                    ("boxes", "browser"),
                    ("agents", "agents"),
                    ("agents", "harnesses"),
                    ("governance", "approvals"),
                    ("governance", "wallet"),
                    ("system", "settings"),
                    ("system", "providers"),
                    ("system", "costs"),
                    ("system", "traces"),
                    ("system", "overview"),
                ]

                for theme in ("light", "dark"):
                    current_theme = page.evaluate("() => document.documentElement.getAttribute('data-theme')")
                    if current_theme != theme:
                        page.locator("#theme-toggle-btn").click()
                        page.wait_for_function(
                            f"() => document.documentElement.getAttribute('data-theme') === '{theme}'",
                            timeout=5000,
                        )

                    for vw, vh in ((1440, 900), (768, 1024), (390, 844)):
                        page.set_viewport_size({"width": vw, "height": vh})
                        for ws, subview in views_to_check:
                            self._nav_workspace(page, ws, subview)
                            page.wait_for_timeout(80)
                            self._assert_no_horizontal_overflow(page, f"{theme} {vw}x{vh} {ws}/{subview}")

            finally:
                context.close()
                browser.close()

        self.assertEqual(console_errors, [], f"Console errors detected: {console_errors}")
        self.assertEqual(page_errors, [], f"Uncaught page errors detected: {page_errors}")
        self.assertEqual(http_errors, [], f"HTTP >= 400 errors detected: {http_errors}")

    def test_local_pty_workspace_confinement_and_work_dir(self) -> None:
        from tests.test_p3_ui_ux import _SimpleWSClient

        ctx = self.app.state.ctx
        orig_boxes = ctx.boxes
        work_a = self.home_dir / "custom_box_work_a"
        work_a.mkdir(parents=True, exist_ok=True)
        work_b = self.home_dir / "custom_box_work_b"
        work_b.mkdir(parents=True, exist_ok=True)
        sym_work = self.home_dir / "symlink_box_work"
        sym_work.symlink_to(work_a)

        fake_specs: dict[str, dict[str, Any]] = {
            "box-local-workdir": {
                "box_id": "box-local-workdir",
                "status": "running",
                "isolation_level": "local",
                "backend": "local",
                "meta": {"work_dir": str(work_a)},
            },
            "box-top-workdir": {
                "box_id": "box-top-workdir",
                "status": "running",
                "isolation_level": "local",
                "work_dir": str(work_b),
                "meta": {},
            },
            "box-missing-dir": {
                "box_id": "box-missing-dir",
                "status": "running",
                "isolation_level": "local",
                "meta": {},
            },
            "box-home-dir": {
                "box_id": "box-home-dir",
                "status": "running",
                "isolation_level": "local",
                "meta": {"workspace_dir": str(self.home_dir)},
            },
            "box-symlink-dir": {
                "box_id": "box-symlink-dir",
                "status": "running",
                "isolation_level": "local",
                "meta": {"work_dir": str(sym_work)},
            },
        }

        class _FakeBoxes:
            def inspect_box(self, box_id: str, caller_agent: str = "root") -> dict[str, Any]:
                return fake_specs[box_id]

        ctx.boxes = _FakeBoxes()  # type: ignore[assignment]
        try:
            # 1) meta.work_dir and top-level work_dir succeed and set cwd to work_dir
            for bid, expected_dir in (("box-local-workdir", work_a), ("box-top-workdir", work_b)):
                ws = _SimpleWSClient(
                    "127.0.0.1",
                    self.port,
                    f"/v1/boxes/{bid}/pty",
                    headers={"Authorization": f"Bearer {self.token}"},
                )
                try:
                    self.assertTrue(ws.accepted, f"{bid} WS rejected: {ws.rejected_status}/{ws.close_code}")
                    ready = ws.recv_json(timeout_s=5.0)
                    self.assertIsNotNone(ready)
                    assert ready is not None
                    self.assertEqual(ready["type"], "ready")
                    self.assertEqual(ready["mode"], "local")
                    ws.send_text(json.dumps({"type": "input", "data": "pwd\n"}))
                    collected = ""
                    for _ in range(20):
                        msg = ws.recv_json(timeout_s=3.0)
                        if msg is None:
                            break
                        if msg.get("type") == "output":
                            collected += msg.get("data", "")
                            if str(expected_dir.resolve()) in collected:
                                break
                    self.assertIn(str(expected_dir.resolve()), collected)
                    ws.send_text(json.dumps({"type": "input", "data": "exit\n"}))
                finally:
                    ws.close()

            # 2) Missing, home_dir, and symlinked workspace dirs fail closed (4409), never falling back to home_dir
            for bad_id in ("box-missing-dir", "box-home-dir", "box-symlink-dir"):
                ws_bad = _SimpleWSClient(
                    "127.0.0.1",
                    self.port,
                    f"/v1/boxes/{bad_id}/pty",
                    headers={"Authorization": f"Bearer {self.token}"},
                )
                try:
                    self.assertFalse(ws_bad.accepted, f"{bad_id} must be rejected")
                    self.assertTrue(
                        ws_bad.rejected_status in (403, 409) or ws_bad.close_code == 4409,
                        f"Expected 4409 for {bad_id}, got status={ws_bad.rejected_status} close={ws_bad.close_code}",
                    )
                finally:
                    ws_bad.close()
        finally:
            ctx.boxes = orig_boxes


if __name__ == "__main__":
    unittest.main()
