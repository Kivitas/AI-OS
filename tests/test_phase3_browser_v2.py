from __future__ import annotations

import asyncio
import hashlib
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
from typing import Any, Optional
import unittest
from urllib.parse import urlparse

from aios.browser.diff import diff_a11y_trees
from aios.browser.models import A11yNode
from aios.core.config import AIOSConfig
from aios.core.errors import BrowserError, ExitCode, PolicyDeniedError
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy


HTML_IFRAME_AND_SHADOW = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Iframe Shadow Test</title></head>
<body>
  <div id="host" style="margin: 10px;">
    <button id="slotted-btn" onclick="document.getElementById('slot-out').textContent='slotted-clicked'">Slotted Action</button>
  </div>
  <div id="slot-out">idle</div>
  <script>
    const host = document.getElementById("host");
    const sr = host.attachShadow({mode: "open"});
    sr.innerHTML = `<section aria-label="Shadow Panel"><slot></slot><button id="shadow-btn">Shadow Internal</button></section>`;
  </script>
  <iframe
    id="nested-frame"
    name="inner_frame"
    title="Inner Frame"
    style="position: absolute; left: 120px; top: 180px; width: 320px; height: 160px; border: 0;"
    src="/inner"
  ></iframe>
</body>
</html>
"""

HTML_INNER_IFRAME = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Inner Frame</title></head>
<body style="margin: 0; padding: 0;">
  <button id="iframe-btn" style="margin-left: 20px; margin-top: 15px;" onclick="document.getElementById('inner-status').textContent='clicked-inside'">Iframe Click Me</button>
  <span id="inner-status">waiting</span>
</body>
</html>
"""

HTML_COUNTER_AND_FEATURES = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Features Test</title></head>
<body>
  <main>
    <h1>Interactive Workbench</h1>
    <button id="inc-btn" onclick="var el=document.getElementById('cnt'); el.textContent = String(Number(el.textContent)+1); document.getElementById('status-msg').textContent='updated';">Increment</button>
    <p>Counter: <span id="cnt">0</span></p>
    <p id="status-msg" role="status">initial</p>
    <input id="chk" type="checkbox" aria-label="Agree Terms">
    <button id="alert-btn" onclick="alert('Hello AIOS!'); document.getElementById('alert-done').textContent='alerted';">Trigger Alert</button>
    <button id="prompt-btn" onclick="document.getElementById('prompt-out').textContent = prompt('Enter name:', 'anon') || 'cancelled';">Trigger Prompt</button>
    <span id="alert-done">no</span>
    <span id="prompt-out">none</span>
    <form>
      <label for="file-up">Upload File</label>
      <input id="file-up" type="file" onchange="document.getElementById('up-name').textContent = this.files[0] ? this.files[0].name : '';">
      <span id="up-name"></span>
    </form>
    <a id="dl-link" href="/download/sample.txt">Download Sample</a>
  </main>
</body>
</html>
"""

HTML_ARTICLE = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Tech Blog - Article</title></head>
<body>
  <header role="banner">
    <nav role="navigation">
      <a href="/home">Home</a>
      <a href="/about">About</a>
      <a href="/pricing">Pricing</a>
      <a href="/contact">Contact</a>
    </nav>
  </header>
  <div id="cookie-consent-banner" class="cookie-banner">
    Accept cookies to continue browsing our website. <a href="/privacy">Privacy</a>
  </div>
  <aside role="complementary">
    <h3>Related Posts</h3>
    <ul>
      <li><a href="/p1">Link One</a></li>
      <li><a href="/p2">Link Two</a></li>
    </ul>
  </aside>
  <main>
    <article>
      <h1>Understanding Accessibility Trees</h1>
      <p>Accessibility trees provide a structured, semantic representation of web pages for assistive technologies and autonomous agents.</p>
      <p>By assigning deterministic references and tracking incremental Merkle hashes across snapshots, agents can perceive UI changes with minimal token overhead.</p>
      <h2>Why It Matters</h2>
      <p>Stripping navigation chrome and advertisements isolates the core narrative content cleanly.</p>
    </article>
  </main>
  <footer>
    <p>Copyright 2026 AIOS Corp. All rights reserved.</p>
  </footer>
</body>
</html>
"""

HTML_NET_SECURITY = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>Network Security Test</title></head>
<body>
  <h1>Net Security</h1>
  <button id="fetch-blocked-btn" onclick="fetch('http://blocked.example.com/secret').then(() => { document.getElementById('blocked-out').textContent='OK'; }).catch(() => { document.getElementById('blocked-out').textContent='GUARD_DENIED'; })">Trigger External Fetch</button>
  <span id="blocked-out">pending</span>
  <script>
    window.__apiResult = fetch("/api/ok").then(r => r.json()).catch(e => ({error: e.message}));
    window.__ssrfRedirectResult = fetch("/redir-metadata")
      .then(r => ({ok: true, status: r.status}))
      .catch(e => ({blocked: true, error: e.message}));
    window.__ssrfDirectResult = fetch("http://169.254.169.254/latest/meta-data/")
      .then(r => ({ok: true, status: r.status}))
      .catch(e => ({blocked: true, error: e.message}));
  </script>
</body>
</html>
"""


class _V2TestHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/iframe-shadow":
            self._send_html(HTML_IFRAME_AND_SHADOW)
        elif path == "/inner":
            self._send_html(HTML_INNER_IFRAME)
        elif path == "/features":
            self._send_html(HTML_COUNTER_AND_FEATURES)
        elif path == "/article":
            self._send_html(HTML_ARTICLE)
        elif path == "/netsec":
            self._send_html(HTML_NET_SECURITY)
        elif path == "/api/ok":
            body = json.dumps({"ok": True, "service": "aios"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/redir-metadata":
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()
        elif path == "/download/sample.txt":
            payload = b"AIOS Phase 3 Download Payload\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="sample.txt"')
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        elif path == "/set-session":
            self.send_response(200)
            self.send_header("Set-Cookie", "aios_session=token_xyz_42; Path=/")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(b"<html><body><script>localStorage.setItem('persisted_key', 'persisted_val');</script><p>Session Set</p></body></html>")
        elif path == "/check-session":
            cookie_hdr = self.headers.get("Cookie", "")
            self._send_html(
                f"<html><body><div id='cookie'>{cookie_hdr}</div>"
                "<div id='ls'></div><script>document.getElementById('ls').textContent=localStorage.getItem('persisted_key')||'';</script></body></html>"
            )
        else:
            self.send_response(404)
            self.end_headers()
            self.wfile.write(b"Not Found")

    def _send_html(self, html: str) -> None:
        raw = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, format: str, *args: Any) -> None:
        pass


class _TestServer:
    def __init__(self) -> None:
        self._srv = ThreadingHTTPServer(("127.0.0.1", 0), _V2TestHandler)
        self.port = self._srv.server_port
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)

    def start(self) -> str:
        self._thread.start()
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()
        self._thread.join(timeout=2.0)


def _find_node(nodes: list[A11yNode], *, role: str, name_substr: str = "") -> Optional[A11yNode]:
    target = name_substr.lower()
    for n in nodes:
        if n.role == role and target in (n.name or "").lower():
            return n
        found = _find_node(n.children, role=role, name_substr=name_substr)
        if found is not None:
            return found
    return None


class TestPhase3BrowserV2(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "aios_home"
        self.workspace = Path(self.tmp.name) / "workspace"
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.config = AIOSConfig(home_dir=self.home)
        self.ctx = build_kernel(self.config, enable_browser=True)
        self.dispatcher = CommandDispatcher(self.ctx)
        self.server = _TestServer()
        self.base_url = self.server.start()

    async def asyncTearDown(self) -> None:
        if self.ctx.browser is not None:
            await self.ctx.browser.close()
        self.ctx.store.close()
        self.server.stop()
        self.tmp.cleanup()

    async def _call(
        self,
        command: str,
        args: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
    ) -> Any:
        res = await self.dispatcher.dispatch_async(
            command, args or {}, agent_id=agent_id, via="test"
        )
        if not res.ok:
            raise AssertionError(f"{command} failed: {res.error}")
        return res.data

    async def test_merkle_diff_unit(self) -> None:
        t1 = [
            A11yNode(ref="@e1", role="heading", name="Counter"),
            A11yNode(ref="@e2", role="button", name="Go", interactive=True),
            A11yNode(ref="@e3", role="checkbox", name="Accept", checked=False, interactive=True),
        ]
        t2 = [
            A11yNode(ref="@e1", role="heading", name="Counter"),
            A11yNode(ref="@e2", role="button", name="Go", interactive=True),
            A11yNode(ref="@e3", role="checkbox", name="Accept", checked=True, interactive=True),
            A11yNode(ref="@e4", role="status", name="Saved"),
        ]
        summary, text = diff_a11y_trees(t1, t2, snapshot_title="T", url="http://x", snapshot_id="s2")
        self.assertEqual(summary.added, 1)
        self.assertEqual(summary.modified, 1)
        self.assertEqual(summary.removed, 0)
        self.assertEqual(summary.unchanged, 2)
        self.assertIn("+ [@e4] status \"Saved\"", text)
        self.assertIn("~ [@e3] checkbox \"Accept\"", text)

    async def test_shadow_slot_nested_iframe_stitching_and_bbox_offset(self) -> None:
        await self._call("browser.open", {"url": f"{self.base_url}/iframe-shadow"})
        snap_data = await self._call("browser.a11y", {})
        snap = await self.ctx.browser.a11y()

        # Verify slotted button appears once inside shadow panel (not duplicated in light DOM)
        slotted_matches = []

        def _collect(nodes: list[A11yNode]) -> None:
            for n in nodes:
                if n.role == "button" and "Slotted Action" in n.name:
                    slotted_matches.append(n)
                _collect(n.children)

        _collect(snap.tree)
        self.assertEqual(len(slotted_matches), 1, f"Expected 1 slotted button, got {slotted_matches}")
        await self._call("browser.click", {"target": slotted_matches[0].ref})
        slot_out = await self._call("browser.eval", {"expression": "document.getElementById('slot-out').textContent"})
        self.assertEqual(slot_out["result"], "slotted-clicked")

        # Verify iframe node contains child button grafted inside its children with viewport-stitched bbox
        iframe_node = _find_node(snap.tree, role="iframe")
        self.assertIsNotNone(iframe_node)
        assert iframe_node is not None
        inner_btn = _find_node(iframe_node.children, role="button", name_substr="Iframe Click Me")
        self.assertIsNotNone(inner_btn, f"Expected inner button grafted under iframe children: {snap_data['tree_text']}")
        assert inner_btn is not None and inner_btn.bbox is not None and iframe_node.bbox is not None
        # Inner button has margin-left:20px, margin-top:15px inside iframe at (120, 180)
        self.assertGreaterEqual(inner_btn.bbox.x, iframe_node.bbox.x + 15)
        self.assertGreaterEqual(inner_btn.bbox.y, iframe_node.bbox.y + 10)

        # Click the button inside the iframe via @eN ref and verify DOM updated inside iframe
        await self._call("browser.click", {"target": inner_btn.ref})
        inner_status = await self._call(
            "browser.eval",
            {"expression": "document.getElementById('nested-frame').contentDocument.getElementById('inner-status').textContent"},
        )
        self.assertEqual(inner_status["result"], "clicked-inside")

    async def test_a11y_diff_and_som_annotated_screenshot(self) -> None:
        await self._call("browser.open", {"url": f"{self.base_url}/features"})
        first = await self._call("browser.a11y", {})
        refs = first["refs"]
        inc_ref = next(r for r, info in refs.items() if info["role"] == "button" and "Increment" in info["name"])
        chk_ref = next(r for r, info in refs.items() if info["role"] == "checkbox")

        await self._call("browser.click", {"target": inc_ref})
        await self._call("browser.check", {"target": chk_ref})

        diff_snap = await self._call("browser.a11y", {"diff": True})
        self.assertIsNotNone(diff_snap["diff_text"])
        self.assertIsNotNone(diff_snap["diff_summary"])
        self.assertGreaterEqual(diff_snap["diff_summary"]["modified"], 1)
        self.assertIn("[diff:", diff_snap["tree_text"])
        self.assertIn("checked: False -> True", diff_snap["diff_text"])

        # Set-of-Mark annotated screenshot + clean overlay teardown
        som_path = self.workspace / "annotated.png"
        shot_res = await self._call(
            "browser.screenshot",
            {"path": str(som_path), "annotate": True},
        )
        self.assertTrue(shot_res["annotate"])
        self.assertGreater(shot_res["annotated_refs"], 0)
        self.assertTrue(som_path.is_file())
        self.assertEqual(som_path.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

        overlay_present = await self._call(
            "browser.eval",
            {"expression": "Boolean(document.getElementById('__aios_som_overlay__'))"},
        )
        self.assertFalse(overlay_present["result"])

    async def test_network_route_guard_blocks_ssrf_and_deduplicates_logs(self) -> None:
        await self._call("browser.open", {"url": f"{self.base_url}/netsec"})
        api_res = await self._call("browser.eval", {"expression": "window.__apiResult"})
        self.assertEqual(api_res["result"], {"ok": True, "service": "aios"})

        redir_res = await self._call("browser.eval", {"expression": "window.__ssrfRedirectResult"})
        self.assertTrue(redir_res["result"].get("blocked"), f"Expected 302 metadata redirect blocked: {redir_res}")

        direct_res = await self._call("browser.eval", {"expression": "window.__ssrfDirectResult"})
        self.assertTrue(direct_res["result"].get("blocked"), f"Expected direct metadata fetch blocked: {direct_res}")

        net = await self._call("browser.network", {"limit": 50})
        entries = net["entries"]

        # /api/ok should appear exactly ONCE (deduplicated response+requestfinished)
        api_entries = [e for e in entries if e["url"].endswith("/api/ok")]
        self.assertEqual(len(api_entries), 1, f"Expected deduplicated single entry for /api/ok, got: {api_entries}")
        self.assertEqual(api_entries[0]["status"], 200)
        self.assertEqual(api_entries[0]["mime_type"], "application/json")

        # Blocked requests should be logged with status=0 and error='policy_denied'
        blocked_entries = [e for e in entries if e.get("blocked") is True]
        self.assertGreaterEqual(len(blocked_entries), 2, f"Expected blocked entries in {entries}")
        for b in blocked_entries:
            self.assertEqual(b["status"], 0)
            self.assertEqual(b["error"], "policy_denied")

        # Also verify agent-scoped denied_domains via context.route() on subresource fetch
        self.ctx.agents.register("net_restricted", "Net Restricted")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="net_restricted",
                allowed_domains=["127.0.0.1"],
                denied_domains=["169.254.169.254", "blocked.example.com"],
            )
        )
        # Switch active agent and trigger a fetch to denied domain via button click
        await self._call("browser.open", {"url": f"{self.base_url}/netsec"}, agent_id="net_restricted")
        await self._call("browser.click", {"target": "#fetch-blocked-btn"}, agent_id="net_restricted")
        await self._call("browser.wait", {"target": "text=GUARD_DENIED", "state": "visible"}, agent_id="net_restricted")
        blocked_text = await self._call(
            "browser.extract",
            {"mode": "text", "selector": "#blocked-out"},
            agent_id="net_restricted",
        )
        self.assertEqual(blocked_text["content"].strip(), "GUARD_DENIED")

    async def test_dialogs_uploads_downloads_session_persistence_and_article_extractor(self) -> None:
        # 1. Dialogs (alert auto-dismiss & configurable prompt accept)
        await self._call("browser.open", {"url": f"{self.base_url}/features"})
        await self._call("browser.click", {"target": "#alert-btn"})
        alert_done = await self._call("browser.eval", {"expression": "document.getElementById('alert-done').textContent"})
        self.assertEqual(alert_done["result"], "alerted")

        await self._call(
            "browser.dialog",
            {"action": "configure", "mode": "accept", "prompt_text": "NeonAgent"},
        )
        await self._call("browser.click", {"target": "#prompt-btn"})
        prompt_out = await self._call("browser.eval", {"expression": "document.getElementById('prompt-out').textContent"})
        self.assertEqual(prompt_out["result"], "NeonAgent")

        dlg_list = await self._call("browser.dialog", {"action": "list"})
        self.assertGreaterEqual(len(dlg_list["entries"]), 2)
        self.assertEqual(dlg_list["entries"][-1]["dialog_type"], "prompt")
        self.assertEqual(dlg_list["entries"][-1]["action"], "accept")

        # 2. Workspace-sandboxed file upload
        self.ctx.agents.register("fs_agent", "FS Agent")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="fs_agent",
                workspace_dir=str(self.workspace),
            )
        )
        up_file = self.workspace / "upload_test.txt"
        up_file.write_text("upload content", encoding="utf-8")
        outside_file = Path(self.tmp.name) / "outside_secret.txt"
        outside_file.write_text("secret", encoding="utf-8")

        denied_upload = await self.dispatcher.dispatch_async(
            "browser.upload",
            {"target": "#file-up", "paths": [str(outside_file)]},
            agent_id="fs_agent",
        )
        self.assertFalse(denied_upload.ok)
        self.assertEqual(denied_upload.exit_code, int(ExitCode.ERR_POLICY_DENIED))

        await self._call(
            "browser.upload",
            {"target": "#file-up", "paths": [str(up_file)]},
            agent_id="fs_agent",
        )
        up_name = await self._call(
            "browser.extract",
            {"mode": "text", "selector": "#up-name"},
            agent_id="fs_agent",
        )
        self.assertEqual(up_name["content"].strip(), "upload_test.txt")

        # 3. Download capture with SHA-256
        await self._call("browser.click", {"target": "#dl-link"})
        # Allow async download handler task to finish saving
        for _ in range(20):
            dls = await self._call("browser.downloads", {})
            if dls["entries"]:
                break
            await asyncio.sleep(0.05)
        self.assertGreaterEqual(len(dls["entries"]), 1)
        dl_entry = dls["entries"][-1]
        self.assertEqual(dl_entry["suggested_filename"], "sample.txt")
        expected_payload = b"AIOS Phase 3 Download Payload\n"
        self.assertEqual(dl_entry["size_bytes"], len(expected_payload))
        self.assertEqual(dl_entry["sha256"], hashlib.sha256(expected_payload).hexdigest())
        self.assertTrue(Path(dl_entry["saved_path"]).is_file())

        # 4. Session save & load (cookies + localStorage)
        await self._call("browser.session.new", {"session_id": "persist_test"})
        await self._call("browser.open", {"url": f"{self.base_url}/set-session", "session_id": "persist_test"})
        saved = await self._call("browser.session.save", {"session_id": "persist_test"})
        self.assertTrue(saved["saved"])
        self.assertTrue(Path(saved["path"]).is_file())

        await self._call("browser.session.close", {"session_id": "persist_test"})
        await self._call("browser.session.load", {"session_id": "persist_test"})
        await self._call("browser.open", {"url": f"{self.base_url}/check-session", "session_id": "persist_test"})
        cookie_text = await self._call(
            "browser.eval",
            {"expression": "document.getElementById('cookie').textContent", "session_id": "persist_test"},
        )
        ls_text = await self._call(
            "browser.eval",
            {"expression": "document.getElementById('ls').textContent", "session_id": "persist_test"},
        )
        self.assertIn("aios_session=token_xyz_42", cookie_text["result"])
        self.assertEqual(ls_text["result"], "persisted_val")

        # 5. Readability article extractor
        await self._call("browser.open", {"url": f"{self.base_url}/article"})
        art = await self._call("browser.extract", {"mode": "article"})
        content = art["content"]
        self.assertEqual(content["title"], "Understanding Accessibility Trees")
        self.assertGreater(content["word_count"], 20)
        self.assertIn("Understanding Accessibility Trees", content["markdown"])
        self.assertIn("deterministic references", content["markdown"])
        # Navigation, cookie banner, sidebar, and footer must be stripped
        self.assertNotIn("Pricing", content["markdown"])
        self.assertNotIn("Accept cookies", content["markdown"])
        self.assertNotIn("Related Posts", content["markdown"])
        self.assertNotIn("Copyright 2026", content["markdown"])


if __name__ == "__main__":
    unittest.main()
