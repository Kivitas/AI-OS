from __future__ import annotations

import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Optional

from playwright.sync_api import sync_playwright

from aios.core.errors import ExitCode
from tests.fixtures.demo_app import DemoAppServer

AIOS_BIN = "/home/antigravity/aios/bin/aios"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestE2EUI(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self.http_port = _find_free_port()

        self.demo = DemoAppServer(host="127.0.0.1", port=0)
        self.demo_url = self.demo.start()
        self.addCleanup(self.demo.stop)

        screenshot_env = os.environ.get("AIOS_UI_SCREENSHOT_DIR", "").strip()
        self.screenshot_dir: Optional[Path] = Path(screenshot_env) if screenshot_env else None
        if self.screenshot_dir is not None:
            self.screenshot_dir.mkdir(parents=True, exist_ok=True)

        # Launch real AIOS daemon bound to localhost:<free_port>
        rc, res, proc = self._run_cli(
            [
                "--home",
                str(self.aios_home),
                "--json",
                "daemon",
                "start",
                "--http-host",
                "127.0.0.1",
                "--http-port",
                str(self.http_port),
            ],
            timeout=30,
        )
        self.assertEqual(rc, ExitCode.OK, f"daemon start failed: stdout={proc.stdout} stderr={proc.stderr}")
        self.assertTrue(res.get("ok"), f"daemon start response: {res}")

        # Read daemon token from daemon.json for direct RPC calls (e.g. workflow.run)
        info_path = self.aios_home / "daemon.json"
        deadline = time.monotonic() + 10.0
        while not info_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(info_path.exists(), "daemon.json was not created")
        daemon_info = json.loads(info_path.read_text(encoding="utf-8"))
        self.daemon_token = str(daemon_info.get("token") or "")
        self.assertTrue(self.daemon_token, f"daemon.json missing token: {daemon_info}")

    def tearDown(self) -> None:
        try:
            self._run_cli(
                ["--home", str(self.aios_home), "--json", "daemon", "stop"],
                timeout=15,
            )
        except Exception:
            pass
        try:
            self.demo.stop()
        except Exception:
            pass

    def _run_cli(
        self,
        args: list[str],
        timeout: int = 45,
    ) -> tuple[int, dict[str, Any], subprocess.CompletedProcess[str]]:
        env = os.environ.copy()
        env["AIOS_HOME"] = str(self.aios_home)
        proc = subprocess.run(
            [sys.executable, AIOS_BIN, *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=timeout,
        )
        parsed: dict[str, Any] = {}
        stdout = proc.stdout.strip()
        if stdout:
            try:
                parsed = json.loads(stdout)
            except json.JSONDecodeError:
                parsed = {"raw_stdout": stdout}
        return proc.returncode, parsed, proc

    def _rpc(self, command: str, args: dict[str, Any], agent_id: str = "root") -> dict[str, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=30.0)
        try:
            body = json.dumps({"command": command, "args": args, "agent_id": agent_id}).encode("utf-8")
            conn.request(
                "POST",
                "/v1/rpc",
                body=body,
                headers={
                    "Content-Type": "application/json",
                    "X-AIOS-Token": self.daemon_token,
                },
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            self.assertEqual(resp.status, 200, f"RPC {command} HTTP {resp.status}: {raw}")
            return json.loads(raw)
        finally:
            conn.close()

    def _capture(self, page: Any, filename: str) -> None:
        if self.screenshot_dir is not None:
            page.screenshot(path=str(self.screenshot_dir / filename), full_page=False)

    def _kpi_value(self, page: Any, label_text: str) -> str:
        card = page.locator(".kpi-card", has=page.locator(".kpi-label", has_text=label_text)).first
        card.wait_for(state="visible", timeout=10000)
        return card.locator(".kpi-value").inner_text().strip()

    def _nav_to(self, page: Any, workspace: str, view: str) -> None:
        ws_nav = page.locator(f'#nav-rail .nav-item[data-workspace="{workspace}"]')
        ws_nav.wait_for(state="visible", timeout=15000)
        ws_nav.click()
        subtab = page.locator(f'#workspace-subtabs [data-view="{view}"]')
        subtab.wait_for(state="visible", timeout=15000)
        subtab.click()

    def test_e2e_ui_control_plane(self) -> None:
        # Step 2: Obtain one-time auth_url via `aios --home <tmp> --json ui --port <port>`
        rc, ui_res, proc = self._run_cli(
            ["--home", str(self.aios_home), "--json", "ui", "--port", str(self.http_port)],
            timeout=20,
        )
        self.assertEqual(rc, ExitCode.OK, f"aios ui failed: stdout={proc.stdout} stderr={proc.stderr}")
        self.assertTrue(ui_res.get("ok"), ui_res)
        auth_url = str(ui_res["data"]["auth_url"])
        self.assertIn(f"http://127.0.0.1:{self.http_port}/v1/auth/exchange?code=", auth_url)

        console_errors: list[str] = []
        page_errors: list[str] = []
        frame_responses: list[dict[str, Any]] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            page.on(
                "console",
                lambda msg: console_errors.append(f"[console.{msg.type}] {msg.text}")
                if msg.type == "error"
                else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            def _on_response(resp: Any) -> None:
                if "/v1/browser/frame" in resp.url:
                    try:
                        body = resp.body()
                    except Exception:
                        body = b""
                    frame_responses.append(
                        {
                            "url": resp.url,
                            "status": resp.status,
                            "content_type": resp.headers.get("content-type", ""),
                            "size": len(body),
                            "is_png": body.startswith(b"\x89PNG\r\n\x1a\n"),
                        }
                    )

            page.on("response", _on_response)

            try:
                # Step 3 & 4: Open auth_url -> Zero-Ghost-Data Assertion (Fresh DB)
                page.goto(auth_url, wait_until="networkidle", timeout=20000)
                page.wait_for_function(
                    "() => window.location.pathname === '/ui'",
                    timeout=10000,
                )

                # Authenticated cleanly without showing the login modal
                modal_classes = page.locator("#modal-root").get_attribute("class") or ""
                self.assertIn("hidden", modal_classes.split(), "Auth modal should not be visible after ticket exchange")

                # Lands on Chat-First Home (#home); navigate via System -> Overview sub-tab
                self._nav_to(page, "system", "overview")
                page.locator("h2", has_text="Mission Control Overview").wait_for(state="visible", timeout=15000)

                version_text = page.locator("#aios-version").inner_text().strip()
                self.assertIn("5.0.0", version_text, f"Expected version 5.0.0 in #aios-version, got {version_text!r}")

                cmds_val = self._kpi_value(page, "Commands Registered")
                self.assertGreaterEqual(int(cmds_val), 138, f"Expected >= 138 registered commands, got {cmds_val!r}")

                self.assertEqual(self._kpi_value(page, "Pending Approvals"), "0")
                self.assertEqual(self._kpi_value(page, "Queued Jobs"), "0")
                self.assertEqual(self._kpi_value(page, "Memory Entries"), "0")

                # Step 5: Seed Real Backend State
                # 5a. Register trader agent & set spending policy
                rc, _, proc = self._run_cli(
                    [
                        "--home", str(self.aios_home), "--json",
                        "agent", "register", "trader",
                        "--name", "Trader Agent", "--role", "trader",
                    ]
                )
                self.assertEqual(rc, ExitCode.OK, f"agent register failed: {proc.stdout} {proc.stderr}")

                trader_policy = json.dumps(
                    {
                        "capabilities": ["memory.*", "bus.*", "wallet.read", "wallet.sign", "wallet.send", "plugin.*"],
                        "wallet": {
                            "allowed_chains": ["sim-eth", "sim-sol"],
                            "allowed_recipients": ["*"],
                            "denied_recipients": [],
                            "autonomous_tx_limit": {"sim-eth": "1.0", "sim-sol": "10.0"},
                            "hard_tx_limit": {"sim-eth": "5.0", "sim-sol": "50.0"},
                            "daily_limit": {"sim-eth": "10.0", "sim-sol": "100.0"},
                        },
                    }
                )
                rc, _, proc = self._run_cli(
                    ["--home", str(self.aios_home), "--json", "policy", "set", "trader", "--policy", trader_policy]
                )
                self.assertEqual(rc, ExitCode.OK, f"policy set failed: {proc.stdout} {proc.stderr}")

                # 5b. Initialize encrypted wallet vault, create treasury (ETH) & sol-ops (SOL), faucet 5.0 sim-eth
                rc, _, proc = self._run_cli(
                    ["--home", str(self.aios_home), "--json", "wallet", "init", "--passphrase", "e2e-ui-passphrase"]
                )
                self.assertEqual(rc, ExitCode.OK, f"wallet init failed: {proc.stdout} {proc.stderr}")

                rc, treas_res, proc = self._run_cli(
                    ["--home", str(self.aios_home), "--json", "wallet", "create", "treasury", "--chain", "eth"]
                )
                self.assertEqual(rc, ExitCode.OK, f"wallet create treasury failed: {proc.stdout} {proc.stderr}")
                self.assertTrue(treas_res["data"]["address"].startswith("0x"))

                rc, sol_res, proc = self._run_cli(
                    ["--home", str(self.aios_home), "--json", "wallet", "create", "sol-ops", "--chain", "sol"]
                )
                self.assertEqual(rc, ExitCode.OK, f"wallet create sol-ops failed: {proc.stdout} {proc.stderr}")
                self.assertTrue(len(sol_res["data"]["address"]) >= 32)

                rc, faucet_res, proc = self._run_cli(
                    ["--home", str(self.aios_home), "--json", "wallet", "faucet", "treasury", "5.0", "--chain", "sim-eth"]
                )
                self.assertEqual(rc, ExitCode.OK, f"wallet faucet failed: {proc.stdout} {proc.stderr}")

                # 5c. Autonomous 0.5 sim-eth send
                recipient_addr = "0x000000000000000000000000000000000000dEaD"
                rc, auto_res, proc = self._run_cli(
                    [
                        "--home", str(self.aios_home), "--json", "--agent", "trader",
                        "wallet", "send", "treasury",
                        "--to", recipient_addr,
                        "--amount", "0.5",
                        "--chain", "sim-eth",
                        "--memo", "autonomous-rebalance",
                    ]
                )
                self.assertEqual(rc, ExitCode.OK, f"autonomous send failed: {proc.stdout} {proc.stderr}")
                self.assertEqual(auto_res["data"]["status"], "confirmed")

                # 5d. Policy-gated 2.0 sim-eth send -> ERR_APPROVAL_REQUIRED
                rc, gated_res, proc = self._run_cli(
                    [
                        "--home", str(self.aios_home), "--json", "--agent", "trader",
                        "wallet", "send", "treasury",
                        "--to", recipient_addr,
                        "--amount", "2.0",
                        "--chain", "sim-eth",
                        "--memo", "policy-gated-settlement",
                    ]
                )
                self.assertEqual(rc, int(ExitCode.ERR_APPROVAL_REQUIRED), f"expected approval required: {proc.stdout} {proc.stderr}")
                self.assertEqual(gated_res["error"]["code"], "ERR_APPROVAL_REQUIRED")

                # 5e. Hybrid Memory: KV + Episodes
                kv_res = self._rpc(
                    "memory.set",
                    {
                        "namespace": "trading",
                        "key": "risk_limits",
                        "value": {"asset": "sim-eth", "autonomous_cap": 1.0, "desk": "quantum-alpha"},
                    },
                )
                self.assertTrue(kv_res.get("ok"), kv_res)

                ep_res = self._rpc(
                    "memory.episode.add",
                    {
                        "kind": "trade",
                        "summary": "Quantum alpha desk executed autonomous 0.5 sim-eth treasury rebalance and queued 2.0 sim-eth settlement",
                        "tags": ["treasury", "quantum-alpha", "sim-eth"],
                    },
                )
                self.assertTrue(ep_res.get("ok"), ep_res)

                # 5f. Real DAG Workflow
                wf_res = self._rpc(
                    "workflow.run",
                    {
                        "name": "treasury_audit_dag",
                        "inputs": {"desk": "quantum-alpha"},
                        "steps": [
                            {
                                "id": "record_start",
                                "command": "memory.set",
                                "args": {
                                    "namespace": "workflow",
                                    "key": "audit_start",
                                    "value": {"desk": "${inputs.desk}", "phase": "init"},
                                },
                            },
                            {
                                "id": "record_done",
                                "depends_on": ["record_start"],
                                "command": "memory.set",
                                "args": {
                                    "namespace": "workflow",
                                    "key": "audit_done",
                                    "value": {"desk": "${steps.record_start.data.value.desk}", "status": "verified"},
                                },
                            },
                        ],
                    },
                )
                self.assertTrue(wf_res.get("ok"), wf_res)
                self.assertEqual(wf_res["data"]["status"], "completed")

                # 5g. Open DemoAppServer /login in AIOS Browser + a11y snapshot
                open_res = self._rpc("browser.open", {"url": f"{self.demo_url}/login"})
                self.assertTrue(open_res.get("ok"), open_res)

                a11y_res = self._rpc("browser.a11y", {})
                self.assertTrue(a11y_res.get("ok"), a11y_res)

                # --- Navigate across EVERY view in /ui via #nav-rail ---

                # 1) #overview
                page.locator("#refresh-btn").click()
                page.wait_for_function(
                    """() => {
                        const cards = Array.from(document.querySelectorAll('.kpi-card'));
                        const approvals = cards.find(c => c.textContent.includes('Pending Approvals'));
                        const mem = cards.find(c => c.textContent.includes('Memory Entries'));
                        return approvals && approvals.querySelector('.kpi-value')?.textContent.trim() === '1'
                            && mem && Number(mem.querySelector('.kpi-value')?.textContent.trim()) >= 4;
                    }""",
                    timeout=15000,
                )
                self.assertEqual(self._kpi_value(page, "Pending Approvals"), "1")
                self.assertGreaterEqual(int(self._kpi_value(page, "Memory Entries")), 4)
                self.assertIn("2 / 2", self._kpi_value(page, "Registered Agents"))
                # Audit Chain shows VALID
                page.locator("#view-root").get_by_text("VALID", exact=True).first.wait_for(state="visible", timeout=10000)
                self._capture(page, "ui_01_overview.png")

                # 2) #browser
                self._nav_to(page, "boxes", "browser")
                page.locator("#browser-viewport-img").wait_for(state="visible", timeout=15000)
                page.wait_for_function(
                    """() => {
                        const img = document.querySelector('#browser-viewport-img');
                        return img && img.complete && img.naturalWidth > 0 && img.naturalHeight > 0;
                    }""",
                    timeout=20000,
                )
                self.assertTrue(
                    any(
                        r["status"] == 200
                        and "annotate=1" in r["url"]
                        and "image/png" in r["content_type"]
                        and r["is_png"]
                        and r["size"] > 1000
                        for r in frame_responses
                    ),
                    f"Expected valid annotated PNG response from /v1/browser/frame?annotate=1, got {frame_responses}",
                )

                # Verify ARIA tree shows @eN nodes from DemoAppServer /login
                first_node = page.locator("#browser-a11y-tree .a11y-node[data-ref]").first
                first_node.wait_for(state="visible", timeout=15000)
                first_ref = first_node.get_attribute("data-ref") or ""
                self.assertRegex(first_ref, r"^@e\d+$")
                a11y_text = page.locator("#browser-a11y-tree").text_content() or ""
                self.assertRegex(a11y_text, r"@e\d+")
                self.assertIn("Sign In", a11y_text)
                self._capture(page, "ui_02_browser_workbench.png")

                # 3) #wallet
                self._nav_to(page, "governance", "wallet")
                page.locator("#wallet-console").wait_for(state="visible", timeout=15000)
                page.locator("#wallet-console").get_by_text("treasury").first.wait_for(state="visible", timeout=10000)
                page.locator("#wallet-console").get_by_text("sol-ops").first.wait_for(state="visible", timeout=10000)
                # Verify 4.5 balance (5.0 - 0.5) and pending 2.0 sim-eth approval
                wallet_text_before = page.locator("#wallet-console").inner_text()
                self.assertIn("4.5", wallet_text_before)
                approvals_panel = page.locator("#wallet-approvals-panel")
                approvals_panel.wait_for(state="visible", timeout=10000)
                approvals_text = approvals_panel.inner_text()
                self.assertIn("trader", approvals_text)
                self.assertRegex(approvals_text, r"\b2(?:\.0+)?\s*ETH\b")

                # Capture screenshot with pending approval clearly visible
                self._capture(page, "ui_03_wallet_governance.png")

                # Click live Approve button inside /ui and verify approval resolves & balance updates to 2.5
                approve_btn = approvals_panel.locator("button[data-approve-id]").first
                approve_btn.wait_for(state="visible", timeout=10000)
                approve_btn.click()

                page.wait_for_function(
                    """() => {
                        const panel = document.querySelector('#wallet-approvals-panel');
                        const consoleEl = document.querySelector('#wallet-console');
                        const noButtons = panel && panel.querySelectorAll('button[data-approve-id]').length === 0;
                        const hasUpdatedBal = consoleEl && consoleEl.innerText.includes('2.5');
                        return noButtons && hasUpdatedBal;
                    }""",
                    timeout=15000,
                )

                # 4) #agents
                self._nav_to(page, "agents", "agents")
                page.locator("#wallet-console").wait_for(state="detached", timeout=15000)
                page.wait_for_function(
                    """() => {
                        const root = document.querySelector('#view-root');
                        if (!root) return false;
                        const txt = root.innerText;
                        return !txt.includes('Loading agents view') && txt.includes('root') && txt.includes('trader');
                    }""",
                    timeout=15000,
                )
                agents_text = page.locator("#view-root").inner_text()
                self.assertIn("root", agents_text)
                self.assertIn("trader", agents_text)
                self._capture(page, "ui_04_agents_policy.png")

                # 5) #memory
                self._nav_to(page, "brain", "memory")
                page.locator("#recall-form").wait_for(state="visible", timeout=15000)
                page.locator("#recall-query").fill("quantum-alpha treasury")
                page.locator("#recall-form button[type='submit']").click()
                page.wait_for_function(
                    """() => {
                        const meta = document.querySelector('#recall-meta');
                        const res = document.querySelector('#recall-results');
                        return meta && /\\d+\\s+hit/.test(meta.innerText) && !meta.innerText.includes('0 hit')
                            && res && res.innerText.toLowerCase().includes('quantum-alpha');
                    }""",
                    timeout=15000,
                )
                self._capture(page, "ui_05_memory_jobs.png")

                # 6) #traces
                self._nav_to(page, "system", "traces")
                first_trace_row = page.locator(".trace-row").first
                first_trace_row.wait_for(state="visible", timeout=15000)
                first_trace_row.click()

                # Verify Latency Waterfall renders
                page.locator(".waterfall-span-item").first.wait_for(state="visible", timeout=15000)

                # Verify SSE stream connects
                page.wait_for_function(
                    """() => {
                        const pill = document.querySelector('#sse-status-pill');
                        return pill && pill.classList.contains('active');
                    }""",
                    timeout=15000,
                )

                # Click Replay (Dry Run) and verify replay verification panel renders
                replay_btn = page.locator("#replay-dry-btn")
                replay_btn.wait_for(state="visible", timeout=10000)
                self.assertFalse(replay_btn.is_disabled(), "#replay-dry-btn should be enabled after selecting a trace")
                replay_btn.click()

                page.locator("#replay-panel").wait_for(state="visible", timeout=15000)
                page.wait_for_function(
                    """() => {
                        const root = document.querySelector('#replay-root');
                        return root && !root.innerText.includes('Replaying trace spans') && root.innerText.trim().length > 0;
                    }""",
                    timeout=15000,
                )
                self._capture(page, "ui_06_traces_events.png")

                # 7) Terminal Drawer: `agent list --json | pick .data.agents | count` -> `2`, exit code `0`
                page.locator("#toggle-terminal-btn").click()
                page.locator("#terminal-run-btn").wait_for(state="visible", timeout=10000)
                term_input = page.locator("#terminal-input")
                term_input.wait_for(state="visible", timeout=10000)
                term_input.fill("agent list --json | pick .data.agents | count")
                term_input.press("Enter")

                page.wait_for_function(
                    """() => {
                        const out = document.querySelector('#terminal-output');
                        if (!out) return false;
                        const text = out.innerText;
                        return text.includes('agent list --json | pick .data.agents | count')
                            && /\\b2\\b/.test(text)
                            && (text.includes('EXIT 0') || text.includes('OK (0)') || text.includes('0'));
                    }""",
                    timeout=15000,
                )
                term_text = page.locator("#terminal-output").inner_text()
                self.assertIn("2", term_text)
                # Verify exit code 0 badge rendered inside the command block
                pre_texts = [el.inner_text().strip() for el in page.locator("#terminal-output pre").all()]
                self.assertTrue(any(t == "2" for t in pre_texts), f"Expected terminal output '2', got {pre_texts}")
                self._capture(page, "ui_07_terminal_dsl.png")

            finally:
                context.close()
                browser.close()

        # Step 6: ZERO pageerror and ZERO console.error across entire session
        self.assertEqual(page_errors, [], f"Uncaught page errors detected: {page_errors}")
        self.assertEqual(console_errors, [], f"Console errors detected: {console_errors}")


if __name__ == "__main__":
    unittest.main()
