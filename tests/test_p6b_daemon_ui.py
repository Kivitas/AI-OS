# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Phase P6B tests: Daemon observability/cost routes, RBAC/scope gating, and Costs UI view."""

from __future__ import annotations

import http.client
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Optional

from playwright.sync_api import sync_playwright

from aios.core.errors import ExitCode
from aios.core.models import utc_now_iso

AIOS_BIN = "/home/antigravity/aios/bin/aios"


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestP6BDaemonAndCostsUI(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self.http_port = _find_free_port()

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
                "--no-browser",
            ],
            timeout=30,
        )
        self.assertEqual(rc, ExitCode.OK, f"daemon start failed: stdout={proc.stdout} stderr={proc.stderr}")
        self.assertTrue(res.get("ok"), f"daemon start response: {res}")

        info_path = self.aios_home / "daemon.json"
        deadline = time.monotonic() + 10.0
        while not info_path.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(info_path.exists(), "daemon.json was not created")
        daemon_info = json.loads(info_path.read_text(encoding="utf-8"))
        self.daemon_token = str(daemon_info.get("token") or "")
        self.assertTrue(self.daemon_token)

    def tearDown(self) -> None:
        try:
            self._run_cli(
                ["--home", str(self.aios_home), "--json", "daemon", "stop"],
                timeout=15,
            )
        except Exception:
            pass

    def _run_cli(
        self,
        args: list[str],
        timeout: int = 30,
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

    def _http_request(
        self,
        method: str,
        path: str,
        token: Optional[str] = None,
        body: Optional[dict[str, Any]] = None,
    ) -> tuple[int, dict[str, str], str]:
        conn = http.client.HTTPConnection("127.0.0.1", self.http_port, timeout=20.0)
        try:
            headers: dict[str, str] = {}
            payload: Optional[bytes] = None
            if token is not None:
                headers["X-AIOS-Token"] = token
            if body is not None:
                headers["Content-Type"] = "application/json"
                payload = json.dumps(body).encode("utf-8")
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, raw
        finally:
            conn.close()

    def _rpc(self, command: str, args: dict[str, Any], agent_id: str = "root") -> dict[str, Any]:
        status, _, raw = self._http_request(
            "POST",
            "/v1/rpc",
            token=self.daemon_token,
            body={"command": command, "args": args, "agent_id": agent_id},
        )
        self.assertEqual(status, 200, f"RPC {command} failed: {status} {raw}")
        return json.loads(raw)

    def _seed_usage_and_budget(self) -> None:
        db_path = self.aios_home / "aios.db"
        now = utc_now_iso()
        conn = sqlite3.connect(str(db_path))
        try:
            conn.execute(
                """
                INSERT INTO llm_usage (
                    ts, agent_id, provider_id, model_id, tokens_in, tokens_out, cost_usd, latency_ms, status
                ) VALUES
                    (?, 'agent_alpha', 'openai', 'gpt-4o-mini', 1000, 500, 0.25, 100.0, 'ok'),
                    (?, 'agent_alpha', 'openai', 'gpt-4o', 2000, 1000, 0.75, 200.0, 'ok'),
                    (?, 'agent_beta', 'anthropic', 'claude-sonnet-4', 3000, 1000, 1.00, 300.0, 'ok')
                """,
                (now, now, now),
            )
            conn.execute(
                """
                INSERT INTO budgets (
                    scope_type, scope_id, max_usd_day, max_usd_total,
                    max_tokens_day, max_tokens_total, hard_stop, updated_at
                ) VALUES ('agent', 'agent_alpha', 2.0, 10.0, 50000, 500000, 1, ?)
                """,
                (now,),
            )
            conn.commit()
        finally:
            conn.close()

    def test_observability_and_cost_http_endpoints(self) -> None:
        # Generate real trace/audit entries and seed llm_usage + budgets
        r_status = self._rpc("system.status", {})
        self.assertTrue(r_status.get("ok"))
        self._seed_usage_and_budget()

        # 1. Unauthenticated requests -> 401
        for path in ("/v1/metrics", "/v1/metrics/prometheus", "/v1/traces/otlp", "/v1/costs"):
            st, _, _ = self._http_request("GET", path, token=None)
            self.assertEqual(st, 401, f"Expected 401 for unauthenticated {path}, got {st}")

        # 2. Root success: /v1/metrics & /v1/metrics/prometheus
        st, _, legacy_prom = self._http_request("GET", "/v1/metrics", token=self.daemon_token)
        self.assertEqual(st, 200, legacy_prom)

        st, hdrs, prom_text = self._http_request("GET", "/v1/metrics/prometheus", token=self.daemon_token)
        self.assertEqual(st, 200, prom_text)
        self.assertIn("text/plain", hdrs.get("content-type", ""))
        self.assertIn("version=0.0.4", hdrs.get("content-type", ""))
        for metric_name in (
            "aios_commands_total",
            "aios_boxes_active",
            "aios_brain_notes_total",
            "aios_provider_spend_usd_total",
            "aios_provider_tokens_total",
        ):
            self.assertIn(metric_name, prom_text)
        self.assertIn('aios_provider_spend_usd_total{provider="openai"} 1.00000000', prom_text)

        # 3. Root success: /v1/traces/otlp
        st, _, raw = self._http_request("GET", "/v1/traces/otlp?limit=50", token=self.daemon_token)
        self.assertEqual(st, 200, raw)
        otlp = json.loads(raw)
        self.assertIn("resourceSpans", otlp)
        self.assertEqual(len(otlp["resourceSpans"]), 1)
        scope_spans = otlp["resourceSpans"][0]["scopeSpans"]
        self.assertTrue(any(s["scope"]["name"] == "aios.kernel.tracing" for s in scope_spans))

        # 4. Root success: /v1/costs across group_by modes
        st, _, raw = self._http_request(
            "GET", "/v1/costs?days=30&group_by=provider&top_n=10", token=self.daemon_token
        )
        self.assertEqual(st, 200, raw)
        costs = json.loads(raw)
        self.assertEqual(costs["totals"]["calls"], 3)
        self.assertEqual(costs["totals"]["total_tokens"], 8500)
        self.assertAlmostEqual(costs["totals"]["cost_usd"], 2.0, places=6)
        self.assertEqual({b["key"] for b in costs["breakdown"]}, {"openai", "anthropic"})

        for grp in ("model", "agent", "day"):
            st, _, raw = self._http_request(
                "GET", f"/v1/costs?days=7&group_by={grp}&top_n=5", token=self.daemon_token
            )
            self.assertEqual(st, 200, raw)
            self.assertEqual(json.loads(raw)["group_by"], grp)

        # 5. Invalid query params -> 400 or 422
        invalid_paths = [
            "/v1/traces/otlp?limit=0",
            "/v1/traces/otlp?limit=1001",
            "/v1/costs?days=0",
            "/v1/costs?days=366",
            "/v1/costs?group_by=invalid_dim",
            "/v1/costs?top_n=0",
            "/v1/costs?top_n=101",
        ]
        for path in invalid_paths:
            st, _, raw = self._http_request("GET", path, token=self.daemon_token)
            self.assertIn(st, (400, 422), f"Expected 400/422 for {path}, got {st}: {raw}")

        # 6. Low-scope non-root agent -> 403 on all 4 endpoints
        self.assertTrue(
            self._rpc("agent.register", {"agent_id": "lowpriv", "name": "Low Priv"}).get("ok")
        )
        tok_low_res = self._rpc(
            "agent.token.issue",
            {"agent_id": "lowpriv", "scopes": ["memory.read"]},
        )
        self.assertTrue(tok_low_res.get("ok"), tok_low_res)
        low_token = str(tok_low_res["data"]["token"])
        for path in ("/v1/metrics", "/v1/metrics/prometheus", "/v1/traces/otlp", "/v1/costs"):
            st, _, raw = self._http_request("GET", path, token=low_token)
            self.assertEqual(st, 403, f"Expected 403 for lowpriv on {path}, got {st}: {raw}")

        # 7. Authorized non-root agent with cost.read/usage.read -> scoped to own costs via HTTP & RPC
        self.assertTrue(
            self._rpc("agent.register", {"agent_id": "agent_alpha", "name": "Alpha"}).get("ok")
        )
        self.assertTrue(
            self._rpc(
                "policy.set",
                {
                    "agent_id": "agent_alpha",
                    "capabilities": ["usage.read"],
                },
            ).get("ok")
        )
        tok_alpha_res = self._rpc(
            "agent.token.issue",
            {"agent_id": "agent_alpha", "scopes": ["cost.read", "usage.read"]},
        )
        self.assertTrue(tok_alpha_res.get("ok"), tok_alpha_res)
        alpha_token = str(tok_alpha_res["data"]["token"])

        st, _, raw = self._http_request("GET", "/v1/costs?days=30&group_by=provider", token=alpha_token)
        self.assertEqual(st, 200, raw)
        alpha_costs = json.loads(raw)
        self.assertEqual(alpha_costs["totals"]["calls"], 2)
        self.assertAlmostEqual(alpha_costs["totals"]["cost_usd"], 1.0, places=6)
        self.assertEqual(alpha_costs.get("agent_id"), "agent_alpha")

        # Finding 1: /v1/rpc cost.summary for non-root cannot bypass cost isolation
        st, _, raw = self._http_request(
            "POST",
            "/v1/rpc",
            token=alpha_token,
            body={"command": "cost.summary", "args": {"days": 30, "group_by": "agent"}},
        )
        self.assertEqual(st, 200, raw)
        rpc_costs = json.loads(raw)
        self.assertTrue(rpc_costs.get("ok"), rpc_costs)
        self.assertEqual(rpc_costs["data"]["totals"]["calls"], 2)
        self.assertAlmostEqual(rpc_costs["data"]["totals"]["cost_usd"], 1.0, places=6)
        self.assertEqual({b["key"] for b in rpc_costs["data"]["breakdown"]}, {"agent_alpha"})

        # Non-root cannot query another agent's costs
        st, _, raw = self._http_request("GET", "/v1/costs?agent_id=agent_beta", token=alpha_token)
        self.assertEqual(st, 403, f"Expected 403 for cross-agent cost query, got {st}: {raw}")

        # Non-root without system.read/trace.read still blocked on metrics, prometheus & otlp
        for path in ("/v1/metrics", "/v1/metrics/prometheus", "/v1/traces/otlp"):
            st, _, raw = self._http_request("GET", path, token=alpha_token)
            self.assertEqual(st, 403, f"Expected 403 for agent_alpha on {path}, got {st}: {raw}")

        # 8. Finding 2 & 4: Non-root agent with system.read + trace.read:
        #    - /v1/metrics -> 200
        #    - /v1/metrics/prometheus -> 403 (requires root or system.admin)
        #    - /v1/traces/otlp -> 200, strictly own spans, no aios.home_dir
        self.assertTrue(
            self._rpc("agent.register", {"agent_id": "agent_obs", "name": "Observer"}).get("ok")
        )
        self.assertTrue(
            self._rpc(
                "policy.set",
                {
                    "agent_id": "agent_obs",
                    "capabilities": ["system.read", "system.status", "trace.read"],
                },
            ).get("ok")
        )
        tok_obs_res = self._rpc(
            "agent.token.issue",
            {"agent_id": "agent_obs", "scopes": ["system.read", "system.status", "trace.read"]},
        )
        self.assertTrue(tok_obs_res.get("ok"), tok_obs_res)
        obs_token = str(tok_obs_res["data"]["token"])

        # Trigger a span owned by agent_obs
        st, _, raw = self._http_request(
            "POST",
            "/v1/rpc",
            token=obs_token,
            body={"command": "system.status", "args": {}},
        )
        self.assertEqual(st, 200, raw)
        self.assertTrue(json.loads(raw).get("ok"), raw)

        st, _, raw = self._http_request("GET", "/v1/metrics", token=obs_token)
        self.assertEqual(st, 200, raw)

        st, _, raw = self._http_request("GET", "/v1/metrics/prometheus", token=obs_token)
        self.assertEqual(st, 403, f"Expected 403 for non-admin on /v1/metrics/prometheus, got {st}: {raw}")

        st, _, raw = self._http_request("GET", "/v1/traces/otlp?limit=50", token=obs_token)
        self.assertEqual(st, 200, raw)
        obs_otlp = json.loads(raw)
        obs_res_attrs = {
            a["key"]: a["value"] for a in obs_otlp["resourceSpans"][0]["resource"]["attributes"]
        }
        self.assertNotIn("aios.home_dir", obs_res_attrs)
        obs_scopes = {
            s["scope"]["name"]: s["spans"] for s in obs_otlp["resourceSpans"][0]["scopeSpans"]
        }
        obs_spans = obs_scopes.get("aios.kernel.tracing", [])
        self.assertGreaterEqual(len(obs_spans), 1)
        for sp in obs_spans:
            sp_attrs = {a["key"]: a["value"].get("stringValue") for a in sp["attributes"]}
            self.assertEqual(sp_attrs.get("aios.agent_id"), "agent_obs")

        # 9. Paused non-root agent blocked even with valid token & policy
        self.assertTrue(
            self._rpc("agent.status", {"agent_id": "agent_alpha", "status": "paused"}).get("ok")
        )
        st, _, raw = self._http_request("GET", "/v1/costs", token=alpha_token)
        self.assertEqual(st, 403, f"Expected 403 for paused agent_alpha, got {st}: {raw}")

        self.assertTrue(
            self._rpc("agent.status", {"agent_id": "agent_obs", "status": "paused"}).get("ok")
        )
        st, _, raw = self._http_request("GET", "/v1/metrics", token=obs_token)
        self.assertEqual(st, 403, f"Expected 403 for paused agent_obs on /v1/metrics, got {st}: {raw}")

    def test_costs_ui_view_playwright(self) -> None:
        self.assertTrue(self._rpc("system.status", {}).get("ok"))
        self._seed_usage_and_budget()

        # Exchange one-time ticket for UI session cookie
        st, _, raw = self._http_request("POST", "/v1/auth/ticket", token=self.daemon_token, body={})
        self.assertEqual(st, 200, raw)
        code = str(json.loads(raw)["code"])
        auth_url = f"http://127.0.0.1:{self.http_port}/v1/auth/exchange?code={code}"

        console_errors: list[str] = []
        page_errors: list[str] = []
        http_errors: list[str] = []

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            try:
                context = browser.new_context(viewport={"width": 1280, "height": 800})
                page = context.new_page()
                page.on(
                    "console",
                    lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
                )
                page.on("pageerror", lambda exc: page_errors.append(str(exc)))
                page.on(
                    "response",
                    lambda resp: http_errors.append(f"{resp.status} {resp.url}")
                    if resp.status >= 400
                    else None,
                )

                page.goto(auth_url, wait_until="networkidle", timeout=20000)

                # Navigate via System workspace -> Costs sub-tab
                system_nav = page.locator('#nav-rail .nav-item[data-workspace="system"]')
                system_nav.wait_for(state="visible", timeout=10000)
                system_nav.click()
                costs_tab = page.locator('#workspace-subtabs [data-view="costs"]')
                costs_tab.wait_for(state="visible", timeout=10000)
                costs_tab.click()

                # Verify KPI cards render real totals from /v1/costs & /v1/metrics/prometheus
                page.locator("#costs-kpis .kpi-card").first.wait_for(state="visible", timeout=10000)
                kpi_text = page.locator("#costs-kpis").inner_text()
                self.assertIn("$2.00", kpi_text)
                self.assertIn("8,500", kpi_text)

                # Verify breakdown table renders real providers
                breakdown_text = page.locator("#costs-breakdown-body").inner_text()
                self.assertIn("openai", breakdown_text)
                self.assertIn("anthropic", breakdown_text)

                # Switch group_by to model and days to 7
                page.select_option("#costs-group-select", "model")
                page.locator("#costs-breakdown-body", has_text="gpt-4o-mini").wait_for(
                    state="visible", timeout=10000
                )
                page.select_option("#costs-days-select", "7")
                page.locator("#costs-window-badge", has_text="7d · model").wait_for(
                    state="visible", timeout=10000
                )

                # Open Prometheus metrics preview modal
                page.locator("#costs-prom-btn").click()
                modal_body = page.locator("#modal-root .modal-body")
                modal_body.wait_for(state="visible", timeout=10000)
                self.assertIn("aios_provider_spend_usd_total", modal_body.inner_text())
                page.locator("#modal-close-btn").click()

                # Open OTLP traces preview modal
                page.locator("#costs-otlp-preview-btn").click()
                modal_body.wait_for(state="visible", timeout=10000)
                self.assertIn("resourceSpans", modal_body.inner_text())
                page.locator("#modal-close-btn").click()
            finally:
                browser.close()

        self.assertEqual(console_errors, [], f"Console errors: {console_errors}")
        self.assertEqual(page_errors, [], f"Page errors: {page_errors}")
        self.assertEqual(http_errors, [], f"HTTP errors: {http_errors}")


if __name__ == "__main__":
    unittest.main()
