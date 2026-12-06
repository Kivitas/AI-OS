from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from aios.core.errors import ExitCode
from tests.fixtures.demo_app import DemoAppServer

AIOS_BIN = "/home/antigravity/aios/bin/aios"


class TestE2EBrowser(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.aios_home = Path(self.temp_dir.name) / "aios_home"
        self.aios_home.mkdir(parents=True, exist_ok=True)
        self.artifacts_dir = Path(self.temp_dir.name) / "artifacts"
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

        self.demo = DemoAppServer(host="127.0.0.1", port=0)
        self.base_url = self.demo.start()
        self.addCleanup(self.demo.stop)

    def tearDown(self) -> None:
        try:
            self._run_cli(["--json", "daemon", "stop"], timeout=15)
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

    @staticmethod
    def _find_ref(refs: dict[str, Any], *, role: str, name_substr: str) -> str:
        target_lower = name_substr.lower()
        for ref, info in refs.items():
            if info.get("role") == role and target_lower in (info.get("name") or "").lower():
                return ref
        raise AssertionError(
            f"Could not find ref with role={role!r} and name containing {name_substr!r} in {refs}"
        )

    def test_browser_e2e_navigation_a11y_forms_artifacts_and_policies(self) -> None:
        # 1. Auto-spawn daemon via browser open + capture initial a11y snapshot
        rc, res, proc = self._run_cli(["--json", "browser", "open", f"{self.base_url}/"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(res["ok"])
        self.assertIn("AIOS Demo Home", res["data"]["title"])

        rc, a11y_res, proc = self._run_cli(["--json", "browser", "a11y"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        refs = a11y_res["data"]["refs"]
        self.assertTrue(any(k.startswith("@e") for k in refs))

        # 2. Click counter button via @eN and verify DOM update
        counter_ref = self._find_ref(refs, role="button", name_substr="Increment Counter")
        rc, click_res, proc = self._run_cli(["--json", "browser", "click", counter_ref])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(click_res["data"]["ok"])

        rc, text_res, proc = self._run_cli(
            ["--json", "browser", "extract", "--mode", "text", "--selector", "#counter-val"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(text_res["data"]["content"].strip(), "1")

        # 3. Open and close modal dialog via @eN refs
        modal_open_ref = self._find_ref(refs, role="button", name_substr="Open Modal")
        rc, _, proc = self._run_cli(["--json", "browser", "click", modal_open_ref])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, modal_a11y, proc = self._run_cli(["--json", "browser", "a11y"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        modal_refs = modal_a11y["data"]["refs"]
        modal_close_ref = self._find_ref(modal_refs, role="button", name_substr="Close Modal")
        self.assertIn("Confirmation Modal", modal_a11y["data"]["tree_text"])

        rc, _, proc = self._run_cli(["--json", "browser", "click", modal_close_ref])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, after_close_eval, proc = self._run_cli(
            ["--json", "browser", "eval", "document.getElementById('my-modal').style.display"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertEqual(after_close_eval["data"]["result"], "none")

        # 4. Check console and network logs captured on home page load
        rc, console_res, proc = self._run_cli(["--json", "browser", "console"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        console_texts = [entry["text"] for entry in console_res["data"]["entries"]]
        self.assertTrue(
            any("AIOS_DEMO_LOADED" in t for t in console_texts),
            f"Expected AIOS_DEMO_LOADED in {console_texts}",
        )

        rc, net_res, proc = self._run_cli(["--json", "browser", "network"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        net_urls = [entry["url"] for entry in net_res["data"]["entries"]]
        self.assertTrue(
            any("/api/data" in u for u in net_urls),
            f"Expected /api/data in {net_urls}",
        )

        # 5. Navigate to /login, fill form across separate CLI invocations (persistent daemon session)
        rc, _, proc = self._run_cli(["--json", "browser", "open", f"{self.base_url}/login"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, login_a11y, proc = self._run_cli(["--json", "browser", "a11y"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        login_refs = login_a11y["data"]["refs"]

        email_ref = self._find_ref(login_refs, role="textbox", name_substr="Email")
        password_ref = self._find_ref(login_refs, role="textbox", name_substr="Password")
        remember_ref = self._find_ref(login_refs, role="checkbox", name_substr="Remember me")
        role_ref = self._find_ref(login_refs, role="combobox", name_substr="Role")
        submit_ref = self._find_ref(login_refs, role="button", name_substr="Sign In")

        rc, _, proc = self._run_cli(["--json", "browser", "fill", email_ref, "alice@aios.local"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, _, proc = self._run_cli(["--json", "browser", "fill", password_ref, "s3cr3t"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, _, proc = self._run_cli(["--json", "browser", "check", remember_ref])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, _, proc = self._run_cli(["--json", "browser", "select", role_ref, "admin"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, _, proc = self._run_cli(["--json", "browser", "click", submit_ref])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        # Verify login navigated to /dashboard with welcome message in a fresh CLI invocation
        rc, wait_res, proc = self._run_cli(
            ["--json", "browser", "wait", "--target", "#welcome-banner", "--state", "visible"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, dash_welcome, proc = self._run_cli(
            ["--json", "browser", "extract", "--mode", "text", "--selector", "#welcome-banner"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertIn("/dashboard", dash_welcome["data"]["url"])
        self.assertEqual(dash_welcome["data"]["content"].strip(), "Welcome, alice@aios.local (admin)")

        # 6. Navigate cleanly to /dashboard and run all extraction modes
        rc, _, proc = self._run_cli(["--json", "browser", "open", f"{self.base_url}/dashboard"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, md_res, proc = self._run_cli(["--json", "browser", "extract", "--mode", "markdown"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertIn("# Dashboard", md_res["data"]["content"])
        self.assertIn("Inventory Table", md_res["data"]["content"])

        rc, tbl_res, proc = self._run_cli(["--json", "browser", "extract", "--mode", "tables"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        tables = tbl_res["data"]["content"]
        self.assertEqual(len(tables), 1)
        self.assertEqual(tables[0]["headers"], ["Item", "Price", "Stock"])
        self.assertEqual(tables[0]["rows"][0], ["gpu", "$999.00", "10"])

        rc, links_res, proc = self._run_cli(["--json", "browser", "extract", "--mode", "links"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        link_texts = [l["text"] for l in links_res["data"]["content"]]
        self.assertIn("Home", link_texts)
        self.assertIn("Login", link_texts)
        self.assertIn("Dashboard", link_texts)

        rc, txt_res, proc = self._run_cli(["--json", "browser", "extract", "--mode", "text"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertIn("Inventory Table", txt_res["data"]["content"])
        self.assertIn("wallet", txt_res["data"]["content"])

        # 7. Screenshot (PNG header) and PDF (PDF header)
        shot_path = self.artifacts_dir / "dashboard.png"
        pdf_path = self.artifacts_dir / "dashboard.pdf"

        rc, shot_res, proc = self._run_cli(["--json", "browser", "screenshot", str(shot_path)])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(shot_path.is_file())
        self.assertEqual(shot_path.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

        rc, pdf_res, proc = self._run_cli(["--json", "browser", "pdf", str(pdf_path)])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        self.assertTrue(pdf_path.is_file())
        self.assertEqual(pdf_path.read_bytes()[:5], b"%PDF-")

        # 8. Stale @eN ref after browser reload exits with ExitCode.ERR_BROWSER (8)
        rc, dash_a11y, proc = self._run_cli(["--json", "browser", "a11y"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")
        stale_ref = self._find_ref(dash_a11y["data"]["refs"], role="link", name_substr="Home")

        rc, _, proc = self._run_cli(["--json", "browser", "reload"])
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, stale_res, proc = self._run_cli(["--json", "browser", "click", stale_ref])
        self.assertEqual(rc, int(ExitCode.ERR_BROWSER))
        self.assertEqual(rc, 8)
        self.assertFalse(stale_res["ok"])
        self.assertEqual(stale_res["error"]["code"], "ERR_BROWSER")

        # 9. Domain policy denial exits with ExitCode.ERR_POLICY_DENIED (4)
        rc, _, proc = self._run_cli(
            ["--json", "agent", "register", "restricted_browser", "--name", "Restricted Browser"]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        policy_payload = json.dumps(
            {
                "allowed_domains": ["example.com"],
                "denied_domains": ["127.0.0.1", "localhost"],
            }
        )
        rc, _, proc = self._run_cli(
            ["--json", "policy", "set", "restricted_browser", "--policy", policy_payload]
        )
        self.assertEqual(rc, ExitCode.OK, f"stderr={proc.stderr} stdout={proc.stdout}")

        rc, denied_res, proc = self._run_cli(
            ["--json", "--agent", "restricted_browser", "browser", "open", f"{self.base_url}/"]
        )
        self.assertEqual(rc, int(ExitCode.ERR_POLICY_DENIED))
        self.assertEqual(rc, 4)
        self.assertFalse(denied_res["ok"])
        self.assertEqual(denied_res["error"]["code"], "ERR_POLICY_DENIED")


if __name__ == "__main__":
    unittest.main()
