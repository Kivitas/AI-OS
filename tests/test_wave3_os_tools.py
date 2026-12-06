from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from aios.core.config import AIOSConfig
from aios.core.errors import ExitCode
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy


class TestWave3OSTools(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios-os-tools-test-")
        self.home_dir = Path(self._tmp.name) / "aios_home"
        self.outside_dir = Path(self._tmp.name) / "outside"
        self.outside_dir.mkdir(parents=True, exist_ok=True)
        self.outside_file = self.outside_dir / "secret.txt"
        self.outside_file.write_text("TOP_SECRET_OUTSIDE", encoding="utf-8")

        self.config = AIOSConfig(home_dir=self.home_dir)
        self.ctx = build_kernel(self.config, enable_browser=False)
        self.dispatcher = CommandDispatcher(self.ctx)

        # Register two non-root agents with OS tool capabilities (without sh.unsafe)
        self.ctx.agents.register("agent-a", name="Agent A", role="worker")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="agent-a",
                capabilities=[
                    "fs.read",
                    "fs.write",
                    "sh.exec",
                    "sh.exec_shell",
                    "git.read",
                    "git.write",
                ],
                allowed_domains=["github.com", "*.github.com"],
                denied_domains=["evil.example.com", "169.254.169.254"],
                allow_private_network=False,
            )
        )
        self.ctx.agents.register("agent-b", name="Agent B", role="worker")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="agent-b",
                capabilities=["fs.read", "fs.write", "sh.exec", "git.read", "git.write"],
            )
        )
        # Restricted agent with no OS capabilities
        self.ctx.agents.register("agent-readonly", name="Readonly", role="observer")
        self.ctx.policy.set_policy(
            AgentPolicy(
                agent_id="agent-readonly",
                capabilities=["fs.read"],
            )
        )

    def tearDown(self) -> None:
        try:
            if self.ctx.os_tools is not None:
                self.ctx.os_tools.shutdown_all()
        finally:
            self.ctx.store.close()
            self._tmp.cleanup()

    def _call(self, command: str, args: dict | None = None, agent_id: str = "agent-a"):
        return self.dispatcher.dispatch(command, args or {}, agent_id=agent_id)

    # --------------------------------------------------------- registration
    def test_all_os_commands_registered(self) -> None:
        expected = {
            "fs.read",
            "fs.write",
            "fs.patch",
            "fs.search",
            "fs.tree",
            "fs.rm",
            "fs.mv",
            "fs.mkdir",
            "sh.run",
            "sh.spawn",
            "sh.ps",
            "sh.logs",
            "sh.kill",
            "git.init",
            "git.clone",
            "git.status",
            "git.diff",
            "git.add",
            "git.commit",
            "git.log",
            "git.branch",
            "git.checkout",
        }
        registered = {spec.name for spec in self.ctx.registry.list_specs()}
        missing = expected - registered
        self.assertEqual(missing, set(), f"Missing OS commands: {missing}")

    # ------------------------------------------------- workspace confinement
    def test_workspace_confinement(self) -> None:
        ws_a = self.ctx.os_tools.workspace_for("agent-a")

        # 1. Path traversal rejected
        res = self._call("fs.read", {"path": "../outside/secret.txt"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

        res = self._call("fs.write", {"path": "../../escape.txt", "content": "nope"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

        # 2. Absolute path outside workspace rejected
        res = self._call("fs.read", {"path": str(self.outside_file)})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

        # 3. Symlink escape rejected
        escape_link = ws_a.root / "escape_link"
        escape_link.symlink_to(self.outside_file)
        res = self._call("fs.read", {"path": "escape_link"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

        dir_link = ws_a.root / "outside_dir_link"
        dir_link.symlink_to(self.outside_dir)
        res = self._call("fs.write", {"path": "outside_dir_link/pwn.txt", "content": "x"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

        # 4. .git/hooks write rejected
        init_res = self._call("git.init", {"path": "."})
        self.assertTrue(init_res.ok, init_res.error)
        res = self._call(
            "fs.write",
            {
                "path": ".git/hooks/pre-commit",
                "content": "#!/bin/sh\necho pwned\n",
                "create_dirs": True,
            },
        )
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

        res = self._call("fs.rm", {"path": ".git/config"})
        self.assertFalse(res.ok)
        self.assertEqual(res.error.code, "ERR_POLICY_DENIED")

    # ------------------------------------------------------------ fs.* tools
    def test_fs_crud_patch_search_tree(self) -> None:
        # mkdir
        mk = self._call("fs.mkdir", {"path": "src/pkg"})
        self.assertTrue(mk.ok, mk.error)
        self.assertTrue(mk.data["created"])

        # write
        wr = self._call(
            "fs.write",
            {
                "path": "src/pkg/app.py",
                "content": "def greet():\n    return 'hello'\n\ndef bye():\n    return 'hello'\n",
            },
        )
        self.assertTrue(wr.ok, wr.error)
        self.assertTrue(wr.data["created"])

        # read
        rd = self._call("fs.read", {"path": "src/pkg/app.py"})
        self.assertTrue(rd.ok, rd.error)
        self.assertIn("def greet()", rd.data["content"])
        self.assertTrue(rd.data["eof"])

        # patch ambiguous search fails with ERR_CONFLICT
        ambig = self._call(
            "fs.patch",
            {"path": "src/pkg/app.py", "search": "'hello'", "replace": "'world'"},
        )
        self.assertFalse(ambig.ok)
        self.assertEqual(ambig.error.code, "ERR_CONFLICT")

        # patch unambiguous search succeeds
        patched = self._call(
            "fs.patch",
            {
                "path": "src/pkg/app.py",
                "search": "def greet():\n    return 'hello'",
                "replace": "def greet():\n    return 'hi'",
            },
        )
        self.assertTrue(patched.ok, patched.error)
        self.assertEqual(patched.data["replacements"], 1)

        rd2 = self._call("fs.read", {"path": "src/pkg/app.py"})
        self.assertIn("return 'hi'", rd2.data["content"])

        # search
        srch = self._call("fs.search", {"pattern": "return 'hi'", "glob": "**/*.py"})
        self.assertTrue(srch.ok, srch.error)
        self.assertEqual(srch.data["count"], 1)
        self.assertEqual(srch.data["matches"][0]["path"], "src/pkg/app.py")

        # tree (using CLI 'depth' alias)
        tr = self._call("fs.tree", {"path": ".", "depth": 3})
        self.assertTrue(tr.ok, tr.error)
        paths = [e["path"] for e in tr.data["entries"]]
        self.assertIn("src", paths)
        self.assertIn("src/pkg/app.py", paths)

        # mv
        mv = self._call("fs.mv", {"src": "src/pkg/app.py", "dst": "src/pkg/main.py"})
        self.assertTrue(mv.ok, mv.error)
        self.assertTrue(mv.data["moved"])

        # rm file and recursive dir
        rm_file = self._call("fs.rm", {"path": "src/pkg/main.py"})
        self.assertTrue(rm_file.ok, rm_file.error)
        self.assertTrue(rm_file.data["removed"])

        rm_dir = self._call("fs.rm", {"path": "src", "recursive": True})
        self.assertTrue(rm_dir.ok, rm_dir.error)
        self.assertTrue(rm_dir.data["removed"])

    # ------------------------------------------------------------ sh.run
    def test_sh_run_timeout_cap_redaction_env_scrub(self) -> None:
        # 1. Timeout kill
        t0 = time.monotonic()
        res = self._call(
            "sh.run",
            {"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "timeout_s": 0.4},
        )
        elapsed = time.monotonic() - t0
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.data["timed_out"])
        self.assertLess(elapsed, 5.0)

        # 2. Output cap
        res = self._call(
            "sh.run",
            {
                "argv": [sys.executable, "-c", "print('A' * 20000)"],
                "max_output_bytes": 1024,
            },
        )
        self.assertTrue(res.ok, res.error)
        self.assertTrue(res.data["stdout_truncated"])
        self.assertIn("truncated", res.data["stdout"])

        # 3. Secret redaction
        res = self._call(
            "sh.run",
            {
                "argv": [
                    sys.executable,
                    "-c",
                    "print('key=sk-1234567890abcdef tok=aios_ag_secret_token_xyz')",
                ],
            },
        )
        self.assertTrue(res.ok, res.error)
        self.assertNotIn("sk-1234567890abcdef", res.data["stdout"])
        self.assertNotIn("aios_ag_secret_token_xyz", res.data["stdout"])
        self.assertIn("[REDACTED]", res.data["stdout"])

        # 4. Env scrub: OPENAI_API_KEY and AIOS_PROVIDER_PASSPHRASE must NOT leak to child
        with patch.dict(
            os.environ,
            {
                "OPENAI_API_KEY": "sk-super-secret-openai-key-9999",
                "AIOS_PROVIDER_PASSPHRASE": "ultra-secret-passphrase-1234",
            },
        ):
            res = self._call(
                "sh.run",
                {
                    "argv": [
                        sys.executable,
                        "-c",
                        (
                            "import os; "
                            "print('OPENAI=' + str('OPENAI_API_KEY' in os.environ)); "
                            "print('PASS=' + str('AIOS_PROVIDER_PASSPHRASE' in os.environ))"
                        ),
                    ],
                },
            )
        self.assertTrue(res.ok, res.error)
        self.assertIn("OPENAI=False", res.data["stdout"])
        self.assertIn("PASS=False", res.data["stdout"])

    def test_sh_run_policy_and_risk_approval(self) -> None:
        # Missing capability -> PolicyDeniedError
        denied = self._call(
            "sh.run",
            {"argv": [sys.executable, "-c", "print(1)"]},
            agent_id="agent-readonly",
        )
        self.assertFalse(denied.ok)
        self.assertEqual(denied.error.code, "ERR_POLICY_DENIED")

        # Missing sh.exec_shell for shell string command -> PolicyDeniedError
        # (agent-b has sh.exec but NOT sh.exec_shell)
        denied_shell = self._call(
            "sh.run",
            {"command": "echo hello"},
            agent_id="agent-b",
        )
        self.assertFalse(denied_shell.ok)
        self.assertEqual(denied_shell.error.code, "ERR_POLICY_DENIED")

        # Risky command -> ApprovalRequiredError for non-root
        risky = self._call(
            "sh.run",
            {"command": "rm -rf /"},
            agent_id="agent-a",
        )
        self.assertFalse(risky.ok)
        self.assertEqual(risky.error.code, "ERR_APPROVAL_REQUIRED")
        self.assertEqual(risky.exit_code, int(ExitCode.ERR_APPROVAL_REQUIRED))

        risky_sudo = self._call(
            "sh.run",
            {"argv": ["sudo", "id"]},
            agent_id="agent-a",
        )
        self.assertFalse(risky_sudo.ok)
        self.assertEqual(risky_sudo.error.code, "ERR_APPROVAL_REQUIRED")

    # --------------------------------------------- sh.spawn / ps / logs / kill
    def test_sh_background_process_lifecycle_and_cap(self) -> None:
        # Spawn a process that prints lines and sleeps
        script = (
            "import sys, time\n"
            "for i in range(5):\n"
            "    print(f'line-{i}', flush=True)\n"
            "time.sleep(30)\n"
        )
        spawned = self._call("sh.spawn", {"argv": [sys.executable, "-c", script]})
        self.assertTrue(spawned.ok, spawned.error)
        proc_id = spawned.data["proc_id"]
        self.assertEqual(spawned.data["status"], "running")

        # Wait briefly for output to flush to log
        log_text = ""
        for _ in range(30):
            logs = self._call("sh.logs", {"proc_id": proc_id, "tail": 2})
            self.assertTrue(logs.ok, logs.error)
            log_text = logs.data["log"]
            if "line-4" in log_text:
                break
            time.sleep(0.05)
        self.assertIn("line-4", log_text)
        self.assertLessEqual(len(log_text.splitlines()), 2)

        # ps lists the running process
        ps = self._call("sh.ps", {})
        self.assertTrue(ps.ok, ps.error)
        ids = [p["proc_id"] for p in ps.data["processes"]]
        self.assertIn(proc_id, ids)

        # Per-agent process cap (default 5): spawn 4 more (total 5), 6th must fail with ERR_CONFLICT
        extra_ids = []
        for _ in range(4):
            r = self._call("sh.spawn", {"argv": [sys.executable, "-c", "import time; time.sleep(30)"]})
            self.assertTrue(r.ok, r.error)
            extra_ids.append(r.data["proc_id"])

        over_cap = self._call("sh.spawn", {"argv": [sys.executable, "-c", "import time; time.sleep(30)"]})
        self.assertFalse(over_cap.ok)
        self.assertEqual(over_cap.error.code, "ERR_CONFLICT")

        # kill first process
        killed = self._call("sh.kill", {"proc_id": proc_id, "force": True})
        self.assertTrue(killed.ok, killed.error)
        self.assertEqual(killed.data["status"], "killed")
        self.assertTrue(killed.data["signaled"])

        # cleanup remaining
        for pid in extra_ids:
            self._call("sh.kill", {"proc_id": pid, "force": True})

    # ------------------------------------------------------------ git.* tools
    def test_git_workflow_and_clone_url_guard(self) -> None:
        # init
        r = self._call("git.init", {"path": "repo"})
        self.assertTrue(r.ok, r.error)

        # write file inside repo
        w = self._call("fs.write", {"path": "repo/hello.txt", "content": "v1\n"})
        self.assertTrue(w.ok, w.error)

        # status shows untracked
        st = self._call("git.status", {"path": "repo"})
        self.assertTrue(st.ok, st.error)
        self.assertFalse(st.data["clean"])
        self.assertIn("hello.txt", st.data["untracked"])

        # add + commit
        add = self._call("git.add", {"path": "repo", "paths": ["repo/hello.txt"]})
        self.assertTrue(add.ok, add.error)

        cm = self._call("git.commit", {"path": "repo", "message": "initial commit"})
        self.assertTrue(cm.ok, cm.error)
        self.assertEqual(cm.data["author"], "agent-a <agent-a@aios.local>")
        self.assertTrue(cm.data["commit"])

        # log
        lg = self._call("git.log", {"path": "repo", "limit": 5})
        self.assertTrue(lg.ok, lg.error)
        self.assertEqual(lg.data["count"], 1)
        self.assertEqual(lg.data["commits"][0]["author_name"], "agent-a")
        self.assertEqual(lg.data["commits"][0]["author_email"], "agent-a@aios.local")
        self.assertEqual(lg.data["commits"][0]["subject"], "initial commit")

        # modify file and check diff
        w2 = self._call("fs.write", {"path": "repo/hello.txt", "content": "v2\n"})
        self.assertTrue(w2.ok, w2.error)
        df = self._call("git.diff", {"path": "repo"})
        self.assertTrue(df.ok, df.error)
        self.assertIn("-v1", df.data["diff"])
        self.assertIn("+v2", df.data["diff"])

        # commit v2
        self._call("git.add", {"path": "repo/hello.txt"})
        cm2 = self._call("git.commit", {"path": "repo", "message": "update to v2"})
        self.assertTrue(cm2.ok, cm2.error)

        # branch create, list, checkout
        br_create = self._call("git.branch", {"path": "repo", "name": "feature-x"})
        self.assertTrue(br_create.ok, br_create.error)
        self.assertTrue(br_create.data["created"])

        br_list = self._call("git.branch", {"path": "repo"})
        self.assertTrue(br_list.ok, br_list.error)
        self.assertIn("feature-x", br_list.data["branches"])

        co = self._call("git.checkout", {"path": "repo", "ref": "feature-x"})
        self.assertTrue(co.ok, co.error)

        st2 = self._call("git.status", {"path": "repo"})
        self.assertTrue(st2.ok, st2.error)
        self.assertEqual(st2.data["branch"], "feature-x")
        self.assertTrue(st2.data["clean"])

        # git.clone security checks: reject file://, ext::, http://, local path, denied domain
        for bad_url in (
            "file:///tmp/repo",
            "ext::sh -c id",
            "http://github.com/org/repo.git",
            "/tmp/local-repo",
            "https://evil.example.com/org/repo.git",
            "ssh://evil.example.com/org/repo.git",
            "git@evil.example.com:org/repo.git",
            "https://169.254.169.254/latest/meta-data",
            "--upload-pack=sh",
        ):
            cl = self._call("git.clone", {"url": bad_url})
            self.assertFalse(cl.ok, f"Expected clone to reject {bad_url!r}")
            self.assertEqual(
                cl.error.code,
                "ERR_POLICY_DENIED",
                f"Expected ERR_POLICY_DENIED for {bad_url!r}, got {cl.error.code}",
            )

    # ------------------------------------------------------- tenant isolation
    def test_tenant_isolation(self) -> None:
        # Agent B writes a secret file in its workspace
        wb = self._call("fs.write", {"path": "private.txt", "content": "AGENT_B_ONLY"}, agent_id="agent-b")
        self.assertTrue(wb.ok, wb.error)
        ws_b = self.ctx.os_tools.workspace_for("agent-b")
        b_file = ws_b.root / "private.txt"
        self.assertTrue(b_file.exists())

        # Agent A cannot read Agent B's file via relative name, traversal, or absolute path
        r1 = self._call("fs.read", {"path": "private.txt"}, agent_id="agent-a")
        self.assertFalse(r1.ok)
        self.assertEqual(r1.error.code, "ERR_NOT_FOUND")

        r2 = self._call("fs.read", {"path": "../agent-b/private.txt"}, agent_id="agent-a")
        self.assertFalse(r2.ok)
        self.assertEqual(r2.error.code, "ERR_POLICY_DENIED")

        r3 = self._call("fs.read", {"path": str(b_file)}, agent_id="agent-a")
        self.assertFalse(r3.ok)
        self.assertEqual(r3.error.code, "ERR_POLICY_DENIED")

        # Process isolation: Agent B spawns a background process; Agent A cannot see, read logs, or kill it
        sp = self._call(
            "sh.spawn",
            {"argv": [sys.executable, "-c", "import time; print('secret-b', flush=True); time.sleep(30)"]},
            agent_id="agent-b",
        )
        self.assertTrue(sp.ok, sp.error)
        b_proc_id = sp.data["proc_id"]

        ps_a = self._call("sh.ps", {}, agent_id="agent-a")
        self.assertTrue(ps_a.ok, ps_a.error)
        self.assertNotIn(b_proc_id, [p["proc_id"] for p in ps_a.data["processes"]])

        logs_a = self._call("sh.logs", {"proc_id": b_proc_id}, agent_id="agent-a")
        self.assertFalse(logs_a.ok)
        self.assertEqual(logs_a.error.code, "ERR_NOT_FOUND")

        kill_a = self._call("sh.kill", {"proc_id": b_proc_id}, agent_id="agent-a")
        self.assertFalse(kill_a.ok)
        self.assertEqual(kill_a.error.code, "ERR_NOT_FOUND")

        # Agent B can kill its own process
        kill_b = self._call("sh.kill", {"proc_id": b_proc_id, "force": True}, agent_id="agent-b")
        self.assertTrue(kill_b.ok, kill_b.error)


if __name__ == "__main__":
    unittest.main()
