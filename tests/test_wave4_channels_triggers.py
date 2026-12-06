from __future__ import annotations

import asyncio
import http.client
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

import uvicorn

import hashlib
import hmac
import os

from aios.channels.adapters import SlackAdapter, compute_hmac_sha256_signature
from aios.core.config import AIOSConfig
from aios.core.errors import AIOSError, PolicyDeniedError, ProviderError, UsageError
from aios.daemon.server import create_app
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher


class _MockCaptureServer:
    """Local offline HTTP server that captures outbound webhook/Telegram requests."""

    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        captured = self.requests

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length > 0 else b""
                captured.append(
                    {
                        "method": "POST",
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "raw_body": raw,
                        "json": json.loads(raw.decode("utf-8")) if raw else {},
                    }
                )
                resp = json.dumps({"ok": True, "result": {"message_id": 42}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def do_GET(self) -> None:  # noqa: N802
                captured.append(
                    {
                        "method": "GET",
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "raw_body": b"",
                        "json": {},
                    }
                )
                resp = json.dumps({"ok": True, "result": {"username": "aios_test_bot"}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: Any) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


class _LiveDaemon:
    """Runs the real FastAPI AIOS daemon on an ephemeral localhost port for offline HTTP tests."""

    def __init__(self, config: AIOSConfig, token: str) -> None:
        self.config = config
        self.token = token
        self.shared_state: dict[str, Any] = {}
        self.app = create_app(
            config=config,
            token=token,
            enable_browser=False,
            shared_state=self.shared_state,
        )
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
        self._thread = threading.Thread(target=lambda: asyncio.run(self._server.serve()), daemon=True)

    @property
    def ctx(self) -> Any:
        return self.shared_state["ctx"]

    def __enter__(self) -> "_LiveDaemon":
        self._thread.start()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if "ctx" in self.shared_state:
                try:
                    status, _, _ = self.request("GET", "/v1/health")
                    if status == 200:
                        return self
                except OSError:
                    pass
            time.sleep(0.05)
        raise RuntimeError("Live daemon failed to start within timeout")

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._server.should_exit = True
        self._thread.join(timeout=5.0)

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Optional[bytes] = None,
        headers: Optional[dict[str, str]] = None,
    ) -> tuple[int, str, Any]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5.0)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            resp = conn.getresponse()
            text = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(text) if text.strip() else None
            except ValueError:
                parsed = None
            return resp.status, text, parsed
        finally:
            conn.close()


class TestWave4ChannelsTriggers(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_wave4_")
        self.home_dir = Path(self._tmp.name)
        self.config = AIOSConfig.from_env(home=str(self.home_dir))
        self.root_token = "test-root-token-wave4"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_encrypted_secrets_never_exposed_in_db_rpc_or_http(self) -> None:
        secret_bot_token = "tg-super-secret-token-987654321"
        secret_webhook = "wh-hmac-secret-abcdef123456"

        with _LiveDaemon(self.config, token=self.root_token) as daemon:
            ctx = daemon.ctx
            ch = ctx.channels.add_channel(
                kind="telegram",
                name="Ops Telegram",
                agent_id="root",
                config={"default_chat_id": "10001"},
                secrets={"bot_token": secret_bot_token, "webhook_secret": secret_webhook},
                allowed_senders=["10001"],
                created_by="root",
            )
            channel_id = ch["channel_id"]

            # 1. Inspect raw SQLite row: plaintext secrets must NEVER appear
            conn = sqlite3.connect(str(self.config.db_path))
            try:
                raw_row = conn.execute(
                    "SELECT * FROM channels WHERE channel_id = ?",
                    (channel_id,),
                ).fetchone()
                self.assertIsNotNone(raw_row)
                raw_joined = " ".join(str(col) for col in raw_row if col is not None)
                self.assertNotIn(secret_bot_token, raw_joined)
                self.assertNotIn(secret_webhook, raw_joined)
            finally:
                conn.close()

            # 2. Check channel.list via CommandDispatcher
            dispatcher = CommandDispatcher(ctx)
            list_res = dispatcher.dispatch("channel.list", {}, agent_id="root")
            self.assertTrue(list_res.ok, list_res.error)
            list_json = json.dumps(list_res.data)
            self.assertNotIn(secret_bot_token, list_json)
            self.assertNotIn(secret_webhook, list_json)
            self.assertEqual(len(list_res.data), 1)
            self.assertTrue(list_res.data[0]["has_secrets"])
            self.assertEqual(sorted(list_res.data[0]["secret_keys"]), ["bot_token", "webhook_secret"])

            # 3. Check GET /v1/channels HTTP endpoint
            status, raw_text, body = daemon.request(
                "GET",
                "/v1/channels",
                headers={"X-AIOS-Token": self.root_token},
            )
            self.assertEqual(status, 200, raw_text)
            self.assertNotIn(secret_bot_token, raw_text)
            self.assertNotIn(secret_webhook, raw_text)
            self.assertEqual(len(body["channels"]), 1)
            self.assertEqual(body["channels"][0]["channel_id"], channel_id)

            # 4. Tenant isolation on GET /v1/channels and GET /v1/triggers
            ctx.agents.register("agent-a", "Agent A", "worker")
            ctx.agents.register("agent-b", "Agent B", "worker")
            pol_a = ctx.policy.get_policy("agent-a")
            pol_a.capabilities = ["channel.read", "trigger.read"]
            ctx.policy.set_policy(pol_a)
            ctx.channels.add_channel(
                kind="webhook",
                name="Agent A Hook",
                agent_id="agent-a",
                config={"url": "http://127.0.0.1:9999/a"},
                created_by="root",
            )
            ctx.channels.add_channel(
                kind="webhook",
                name="Agent B Hook",
                agent_id="agent-b",
                config={"url": "http://127.0.0.1:9999/b"},
                created_by="root",
            )
            tok_a = ctx.auth.issue_token("agent-a", scopes=["channel.read", "trigger.read"])["token"]
            status_a, text_a, body_a = daemon.request(
                "GET",
                "/v1/channels",
                headers={"X-AIOS-Token": tok_a},
            )
            self.assertEqual(status_a, 200, text_a)
            ch_names = [c["name"] for c in body_a["channels"]]
            self.assertEqual(ch_names, ["Agent A Hook"])

            # Scope denied check
            tok_no_scope = ctx.auth.issue_token("agent-a", scopes=["memory.read"])["token"]
            status_denied, _, _ = daemon.request(
                "GET",
                "/v1/channels",
                headers={"X-AIOS-Token": tok_no_scope},
            )
            self.assertEqual(status_denied, 403)

    def test_outbound_webhook_and_telegram_delivery(self) -> None:
        mock = _MockCaptureServer()
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            # Webhook channel
            wh_secret = "outbound-sign-secret-42"
            wh = ctx.channels.add_channel(
                kind="webhook",
                name="Local Mock Webhook",
                config={"url": f"{mock.base_url}/hook"},
                secrets={"webhook_secret": wh_secret},
                allowed_senders=["admin"],
            )
            send_res = ctx.channels.send_message(
                channel_id=wh["channel_id"],
                recipient="ops-room",
                text="Deployment ready",
                buttons=[{"label": "Approve", "callback_data": "/approve tsk_123"}],
            )
            self.assertTrue(send_res["delivery"]["ok"])
            self.assertEqual(len(mock.requests), 1)
            req = mock.requests[0]
            self.assertEqual(req["path"], "/hook")
            self.assertEqual(req["json"]["text"], "Deployment ready")
            expected_sig = compute_hmac_sha256_signature(req["raw_body"], wh_secret)
            self.assertEqual(req["headers"].get("x-aios-signature"), expected_sig)

            # Telegram channel + approval card
            tg_token = "123456:TEST_BOT_TOKEN"
            tg = ctx.channels.add_channel(
                kind="telegram",
                name="Local Mock Telegram",
                config={"api_base_url": mock.base_url, "default_chat_id": "555"},
                secrets={"bot_token": tg_token},
                allowed_senders=["555"],
            )
            card_res = ctx.channels.send_approval_card(
                channel_id=tg["channel_id"],
                recipient="555",
                approval_kind="task",
                approval_id="tsk_demo1",
                summary="Approve production deploy?",
            )
            self.assertTrue(card_res["delivery"]["ok"])
            self.assertEqual(len(mock.requests), 2)
            tg_req = mock.requests[1]
            self.assertEqual(tg_req["path"], f"/bot{tg_token}/sendMessage")
            self.assertEqual(tg_req["json"]["chat_id"], "555")
            self.assertIn("/approve tsk_demo1", tg_req["json"]["text"])
            inline_kb = tg_req["json"]["reply_markup"]["inline_keyboard"][0]
            self.assertEqual(inline_kb[0]["callback_data"], "/approve tsk_demo1")
            self.assertEqual(inline_kb[1]["callback_data"], "/reject tsk_demo1")
        finally:
            mock.close()
            ctx.store.close()

    def test_inbound_webhook_hmac_verification_allowlist_and_phone_approval(self) -> None:
        wh_secret = "inbound-hmac-secret-777"

        with _LiveDaemon(self.config, token=self.root_token) as daemon:
            ctx = daemon.ctx
            ch = ctx.channels.add_channel(
                kind="webhook",
                name="Phone Approval Hook",
                agent_id="root",
                config={"url": "http://127.0.0.1:9999/unused", "allow_approvals": True},
                secrets={"webhook_secret": wh_secret},
                allowed_senders=["phone_owner_1"],
            )
            channel_id = ch["channel_id"]

            # Create a task and put it in awaiting_approval
            task = ctx.delegation.create_task(
                goal="Release v2.0 to production",
                created_by="root",
                assignee_agent="root",
            )
            task_id = task["task_id"]
            with ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE tasks SET status = 'awaiting_approval', approval_prompt = ? WHERE task_id = ?",
                    ("Approve production release?", task_id),
                )
            self.assertEqual(ctx.delegation.get_task(task_id)["status"], "awaiting_approval")

            # 1. Bad HMAC signature -> 403
            payload_bytes = json.dumps(
                {"sender_id": "phone_owner_1", "text": f"/approve {task_id}"}
            ).encode("utf-8")
            bad_status, _, _ = daemon.request(
                "POST",
                f"/v1/channels/webhook/{channel_id}",
                body=payload_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-AIOS-Signature": "sha256=0000000000000000000000000000000000000000000000000000000000000000",
                },
            )
            self.assertEqual(bad_status, 403)
            self.assertEqual(ctx.delegation.get_task(task_id)["status"], "awaiting_approval")

            # 2. Valid HMAC signature but unknown sender -> 403
            stranger_bytes = json.dumps(
                {"sender_id": "unknown_attacker", "text": f"/approve {task_id}"}
            ).encode("utf-8")
            stranger_sig = compute_hmac_sha256_signature(stranger_bytes, wh_secret)
            stranger_status, _, _ = daemon.request(
                "POST",
                f"/v1/channels/webhook/{channel_id}",
                body=stranger_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-AIOS-Signature": stranger_sig,
                },
            )
            self.assertEqual(stranger_status, 403)
            self.assertEqual(ctx.delegation.get_task(task_id)["status"], "awaiting_approval")

            # 3. Valid HMAC signature + allowlisted sender -> 200 and task approved!
            good_sig = compute_hmac_sha256_signature(payload_bytes, wh_secret)
            good_status, good_text, data = daemon.request(
                "POST",
                f"/v1/channels/webhook/{channel_id}",
                body=payload_bytes,
                headers={
                    "Content-Type": "application/json",
                    "X-AIOS-Signature": good_sig,
                },
            )
            self.assertEqual(good_status, 200, good_text)
            self.assertEqual(data["handled"], "approval")
            self.assertEqual(data["action"], "approve")
            self.assertEqual(data["target_id"], task_id)

            updated_task = ctx.delegation.get_task(task_id)
            self.assertEqual(updated_task["status"], "assigned")

            # 4. Telegram secret token inbound verification
            tg_secret = "tg-webhook-token-xyz"
            tg = ctx.channels.add_channel(
                kind="telegram",
                name="TG Inbound",
                secrets={"bot_token": "999:tok", "secret_token": tg_secret},
                allowed_senders=["777001"],
            )
            tg_update = json.dumps(
                {"message": {"from": {"id": 777001}, "text": "Summarize daily metrics"}}
            ).encode("utf-8")
            tg_bad_status, _, _ = daemon.request(
                "POST",
                f"/v1/channels/webhook/{tg['channel_id']}",
                body=tg_update,
                headers={
                    "Content-Type": "application/json",
                    "X-Telegram-Bot-Api-Secret-Token": "wrong-token",
                },
            )
            self.assertEqual(tg_bad_status, 403)

            tg_good_status, tg_good_text, tg_good_data = daemon.request(
                "POST",
                f"/v1/channels/webhook/{tg['channel_id']}",
                body=tg_update,
                headers={
                    "Content-Type": "application/json",
                    "X-Telegram-Bot-Api-Secret-Token": tg_secret,
                },
            )
            self.assertEqual(tg_good_status, 200, tg_good_text)
            self.assertEqual(tg_good_data["handled"], "message")

    def test_trigger_manager_bus_event_webhook_and_file_watch_confinement(self) -> None:
        with _LiveDaemon(self.config, token=self.root_token) as daemon:
            ctx = daemon.ctx
            dispatcher = CommandDispatcher(ctx)

            # 1. bus_event trigger dispatching task.create
            add_res = dispatcher.dispatch(
                "trigger.add",
                {
                    "trigger_id": "trg_deploy_alert",
                    "name": "Deploy Alert Task",
                    "kind": "bus_event",
                    "condition": {"topic": "deploy.*", "match": {"env": "prod"}},
                    "action": {
                        "command": "task.create",
                        "args": {"goal": "Investigate prod deploy alert"},
                    },
                },
                agent_id="root",
            )
            self.assertTrue(add_res.ok, add_res.error)
            self.assertEqual(add_res.data["fire_count"], 0)

            # Non-matching event should not fire
            no_fire = ctx.triggers.evaluate_event("deploy.failed", {"env": "staging"})
            self.assertEqual(no_fire, [])

            # Matching event fires real task.create and increments fire_count
            fired = ctx.triggers.evaluate_event("deploy.failed", {"env": "prod"})
            self.assertEqual(len(fired), 1)
            self.assertTrue(fired[0]["fired"])
            self.assertEqual(fired[0]["fire_count"], 1)
            self.assertIsNotNone(fired[0]["last_fired_at"])
            self.assertTrue(fired[0]["action_result"]["ok"])
            created_task_id = fired[0]["action_result"]["data"]["task_id"]
            self.assertEqual(
                ctx.delegation.get_task(created_task_id)["goal"],
                "Investigate prod deploy alert",
            )

            # 2. webhook trigger fired via trigger.fire command
            wh_trig = ctx.triggers.add_trigger(
                name="Webhook Memory Marker",
                kind="webhook",
                condition={"event": "github.push"},
                action={
                    "command": "memory.set",
                    "args": {"namespace": "triggers", "key": "last_push", "value": "ok"},
                },
            )
            fire_res = dispatcher.dispatch(
                "trigger.fire",
                {"trigger_id": wh_trig["trigger_id"], "event_payload": {"ref": "main"}},
                agent_id="root",
            )
            self.assertTrue(fire_res.ok, fire_res.error)
            self.assertEqual(fire_res.data["fire_count"], 1)
            kv_res = dispatcher.dispatch(
                "memory.get",
                {"namespace": "triggers", "key": "last_push"},
                agent_id="root",
            )
            self.assertTrue(kv_res.ok, kv_res.error)
            self.assertEqual(kv_res.data["value"], "ok")

            # 3. GET /v1/triggers HTTP endpoint
            status, raw_text, body = daemon.request(
                "GET",
                "/v1/triggers",
                headers={"X-AIOS-Token": self.root_token},
            )
            self.assertEqual(status, 200, raw_text)
            self.assertEqual(len(body["triggers"]), 2)

            # 4. disable -> fire rejected -> enable -> rm
            dis_res = dispatcher.dispatch("trigger.disable", {"trigger_id": wh_trig["trigger_id"]}, agent_id="root")
            self.assertTrue(dis_res.ok)
            self.assertFalse(dis_res.data["enabled"])

            disabled_fire = dispatcher.dispatch("trigger.fire", {"trigger_id": wh_trig["trigger_id"]}, agent_id="root")
            self.assertFalse(disabled_fire.ok)

            en_res = dispatcher.dispatch("trigger.enable", {"trigger_id": wh_trig["trigger_id"]}, agent_id="root")
            self.assertTrue(en_res.ok)
            self.assertTrue(en_res.data["enabled"])

            # 5. file_watch workspace confinement
            ok_watch = ctx.triggers.add_trigger(
                name="Watch Reports",
                kind="file_watch",
                condition={"path": "reports/daily.txt"},
                action={"command": "task.create", "args": {"goal": "Process report"}},
            )
            self.assertIn("resolved_path", ok_watch["condition"])

            with self.assertRaises((PolicyDeniedError, UsageError)):
                ctx.triggers.add_trigger(
                    name="Escape Workspace",
                    kind="file_watch",
                    condition={"path": "../../etc/passwd"},
                    action={"command": "task.create", "args": {"goal": "Should fail"}},
                )

            rm_res = dispatcher.dispatch("trigger.rm", {"trigger_id": wh_trig["trigger_id"]}, agent_id="root")
            self.assertTrue(rm_res.ok)
            self.assertTrue(rm_res.data["removed"])

    def test_cross_tenant_approval_escalation_and_wildcard_rejected(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            ctx.agents.register("agent-a", "Agent A", "worker")
            ctx.agents.register("agent-b", "Agent B", "worker")

            # 1. Non-root agent cannot set allow_approvals=True
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.add_channel(
                    kind="webhook",
                    name="Agent A Escalation",
                    agent_id="agent-a",
                    config={"url": "http://127.0.0.1:9999/a", "allow_approvals": True},
                    secrets={"webhook_secret": "sec-a"},
                    allowed_senders=["user-a"],
                    created_by="agent-a",
                )

            # Create a task owned by agent-b awaiting approval
            task_b = ctx.delegation.create_task(
                goal="Agent B sensitive action",
                created_by="agent-b",
                assignee_agent="agent-b",
            )
            task_b_id = task_b["task_id"]
            with ctx.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE tasks SET status = 'awaiting_approval' WHERE task_id = ?",
                    (task_b_id,),
                )

            # 2. Root channel WITHOUT allow_approvals=True must reject /approve
            root_no_opt = ctx.channels.add_channel(
                kind="webhook",
                name="Root Default",
                agent_id="root",
                config={"url": "http://127.0.0.1:9999/root"},
                secrets={"webhook_secret": "sec-root"},
                allowed_senders=["owner"],
                created_by="root",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.handle_inbound(
                    channel_id=root_no_opt["channel_id"],
                    sender_id="owner",
                    text=f"/approve {task_b_id}",
                    verified=True,
                )
            self.assertEqual(ctx.delegation.get_task(task_b_id)["status"], "awaiting_approval")

            # 3. Root channel with allow_approvals=True but wildcard '*' in allowed_senders must reject /approve
            root_wild = ctx.channels.add_channel(
                kind="webhook",
                name="Root Wildcard",
                agent_id="root",
                config={"url": "http://127.0.0.1:9999/wild", "allow_approvals": True},
                secrets={"webhook_secret": "sec-wild"},
                allowed_senders=["*"],
                created_by="root",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.handle_inbound(
                    channel_id=root_wild["channel_id"],
                    sender_id="anyone",
                    text=f"/approve {task_b_id}",
                    verified=True,
                )
            self.assertEqual(ctx.delegation.get_task(task_b_id)["status"], "awaiting_approval")

            # 4. Agent-a channel routes /approve as agent-a (NOT root), so DelegationEngine denies cross-tenant approval
            ch_a = ctx.channels.add_channel(
                kind="webhook",
                name="Agent A Hook",
                agent_id="agent-a",
                config={"url": "http://127.0.0.1:9999/a"},
                secrets={"webhook_secret": "sec-a"},
                allowed_senders=["user-a"],
                created_by="agent-a",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.handle_inbound(
                    channel_id=ch_a["channel_id"],
                    sender_id="user-a",
                    text=f"/approve {task_b_id}",
                    verified=True,
                )
            self.assertEqual(ctx.delegation.get_task(task_b_id)["status"], "awaiting_approval")
        finally:
            ctx.store.close()

    def test_ssrf_protection_http_adapters_redirects_and_smtp(self) -> None:
        mock = _MockCaptureServer()
        # Local server that always returns 302 redirect
        class _RedirectHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()

            def log_message(self, format: str, *args: Any) -> None:
                return

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), _RedirectHandler)
        redir_port = redir_srv.server_address[1]
        redir_thread = threading.Thread(target=redir_srv.serve_forever, daemon=True)
        redir_thread.start()

        ctx = build_kernel(self.config, enable_browser=False)
        try:
            # 1. Cloud metadata IP unconditionally blocked even for root (HTTP + SMTP)
            wh_meta = ctx.channels.add_channel(
                kind="webhook",
                name="Metadata Webhook",
                config={"url": "http://169.254.169.254/latest/meta-data/"},
                created_by="root",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.send_message(wh_meta["channel_id"], "ops", "ssrf probe")

            email_meta = ctx.channels.add_channel(
                kind="email",
                name="Metadata SMTP",
                config={"smtp_host": "169.254.169.254", "smtp_port": 25, "use_tls": False},
                created_by="root",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.send_message(email_meta["channel_id"], "victim@example.com", "ssrf probe")
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.test_channel(email_meta["channel_id"])

            # 2. Non-root agent with allow_private_network=False is blocked from 127.0.0.1 HTTP & SMTP
            ctx.agents.register("agent-nopriv", "No Private Net", "worker")
            pol = ctx.policy.get_policy("agent-nopriv")
            pol.allow_private_network = False
            ctx.policy.set_policy(pol)

            wh_priv = ctx.channels.add_channel(
                kind="webhook",
                name="Private HTTP",
                agent_id="agent-nopriv",
                config={"url": f"{mock.base_url}/hook"},
                created_by="root",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.send_message(wh_priv["channel_id"], "ops", "blocked", caller_agent="agent-nopriv")

            email_priv = ctx.channels.add_channel(
                kind="email",
                name="Private SMTP",
                agent_id="agent-nopriv",
                config={"smtp_host": "127.0.0.1", "smtp_port": 2525, "use_tls": False},
                created_by="root",
            )
            with self.assertRaises(PolicyDeniedError):
                ctx.channels.send_message(
                    email_priv["channel_id"],
                    "dest@example.com",
                    "blocked",
                    caller_agent="agent-nopriv",
                )

            # 3. Redirects are disabled (never auto-followed to metadata)
            wh_redir = ctx.channels.add_channel(
                kind="webhook",
                name="Redirect Hook",
                config={"url": f"http://127.0.0.1:{redir_port}/redir"},
                created_by="root",
            )
            with self.assertRaises(ProviderError):
                ctx.channels.send_message(wh_redir["channel_id"], "ops", "no redirect")
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            redir_thread.join(timeout=2.0)
            mock.close()
            ctx.store.close()

    def test_webhook_replay_protection_and_timestamp_windows(self) -> None:
        # 1. SlackAdapter 300s timestamp window check
        slack_secret = "slack-signing-secret-xyz"
        slack = SlackAdapter(config={}, secrets={"signing_secret": slack_secret})
        body = b'{"event":{"user":"U1","text":"hello"}}'

        fresh_ts = str(int(time.time()))
        fresh_sig = "v0=" + hmac.new(
            slack_secret.encode("utf-8"),
            b"v0:" + fresh_ts.encode("utf-8") + b":" + body,
            hashlib.sha256,
        ).hexdigest()
        self.assertTrue(
            slack.verify_inbound(
                {"X-Slack-Signature": fresh_sig, "X-Slack-Request-Timestamp": fresh_ts},
                body,
                slack_secret,
            )
        )

        stale_ts = str(int(time.time()) - 600)
        stale_sig = "v0=" + hmac.new(
            slack_secret.encode("utf-8"),
            b"v0:" + stale_ts.encode("utf-8") + b":" + body,
            hashlib.sha256,
        ).hexdigest()
        self.assertFalse(
            slack.verify_inbound(
                {"X-Slack-Signature": stale_sig, "X-Slack-Request-Timestamp": stale_ts},
                body,
                slack_secret,
            )
        )
        self.assertFalse(
            slack.verify_inbound(
                {"X-Slack-Signature": fresh_sig, "X-Slack-Request-Timestamp": "not-a-number"},
                body,
                slack_secret,
            )
        )

        # 2. X-AIOS-Timestamp + replay cache on live daemon
        wh_secret = "replay-test-secret-999"
        with _LiveDaemon(self.config, token=self.root_token) as daemon:
            ctx = daemon.ctx
            ch = ctx.channels.add_channel(
                kind="webhook",
                name="Replay Guard Hook",
                agent_id="root",
                config={"url": "http://127.0.0.1:9999/unused"},
                secrets={"webhook_secret": wh_secret},
                allowed_senders=["alice"],
            )
            cid = ch["channel_id"]
            payload = json.dumps({"sender_id": "alice", "text": "Run report"}).encode("utf-8")

            # Stale X-AIOS-Timestamp -> 403
            old_ts = str(int(time.time()) - 600)
            old_sig = compute_hmac_sha256_signature(payload, wh_secret, timestamp=old_ts)
            st_stale, _, _ = daemon.request(
                "POST",
                f"/v1/channels/webhook/{cid}",
                body=payload,
                headers={
                    "Content-Type": "application/json",
                    "X-AIOS-Timestamp": old_ts,
                    "X-AIOS-Signature": old_sig,
                },
            )
            self.assertEqual(st_stale, 403)

            # Fresh X-AIOS-Timestamp -> 200 on first delivery, 403 on replay
            now_ts = str(int(time.time()))
            good_sig = compute_hmac_sha256_signature(payload, wh_secret, timestamp=now_ts)
            hdrs = {
                "Content-Type": "application/json",
                "X-AIOS-Timestamp": now_ts,
                "X-AIOS-Signature": good_sig,
            }
            st_first, txt_first, _ = daemon.request("POST", f"/v1/channels/webhook/{cid}", body=payload, headers=hdrs)
            self.assertEqual(st_first, 200, txt_first)

            st_replay, _, _ = daemon.request("POST", f"/v1/channels/webhook/{cid}", body=payload, headers=hdrs)
            self.assertEqual(st_replay, 403)

    def test_webhook_url_and_sensitive_headers_encrypted_and_redacted(self) -> None:
        mock = _MockCaptureServer()
        secret_webhook_url = f"{mock.base_url}/secret-hook-path-xyz987"
        secret_auth = "Bearer top-secret-bearer-token-42"
        secret_api_key = "x-api-key-secret-value-99"

        with _LiveDaemon(self.config, token=self.root_token) as daemon:
            ctx = daemon.ctx
            try:
                ch = ctx.channels.add_channel(
                    kind="webhook",
                    name="Secret Config Hook",
                    agent_id="root",
                    config={
                        "webhook_url": secret_webhook_url,
                        "headers": {
                            "Authorization": secret_auth,
                            "X-API-Key": secret_api_key,
                            "X-Public-Header": "visible-ok",
                        },
                    },
                    allowed_senders=["ops"],
                )
                cid = ch["channel_id"]

                # 1. Raw SQLite row must not contain plaintext webhook_url or secret headers
                conn = sqlite3.connect(str(self.config.db_path))
                try:
                    raw_row = conn.execute("SELECT * FROM channels WHERE channel_id = ?", (cid,)).fetchone()
                    joined = " ".join(str(c) for c in raw_row if c is not None)
                    self.assertNotIn(secret_webhook_url, joined)
                    self.assertNotIn(secret_auth, joined)
                    self.assertNotIn(secret_api_key, joined)
                finally:
                    conn.close()

                # 2. GET /v1/channels must not expose webhook_url or secret headers, but keeps public header
                status, raw_text, body = daemon.request(
                    "GET",
                    "/v1/channels",
                    headers={"X-AIOS-Token": self.root_token},
                )
                self.assertEqual(status, 200, raw_text)
                self.assertNotIn(secret_webhook_url, raw_text)
                self.assertNotIn(secret_auth, raw_text)
                self.assertNotIn(secret_api_key, raw_text)
                self.assertEqual(body["channels"][0]["config"]["headers"]["X-Public-Header"], "visible-ok")

                # 3. Outbound send_message still delivers using decrypted webhook_url and secret headers
                res = ctx.channels.send_message(cid, "ops", "Hello encrypted headers")
                self.assertTrue(res["delivery"]["ok"])
                self.assertEqual(len(mock.requests), 1)
                self.assertEqual(mock.requests[0]["path"], "/secret-hook-path-xyz987")
                self.assertEqual(mock.requests[0]["headers"].get("authorization"), secret_auth)
                self.assertEqual(mock.requests[0]["headers"].get("x-api-key"), secret_api_key)
                self.assertEqual(mock.requests[0]["headers"].get("x-public-header"), "visible-ok")
            finally:
                mock.close()

    def test_automatic_trigger_wiring_symlink_guard_and_failed_dispatch(self) -> None:
        ctx = build_kernel(self.config, enable_browser=False)
        try:
            dispatcher = CommandDispatcher(ctx)
            # 1. Bus publish automatically evaluates bus_event triggers
            bus_trg = ctx.triggers.add_trigger(
                name="Auto Bus Trigger",
                kind="bus_event",
                condition={"topic": "order.created", "match": {"tier": "vip"}},
                action={
                    "command": "memory.set",
                    "args": {"namespace": "auto_trg", "key": "vip_seen", "value": "yes"},
                },
            )
            ctx.bus.publish("order.created", {"tier": "vip"})
            self.assertEqual(ctx.triggers.get_trigger(bus_trg["trigger_id"])["fire_count"], 1)
            kv_vip = dispatcher.dispatch("memory.get", {"namespace": "auto_trg", "key": "vip_seen"}, agent_id="root")
            self.assertTrue(kv_vip.ok, kv_vip.error)
            self.assertEqual(kv_vip.data["value"], "yes")

            # 2. Inbound channel webhook automatically evaluates webhook triggers
            ch = ctx.channels.add_channel(
                kind="webhook",
                name="Auto WH Channel",
                agent_id="root",
                config={"url": "http://127.0.0.1:9999/unused"},
                secrets={"webhook_secret": "auto-wh-sec"},
                allowed_senders=["bot1"],
            )
            wh_trg = ctx.triggers.add_trigger(
                name="Auto Webhook Trigger",
                kind="webhook",
                condition={"channel_id": ch["channel_id"]},
                action={
                    "command": "memory.set",
                    "args": {"namespace": "auto_trg", "key": "wh_seen", "value": "yes"},
                },
            )
            ctx.channels.handle_inbound(
                channel_id=ch["channel_id"],
                sender_id="bot1",
                text="ping from webhook",
                verified=True,
            )
            self.assertEqual(ctx.triggers.get_trigger(wh_trg["trigger_id"])["fire_count"], 1)
            kv_wh = dispatcher.dispatch("memory.get", {"namespace": "auto_trg", "key": "wh_seen"}, agent_id="root")
            self.assertTrue(kv_wh.ok, kv_wh.error)
            self.assertEqual(kv_wh.data["value"], "yes")

            # 3. Cron trigger polling
            cron_trg = ctx.triggers.add_trigger(
                name="Cron Interval Trigger",
                kind="cron",
                condition={"interval_s": 1},
                action={
                    "command": "memory.set",
                    "args": {"namespace": "auto_trg", "key": "cron_seen", "value": "yes"},
                },
            )
            cron_res = ctx.triggers.poll_cron_triggers()
            self.assertEqual(len(cron_res), 1)
            self.assertTrue(cron_res[0]["fired"])
            self.assertEqual(ctx.triggers.get_trigger(cron_trg["trigger_id"])["fire_count"], 1)

            # 4. file_watch polling + symlink swap protection
            fw_trg = ctx.triggers.add_trigger(
                name="File Watch Trigger",
                kind="file_watch",
                condition={"path": "watch_dir/signal.txt"},
                action={
                    "command": "memory.set",
                    "args": {"namespace": "auto_trg", "key": "fw_seen", "value": "yes"},
                },
            )
            watched_path = Path(fw_trg["condition"]["resolved_path"])
            watched_path.parent.mkdir(parents=True, exist_ok=True)
            watched_path.write_text("hello", encoding="utf-8")

            fw_res = ctx.triggers.poll_file_watch_triggers()
            self.assertEqual(len(fw_res), 1)
            self.assertTrue(fw_res[0]["fired"])
            self.assertEqual(ctx.triggers.get_trigger(fw_trg["trigger_id"])["fire_count"], 1)

            # Swap watched file with a symlink escaping the workspace -> must be blocked on poll!
            watched_path.unlink()
            os.symlink("/etc/hostname", watched_path)
            fw_swap_res = ctx.triggers.poll_file_watch_triggers()
            self.assertEqual(len(fw_swap_res), 1)
            self.assertFalse(fw_swap_res[0]["fired"])
            self.assertIn("error", fw_swap_res[0])
            self.assertEqual(ctx.triggers.get_trigger(fw_trg["trigger_id"])["fire_count"], 1)

            # 5. Failed action dispatch surfaces error instead of silently returning fired=True
            bad_trg = ctx.triggers.add_trigger(
                name="Failing Trigger",
                kind="webhook",
                condition={"event": "fail.test"},
                action={
                    "command": "agent.register",
                    "args": {"agent_id": "root", "name": "Dup Root", "role": "admin"},
                },
            )
            with self.assertRaises(AIOSError):
                ctx.triggers.fire_trigger(bad_trg["trigger_id"], caller_agent="root")
            self.assertEqual(ctx.triggers.get_trigger(bad_trg["trigger_id"])["fire_count"], 0)
        finally:
            ctx.store.close()

    def test_webhook_endpoint_body_size_cap_returns_413(self) -> None:
        wh_secret = "size-cap-secret"
        with _LiveDaemon(self.config, token=self.root_token) as daemon:
            ctx = daemon.ctx
            ch = ctx.channels.add_channel(
                kind="webhook",
                name="Size Cap Hook",
                agent_id="root",
                config={"url": "http://127.0.0.1:9999/unused"},
                secrets={"webhook_secret": wh_secret},
                allowed_senders=["alice"],
            )
            oversized = b"x" * (1024 * 1024 + 64)
            status, _, _ = daemon.request(
                "POST",
                f"/v1/channels/webhook/{ch['channel_id']}",
                body=oversized,
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(status, 413)


if __name__ == "__main__":
    unittest.main()
