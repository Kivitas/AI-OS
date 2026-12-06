# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from click.testing import CliRunner

from aios.cli.main import cli
from aios.core.config import AIOSConfig
from aios.core.errors import ProviderError, UsageError
from aios.kernel.context import _make_brain_embed_fn, build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy
from aios.providers.anthropic import AnthropicAdapter
from aios.providers.openai_compat import OpenAICompatAdapter
from aios.providers.presets import PROVIDER_PRESETS, get_preset, is_local_provider, list_presets
from aios.providers.service import ProviderManager
from aios.routing.router import ROUTING_TIERS


class _MockWaveAState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: list[dict[str, Any]] = []
        self.fail_paths: dict[str, int] = {}

    def record(self, method: str, path: str, headers: dict[str, str], body: Any) -> None:
        with self.lock:
            self.requests.append(
                {
                    "method": method,
                    "path": path,
                    "headers": {k.lower(): v for k, v in headers.items()},
                    "body": body,
                }
            )

    def count_posts(self, suffix: str) -> int:
        with self.lock:
            return sum(1 for r in self.requests if r["method"] == "POST" and r["path"].endswith(suffix))


def _make_mock_handler(state: _MockWaveAState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            state.record("GET", path, dict(self.headers.items()), None)

            catalog_by_path: dict[str, dict[str, Any]] = {
                "/qwen/v1/models": {
                    "object": "list",
                    "data": [
                        {"id": "qwen-max", "object": "model"},
                        {"id": "text-embedding-v3", "object": "model"},
                    ],
                },
                "/mistral/v1/models": {
                    "object": "list",
                    "data": [
                        {"id": "mistral-large-latest", "object": "model"},
                        {"id": "mistral-embed", "object": "model"},
                    ],
                },
                "/nvidia/v1/models": {
                    "object": "list",
                    "data": [
                        {"id": "meta/llama-3.3-70b-instruct", "object": "model"},
                        {"id": "nvidia/nv-embedqa-e5-v5", "object": "model"},
                    ],
                },
                "/custom/v1/models": {
                    "object": "list",
                    "data": [
                        {"id": "hermes-3-llama-3.1-8b", "object": "model"},
                        {"id": "nomic-embed-text", "object": "model"},
                    ],
                },
                "/google/v1beta/models": {
                    "models": [
                        {
                            "name": "models/gemini-2.5-pro",
                            "displayName": "Gemini 2.5 Pro",
                            "inputTokenLimit": 1000000,
                            "supportedGenerationMethods": ["generateContent"],
                        },
                        {
                            "name": "models/text-embedding-004",
                            "displayName": "Text Embedding 004",
                            "inputTokenLimit": 2048,
                            "supportedGenerationMethods": ["embedContent", "batchEmbedContents"],
                        },
                    ]
                },
            }

            if path == "/redirect-meta/v1/models":
                self.send_response(302)
                self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
                self.end_headers()
                return

            if path == "/redirect-cross-host/v1/models":
                self.send_response(302)
                self.send_header("Location", "http://evil.example.com/v1/models")
                self.end_headers()
                return

            if path == "/echo-key-error/v1/models":
                auth = self.headers.get("Authorization", "")
                self._send_json(
                    401,
                    {"error": {"message": f"Invalid token provided: {auth}"}},
                )
                return

            if path in catalog_by_path:
                self._send_json(200, catalog_by_path[path])
                return

            self._send_json(404, {"error": {"message": f"Unknown GET path {path}"}})

        def do_POST(self) -> None:
            path = urlparse(self.path).path
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except ValueError:
                body = {}
            state.record("POST", path, dict(self.headers.items()), body)

            for prefix, status_code in state.fail_paths.items():
                if path.startswith(prefix):
                    self._send_json(status_code, {"error": {"message": f"Injected HTTP {status_code}"}})
                    return

            if path.endswith("/embeddings"):
                inputs = body.get("input") or []
                if isinstance(inputs, str):
                    inputs = [inputs]
                # Return items in reverse order to verify index sorting in OpenAICompatAdapter.embed()
                items = []
                for idx, txt in enumerate(inputs):
                    length_val = float(len(str(txt)))
                    items.append(
                        {
                            "object": "embedding",
                            "index": idx,
                            "embedding": [round(length_val / 100.0, 4), float(idx + 1), 0.5, 0.25],
                        }
                    )
                items.reverse()
                self._send_json(
                    200,
                    {
                        "object": "list",
                        "model": body.get("model", "text-embedding-3-small"),
                        "data": items,
                        "usage": {"prompt_tokens": len(inputs) * 5, "total_tokens": len(inputs) * 5},
                    },
                )
                return

            if path.startswith("/google/v1beta/models/") and path.endswith(":embedContent"):
                parts = ((body.get("content") or {}).get("parts") or [{}])
                text = str(parts[0].get("text") or "")
                self._send_json(
                    200,
                    {
                        "embedding": {
                            "values": [0.11, 0.22, round(len(text) / 10.0, 4)],
                        }
                    },
                )
                return

            if path.startswith("/google/v1beta/models/") and path.endswith(":batchEmbedContents"):
                reqs = body.get("requests") or []
                embs = []
                for idx, req_item in enumerate(reqs):
                    parts = ((req_item.get("content") or {}).get("parts") or [{}])
                    text = str(parts[0].get("text") or "")
                    embs.append({"values": [float(idx + 1) * 0.1, round(len(text) / 10.0, 4), 0.99]})
                self._send_json(200, {"embeddings": embs})
                return

            self._send_json(404, {"error": {"message": f"Unknown POST path {path}"}})

    return Handler


class TestV4WaveAProviders(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp_dir.name)
        self.state = _MockWaveAState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_mock_handler(self.state))
        host, port = self.server.server_address
        self.base_url = f"http://{host}:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)
        self.tmp_dir.cleanup()

    def _make_kernel(self, subdir: str):
        cfg = AIOSConfig(home_dir=self.tmp_path / subdir)
        ctx = build_kernel(cfg, enable_browser=False)
        dispatcher = CommandDispatcher(ctx)
        return cfg, ctx, dispatcher

    def test_1_exact_eight_presets_and_removed_legacy_presets(self) -> None:
        expected = [
            "anthropic",
            "openai",
            "google",
            "qwen",
            "openrouter",
            "mistral",
            "nvidia",
            "custom",
        ]
        self.assertEqual(list_presets(), expected)
        self.assertEqual(len(PROVIDER_PRESETS), 8)

        removed = ["xai", "groq", "deepseek", "together", "ollama", "vllm", "lmstudio", "gemini"]
        for legacy in removed:
            self.assertNotIn(legacy, PROVIDER_PRESETS)
            self.assertIsNone(get_preset(legacy))

        self.assertEqual(PROVIDER_PRESETS["anthropic"]["kind"], "anthropic")
        self.assertEqual(PROVIDER_PRESETS["anthropic"]["base_url"], "https://api.anthropic.com")
        self.assertEqual(PROVIDER_PRESETS["openai"]["kind"], "openai_compat")
        self.assertEqual(PROVIDER_PRESETS["openai"]["base_url"], "https://api.openai.com/v1")
        self.assertEqual(PROVIDER_PRESETS["google"]["kind"], "gemini")
        self.assertEqual(PROVIDER_PRESETS["google"]["base_url"], "https://generativelanguage.googleapis.com")
        self.assertEqual(
            PROVIDER_PRESETS["qwen"]["base_url"],
            "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
        )
        self.assertIn(
            "https://dashscope.aliyuncs.com/compatible-mode/v1",
            PROVIDER_PRESETS["qwen"]["description"],
        )
        self.assertEqual(
            PROVIDER_PRESETS["qwen"]["alt_base_urls"]["china"],
            "https://dashscope.aliyuncs.com/compatible-mode/v1",
        )
        self.assertEqual(PROVIDER_PRESETS["openrouter"]["base_url"], "https://openrouter.ai/api/v1")
        self.assertEqual(PROVIDER_PRESETS["mistral"]["base_url"], "https://api.mistral.ai/v1")
        self.assertEqual(PROVIDER_PRESETS["nvidia"]["base_url"], "https://integrate.api.nvidia.com/v1")
        self.assertEqual(PROVIDER_PRESETS["custom"]["kind"], "openai_compat")
        self.assertEqual(PROVIDER_PRESETS["custom"]["base_url"], "")
        self.assertFalse(PROVIDER_PRESETS["custom"]["is_local"])
        self.assertFalse(is_local_provider("custom", "https://remote.example.com/v1"))
        self.assertTrue(is_local_provider("custom", "http://127.0.0.1:11434/v1"))

        # Verify `provider.presets` kernel command returns the exact 8 presets cleanly
        _cfg, ctx, dispatcher = self._make_kernel("presets_cmd")
        try:
            res = dispatcher.dispatch("provider.presets", {})
            self.assertTrue(res.ok, res.error)
            preset_ids = [p["provider_id"] for p in res.data["presets"]]
            self.assertEqual(preset_ids, expected)
        finally:
            ctx.store.close()

    def test_2_live_models_sync_for_qwen_mistral_nvidia_custom_and_google(self) -> None:
        _cfg, ctx, dispatcher = self._make_kernel("live_sync")
        try:
            ctx.providers.add_provider("qwen", base_url=f"{self.base_url}/qwen/v1", api_key="sk-qwen")
            ctx.providers.add_provider("mistral", base_url=f"{self.base_url}/mistral/v1", api_key="sk-mistral")
            ctx.providers.add_provider("nvidia", base_url=f"{self.base_url}/nvidia/v1", api_key="sk-nvidia")
            ctx.providers.add_provider("custom", base_url=f"{self.base_url}/custom/v1", requires_key=False)
            ctx.providers.add_provider("google", base_url=f"{self.base_url}/google", api_key="gem-key")

            sync_res = ctx.providers.sync_models()
            self.assertEqual(sync_res["total_models"], 10)
            for pid in ("qwen", "mistral", "nvidia", "custom", "google"):
                self.assertEqual(sync_res["providers"][pid]["live_fetched"], 2)
                self.assertIsNone(sync_res["providers"][pid]["live_error"])

            embed_models = ctx.providers.list_models(embeddings_only=True)
            embed_specs = {m["spec"] for m in embed_models}
            self.assertEqual(
                embed_specs,
                {
                    "qwen:text-embedding-v3",
                    "mistral:mistral-embed",
                    "nvidia:nvidia/nv-embedqa-e5-v5",
                    "custom:nomic-embed-text",
                    "google:text-embedding-004",
                },
            )
            for m in embed_models:
                self.assertTrue(m["supports_embeddings"])

            # Verify model.list command exposes embeddings_only filter
            res_cmd = dispatcher.dispatch("model.list", {"embeddings_only": True})
            self.assertTrue(res_cmd.ok, res_cmd.error)
            self.assertEqual(len(res_cmd.data["models"]), 5)
        finally:
            ctx.store.close()

    def test_3_embeddings_openai_compat_gemini_cache_and_embed_tier(self) -> None:
        cfg, ctx, dispatcher = self._make_kernel("embeddings_e2e")
        try:
            self.assertIn("embed", ROUTING_TIERS)

            ctx.providers.add_provider("qwen", base_url=f"{self.base_url}/qwen/v1", api_key="sk-qwen")
            ctx.providers.add_provider("google", base_url=f"{self.base_url}/google", api_key="gem-secret-key")
            ctx.providers.sync_models()

            # 1) OpenAI-compat batch embeddings + index ordering + SHA-256 content-hash cache
            res1 = ctx.providers.embed(
                ["alpha", "beta", "alpha"],
                provider_id="qwen",
                model_id="text-embedding-v3",
            )
            self.assertFalse(res1["fallback"])
            self.assertEqual(res1["provider_id"], "qwen")
            self.assertEqual(res1["model_id"], "text-embedding-v3")
            self.assertEqual(res1["count"], 3)
            self.assertEqual(res1["dimensions"], 4)
            # "alpha" deduplicated within same batch: 2 unique computed, 0 prior cache hits
            self.assertEqual(res1["computed"], 2)
            self.assertEqual(res1["cached"], 0)
            self.assertEqual(res1["vectors"][0], res1["vectors"][2])
            self.assertNotEqual(res1["vectors"][0], res1["vectors"][1])
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), 1)

            # Second identical call hits in-memory SHA-256 cache with 0 upstream requests
            res2 = ctx.providers.embed(
                ["alpha", "beta"],
                provider_id="qwen",
                model_id="text-embedding-v3",
            )
            self.assertEqual(res2["cached"], 2)
            self.assertEqual(res2["computed"], 0)
            self.assertEqual(res2["vectors"][0], res1["vectors"][0])
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), 1)

            # Fresh ProviderManager instance hits persistent SQLite embedding_cache
            fresh_mgr = ProviderManager(cfg, ctx.store, bus=ctx.bus)
            res3 = fresh_mgr.embed(
                ["alpha"],
                provider_id="qwen",
                model_id="text-embedding-v3",
            )
            self.assertEqual(res3["cached"], 1)
            self.assertEqual(res3["computed"], 0)
            self.assertEqual(res3["vectors"][0], res1["vectors"][0])
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), 1)

            # 2) Gemini single (:embedContent) and batch (:batchEmbedContents) embeddings
            g_single = ctx.providers.embed(
                ["hello gemini"],
                provider_id="google",
                model_id="text-embedding-004",
            )
            self.assertFalse(g_single["fallback"])
            self.assertEqual(g_single["dimensions"], 3)
            self.assertEqual(g_single["vectors"][0], [0.11, 0.22, 1.2])
            self.assertEqual(self.state.count_posts(":embedContent"), 1)

            g_batch = ctx.providers.embed(
                ["first doc", "second document"],
                provider_id="google",
                model_id="text-embedding-004",
            )
            self.assertFalse(g_batch["fallback"])
            self.assertEqual(g_batch["count"], 2)
            self.assertEqual(g_batch["vectors"][0], [0.1, 0.9, 0.99])
            self.assertEqual(g_batch["vectors"][1], [0.2, 1.5, 0.99])
            self.assertEqual(self.state.count_posts(":batchEmbedContents"), 1)

            # 3) Anthropic native adapter raises clear ProviderError on embed()
            anth = AnthropicAdapter(provider_id="anthropic", base_url=self.base_url, api_key="sk-ant")
            with self.assertRaises(ProviderError):
                anth.embed(["hello"], "claude-sonnet-4")

            # 4) First-class `embed` routing tier + `provider.embed` kernel command
            route_res = dispatcher.dispatch(
                "route.set",
                {"agent_id": "root", "tier": "embed", "model": "google:text-embedding-004"},
            )
            self.assertTrue(route_res.ok, route_res.error)
            self.assertEqual(route_res.data["tiers"]["embed"], "google:text-embedding-004")

            cands = ctx.router.resolve_candidates("root", tier="embed")
            self.assertEqual(cands, [("google", "text-embedding-004")])

            cmd_res = dispatcher.dispatch("provider.embed", {"texts": ["routed embed text"]})
            self.assertTrue(cmd_res.ok, cmd_res.error)
            self.assertEqual(cmd_res.data["provider_id"], "google")
            self.assertEqual(cmd_res.data["model_id"], "text-embedding-004")
            self.assertEqual(cmd_res.data["count"], 1)

            # 5) Graceful local fallback when upstream fails
            self.state.fail_paths["/google/"] = 500
            fb_res = ctx.router.embed(
                "root",
                ["fallback offline text"],
                use_cache=False,
                fallback_local=True,
                local_dim=64,
            )
            self.assertTrue(fb_res["fallback"])
            self.assertEqual(fb_res["provider_id"], "local_fallback")
            self.assertEqual(fb_res["dimensions"], 64)
            self.assertEqual(len(fb_res["vectors"][0]), 64)
        finally:
            ctx.store.close()

    def test_4_onboard_non_interactive_local_only_uses_custom_preset(self) -> None:
        home_dir = self.tmp_path / "onboard_home"
        runner = CliRunner()
        result = runner.invoke(
            cli,
            ["onboard", "--non-interactive", "--local-only", "--home", str(home_dir)],
        )
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertIn("custom", result.output)

        cfg = AIOSConfig(home_dir=home_dir)
        ctx = build_kernel(cfg, enable_browser=False)
        try:
            providers = ctx.providers.list_providers()
            self.assertEqual(len(providers), 1)
            self.assertEqual(providers[0]["provider_id"], "custom")
            self.assertEqual(providers[0]["base_url"], "http://127.0.0.1:11434/v1")
            self.assertTrue(providers[0]["local"])
            profile = ctx.router.get_profile("root")
            self.assertTrue(profile["local_only"])
            self.assertEqual(profile["default_model"], "custom:llama3")
        finally:
            ctx.store.close()

    def test_5_local_only_embed_no_cloud_exfil_and_brain_embed_fn(self) -> None:
        _cfg, ctx, _dispatcher = self._make_kernel("local_only_embed")
        try:
            # Register cloud provider (explicitly non-local even though mock runs on 127.0.0.1)
            ctx.providers.add_provider(
                "qwen",
                base_url=f"{self.base_url}/qwen/v1",
                api_key="sk-qwen",
                meta={"local": False},
            )
            ctx.providers.sync_models("qwen")
            ctx.router.set_profile("root", local_only=True)

            before_posts = self.state.count_posts("/qwen/v1/embeddings")
            res = ctx.router.embed(
                "root",
                ["confidential local text"],
                use_cache=False,
                fallback_local=True,
                local_dim=48,
            )
            self.assertTrue(res["fallback"])
            self.assertEqual(res["provider_id"], "local_fallback")
            self.assertEqual(res["dimensions"], 48)
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), before_posts)

            # Even if a local candidate exists and fails with HTTP 500, fallback_local must NEVER hit cloud
            ctx.providers.add_provider(
                "custom",
                base_url=f"{self.base_url}/custom/v1",
                requires_key=False,
                meta={"local": True},
            )
            ctx.providers.sync_models("custom")
            self.state.fail_paths["/custom/"] = 500
            res2 = ctx.router.embed(
                "root",
                ["confidential local text 2"],
                use_cache=False,
                fallback_local=True,
                local_dim=32,
            )
            self.assertTrue(res2["fallback"])
            self.assertEqual(res2["provider_id"], "local_fallback")
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), before_posts)

            # _make_brain_embed_fn must NOT fall back to providers.embed() when router is present
            brain_fn = _make_brain_embed_fn(ctx.router, ctx.providers)
            with self.assertRaises(ProviderError):
                brain_fn(["brain memory entry"])
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), before_posts)
        finally:
            ctx.store.close()

    def test_6_handle_provider_embed_agent_id_and_router_enforcement(self) -> None:
        _cfg, ctx, dispatcher = self._make_kernel("provider_embed_router")
        try:
            ctx.providers.add_provider(
                "qwen",
                base_url=f"{self.base_url}/qwen/v1",
                api_key="sk-qwen",
                meta={"local": False},
            )
            ctx.providers.sync_models("qwen")

            # Create restricted agent with local_only=True (root remains local_only=False)
            ctx.agents.register("agent_local", "Local-only Agent")
            ctx.policy.set_policy(AgentPolicy(agent_id="agent_local", capabilities=["provider.read"]))
            ctx.router.set_profile("agent_local", local_only=True)

            before_posts = self.state.count_posts("/qwen/v1/embeddings")
            res = dispatcher.dispatch(
                "provider.embed",
                {
                    "texts": ["must not leak to cloud"],
                    "provider_id": "qwen",
                    "model_id": "text-embedding-v3",
                    "fallback_local": False,
                },
                agent_id="agent_local",
            )
            self.assertFalse(res.ok)
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), before_posts)

            # Create budget-capped agent and verify BudgetManager.check_budget() is enforced
            ctx.agents.register("agent_broke", "Zero-budget Agent")
            ctx.policy.set_policy(AgentPolicy(agent_id="agent_broke", capabilities=["provider.read"]))
            ctx.budgets.set_budget("agent", "agent_broke", max_usd_total=0.0, hard_stop=True)
            # Record tiny prior spend so total >= max_usd_total triggers BudgetExceededError
            ctx.providers._record_usage(
                agent_id="agent_broke",
                provider_id="qwen",
                model_id="text-embedding-v3",
                tokens_in=10,
                tokens_out=0,
                cost_usd=0.01,
                latency_ms=1.0,
            )
            res_budget = dispatcher.dispatch(
                "provider.embed",
                {
                    "texts": ["over budget text"],
                    "provider_id": "qwen",
                    "model_id": "text-embedding-v3",
                    "fallback_local": False,
                },
                agent_id="agent_broke",
            )
            self.assertFalse(res_budget.ok)
            self.assertIsNotNone(res_budget.error)
            self.assertEqual(res_budget.error.code, "ERR_BUDGET_EXCEEDED")
            self.assertEqual(self.state.count_posts("/qwen/v1/embeddings"), before_posts)
        finally:
            ctx.store.close()

    def test_7_ssrf_url_validation_redirect_blocking_and_api_key_redaction(self) -> None:
        # 1) Exact hostname checks in is_local_provider()
        self.assertFalse(is_local_provider("custom", "https://127.0.0.1.evil.com/v1"))
        self.assertFalse(is_local_provider("custom", "https://evil.com/localhost"))
        self.assertFalse(is_local_provider("custom", "https://localhost.evil.com/v1"))
        self.assertTrue(is_local_provider("custom", "http://127.0.0.1:11434/v1"))
        self.assertTrue(is_local_provider("custom", "http://localhost:11434/v1"))
        self.assertTrue(is_local_provider("custom", "http://[::1]:11434/v1"))

        _cfg, ctx, _dispatcher = self._make_kernel("ssrf_checks")
        try:
            # 2) Reject non-http(s) schemes and cloud metadata IPs in add_provider()
            with self.assertRaises(UsageError):
                ctx.providers.add_provider("bad_file", base_url="file:///etc/passwd")
            with self.assertRaises(UsageError):
                ctx.providers.add_provider("bad_ftp", base_url="ftp://example.com/v1")
            with self.assertRaises(UsageError):
                ctx.providers.add_provider("bad_meta", base_url="http://169.254.169.254/latest/meta-data")

            # 3) Block cross-host and cloud metadata redirects in ProviderAdapter._http_json()
            meta_adapter = OpenAICompatAdapter(
                provider_id="redir_meta",
                base_url=f"{self.base_url}/redirect-meta/v1",
                api_key="sk-test",
                max_retries=0,
            )
            with self.assertRaises(ProviderError) as cm_meta:
                meta_adapter.list_models()
            self.assertIn("redirect blocked", cm_meta.exception.message.lower())

            cross_adapter = OpenAICompatAdapter(
                provider_id="redir_cross",
                base_url=f"{self.base_url}/redirect-cross-host/v1",
                api_key="sk-test",
                max_retries=0,
            )
            with self.assertRaises(ProviderError) as cm_cross:
                cross_adapter.list_models()
            self.assertIn("redirect blocked", cm_cross.exception.message.lower())

            # 4) Redact API key in upstream HTTP error message and details["body"]
            secret_key = "sk-super-secret-leak-99999"
            err_adapter = OpenAICompatAdapter(
                provider_id="echo_err",
                base_url=f"{self.base_url}/echo-key-error/v1",
                api_key=secret_key,
                max_retries=0,
            )
            with self.assertRaises(ProviderError) as cm_err:
                err_adapter.list_models()
            self.assertNotIn(secret_key, cm_err.exception.message)
            self.assertIn("[REDACTED]", cm_err.exception.message)
            self.assertNotIn(secret_key, str(cm_err.exception.details.get("body", "")))
            self.assertIn("[REDACTED]", str(cm_err.exception.details.get("body", "")))
        finally:
            ctx.store.close()

    def test_8_cli_tiers_embed_model_filters_preset_onboard_and_budget_day(self) -> None:
        home_dir = self.tmp_path / "cli_waveA"
        runner = CliRunner()

        # 1) onboard with --provider custom --base-url http://127.0.0.1:... auto-detects local=True
        onboard_res = runner.invoke(
            cli,
            [
                "onboard",
                "--non-interactive",
                "--provider",
                "custom",
                "--base-url",
                f"{self.base_url}/custom/v1",
                "--home",
                str(home_dir),
            ],
        )
        self.assertEqual(onboard_res.exit_code, 0, onboard_res.output)

        # 2) route set accepts all ROUTING_TIERS including embed, planner, coder, vision
        for tier in ("embed", "planner", "coder", "vision"):
            r_res = runner.invoke(
                cli,
                [
                    "route",
                    "set",
                    "root",
                    "--tier",
                    tier,
                    "--model",
                    "custom:nomic-embed-text",
                    "--home",
                    str(home_dir),
                ],
            )
            self.assertEqual(r_res.exit_code, 0, r_res.output)

        # 3) model list exposes --embeddings-only, --local-only, --tools-only, --vision-only
        ml_res = runner.invoke(
            cli,
            ["model", "list", "--embeddings-only", "--local-only", "--home", str(home_dir), "--json"],
        )
        self.assertEqual(ml_res.exit_code, 0, ml_res.output)
        ml_data = json.loads(ml_res.output)
        self.assertTrue(ml_data["ok"])
        self.assertTrue(any(m["model_id"] == "nomic-embed-text" for m in ml_data["data"]["models"]))

        # 4) provider embed CLI subcommand works
        emb_res = runner.invoke(
            cli,
            ["provider", "embed", "hello cli embed", "--local-dim", "32", "--home", str(home_dir), "--json"],
        )
        self.assertEqual(emb_res.exit_code, 0, emb_res.output)
        emb_data = json.loads(emb_res.output)
        self.assertTrue(emb_data["ok"])
        self.assertEqual(emb_data["data"]["count"], 1)

        # 5) provider add with --preset works, and budget set accepts both 'day' and 'daily'
        cfg = AIOSConfig(home_dir=home_dir)
        ctx = build_kernel(cfg, enable_browser=False)
        dispatcher = CommandDispatcher(ctx)
        try:
            custom_prov = ctx.providers.get_provider("custom")
            self.assertTrue(custom_prov["local"])

            p_res = dispatcher.dispatch(
                "provider.add",
                {"provider_id": "my_openai", "preset": "openai", "api_key": "sk-test"},
            )
            self.assertTrue(p_res.ok, p_res.error)
            self.assertEqual(p_res.data["base_url"], "https://api.openai.com/v1")

            b_day = dispatcher.dispatch(
                "budget.set",
                {"agent_id": "root", "limit_usd": 5.0, "period": "day"},
            )
            self.assertTrue(b_day.ok, b_day.error)
            self.assertEqual(b_day.data["max_usd_day"], 5.0)

            b_daily = dispatcher.dispatch(
                "budget.set",
                {"agent_id": "root", "limit_usd": 7.5, "period": "daily"},
            )
            self.assertTrue(b_daily.ok, b_daily.error)
            self.assertEqual(b_daily.data["max_usd_day"], 7.5)
        finally:
            ctx.store.close()


if __name__ == "__main__":
    unittest.main()
