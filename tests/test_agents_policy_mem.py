from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from aios.core.config import AIOSConfig
from aios.store.sqlite_store import SQLiteStore
from aios.kernel.agents import AgentManager
from aios.kernel.policy import PolicyEngine, AgentPolicy, PolicyDeniedError
from aios.kernel.memory import MemoryManager
from aios.kernel.bus import EventBus
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.context import KernelContext
from aios.plugins.loader import PluginLoader
from aios.core.errors import ConflictError, NotFoundError, UsageError, ExitCode
from pydantic import BaseModel


class TestAgentsPolicyMem(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        os.environ["AIOS_HOME"] = self.temp_dir.name

        self.config = AIOSConfig.from_env()
        self.store = SQLiteStore(self.config.db_path)

        self.agents = AgentManager(self.store)
        self.agents.ensure_root()
        self.policy = PolicyEngine(self.store)
        self.memory = MemoryManager(self.store)
        self.bus = EventBus(self.store)
        self.registry = CommandRegistry()

        self.ctx = KernelContext(
            config=self.config,
            store=self.store,
            agents=self.agents,
            policy=self.policy,
            memory=self.memory,
            bus=self.bus,
            registry=self.registry
        )

    def tearDown(self) -> None:
        self.store.close()

    def test_agent_manager_lifecycle(self) -> None:
        root_rec = self.agents.get("root")
        self.assertEqual(root_rec.role, "system")

        agent1 = self.agents.register(agent_id="agent-1", name="Agent One", role="agent")
        self.assertEqual(agent1.status, "active")

        with self.assertRaises(ConflictError):
            self.agents.register(agent_id="agent-1", name="Duplicate", role="agent")

        hb = self.agents.heartbeat("agent-1", metadata={"status_note": "working"})
        self.assertIsNotNone(hb.last_heartbeat)

        self.agents.set_status("agent-1", "paused")
        paused_rec = self.agents.get("agent-1")
        self.assertEqual(paused_rec.status, "paused")

        with self.assertRaises(Exception):
            self.agents.delete("root")

    def test_policy_engine_rules(self) -> None:
        policy = self.policy.get_policy("root")
        self.assertIn("169.254.169.254", policy.denied_domains)

        self.agents.register(agent_id="restricted", name="Restricted", role="agent")
        agent_pol = AgentPolicy(agent_id="restricted", denied_domains=["169.254.169.254"], allowed_domains=["*"])
        self.policy.set_policy(agent_pol)

        with self.assertRaises(PolicyDeniedError):
            self.policy.check_domain("restricted", "http://169.254.169.254/latest/meta-data")

        ws_dir = Path(self.temp_dir.name) / "workspace"
        ws_dir.mkdir(exist_ok=True)
        self.agents.register(agent_id="sandbox", name="Sandbox", role="agent")
        path_pol = AgentPolicy(agent_id="sandbox", workspace_dir=str(ws_dir))
        self.policy.set_policy(path_pol)

        inside_file = ws_dir / "test.txt"
        self.policy.check_path("sandbox", str(inside_file))

        outside_file = Path(self.temp_dir.name) / "outside.txt"
        with self.assertRaises(PolicyDeniedError):
            self.policy.check_path("sandbox", str(outside_file))

        wallet_pol = agent_pol.wallet
        self.assertIsNotNone(wallet_pol)

    def test_memory_manager_operations(self) -> None:
        self.memory.set_kv("test-ns", "my-key", {"foo": "bar"}, agent_id="root")
        val = self.memory.get_kv("test-ns", "my-key")
        self.assertEqual(val["value"], {"foo": "bar"})

        items = self.memory.list_kv(namespace="test-ns")
        self.assertEqual(len(items), 1)

        deleted = self.memory.delete_kv("test-ns", "my-key")
        self.assertTrue(deleted)

        with self.assertRaises(NotFoundError):
            self.memory.get_kv("test-ns", "my-key")

        self.memory.set_kv("test-ns", "ttl-key", "temp", ttl_seconds=-1.0)
        with self.assertRaises(NotFoundError):
            self.memory.get_kv("test-ns", "ttl-key")

    def test_event_bus(self) -> None:
        event = self.bus.publish("test.topic", {"message": "hello bus"}, agent_id="root")
        self.assertIsNotNone(event.id)
        self.assertEqual(event.topic, "test.topic")

        rows = self.store.fetchall("SELECT * FROM events WHERE topic LIKE ?", ("test.%",))
        self.assertGreaterEqual(len(rows), 1)

    def test_plugin_loader(self) -> None:
        loader = PluginLoader(self.store, self.config.plugins_dir)
        self.assertIsNotNone(loader)


if __name__ == "__main__":
    unittest.main()
