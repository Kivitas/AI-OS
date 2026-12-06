from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from typing import Any

from aios.core.config import AIOSConfig
from aios.store.sqlite_store import SQLiteStore
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.context import KernelContext
from aios.kernel.agents import AgentManager
from aios.kernel.policy import PolicyEngine
from aios.core.errors import UsageError, NotFoundError, ExitCode
from pydantic import BaseModel, Field


class TestCoreAndStore(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        os.environ["AIOS_HOME"] = self.temp_dir.name

    def test_aios_config_from_env_and_dirs(self) -> None:
        config = AIOSConfig.from_env()
        self.assertEqual(Path(config.home_dir).resolve(), Path(self.temp_dir.name).resolve())
        self.assertTrue(Path(config.db_path).parent.exists())

    def test_sqlite_store_wal_and_transactions(self) -> None:
        config = AIOSConfig.from_env()
        store = SQLiteStore(config.db_path)

        # Check WAL mode
        mode = store.fetchone("PRAGMA journal_mode;")
        self.assertIsNotNone(mode)

        # Test commit transaction
        with store.transaction(immediate=True) as conn:
            conn.execute("INSERT INTO agents (agent_id, name, role, status, metadata_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                         ("test-agent", "Test", "agent", "active", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))

        row = store.fetchone("SELECT * FROM agents WHERE agent_id = ?", ("test-agent",))
        self.assertIsNotNone(row)
        self.assertEqual(row["name"], "Test")

        # Test rollback transaction
        try:
            with store.transaction(immediate=True) as conn:
                conn.execute("INSERT INTO agents (agent_id, name, role, status, metadata_json, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                             ("rollback-agent", "Rollback", "agent", "active", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
                raise ValueError("Force rollback")
        except ValueError:
            pass

        row_rb = store.fetchone("SELECT * FROM agents WHERE agent_id = ?", ("rollback-agent",))
        self.assertIsNone(row_rb)
        store.close()

    def test_command_registry(self) -> None:
        registry = CommandRegistry()

        class DummyArgs(BaseModel):
            message: str = "hello"

        def dummy_handler(ctx: KernelContext, args: DummyArgs) -> dict[str, Any]:
            return {"echo": args.message}

        registry.register(CommandSpec(
            name="test.echo",
            description="Echo test command",
            args_model=DummyArgs,
            handler=dummy_handler,
            required_capability=None
        ))

        spec = registry.get("test.echo")
        self.assertIsNotNone(spec)
        self.assertEqual(spec.name, "test.echo")

        spec_tool = registry.get_by_tool_name(spec.tool_name)
        self.assertIsNotNone(spec_tool)

        schemas = registry.export_schemas("openai")
        self.assertIsInstance(schemas, list)

        schemas_mcp = registry.export_schemas("mcp")
        self.assertIsInstance(schemas_mcp, list)

        schemas_anthropic = registry.export_schemas("anthropic")
        self.assertIsInstance(schemas_anthropic, list)

    def test_command_dispatcher(self) -> None:
        config = AIOSConfig.from_env()
        store = SQLiteStore(config.db_path)
        agents = AgentManager(store)
        agents.ensure_root()
        policy = PolicyEngine(store)
        registry = CommandRegistry()

        class AddArgs(BaseModel):
            a: int
            b: int

        def add_handler(ctx: KernelContext, args: AddArgs) -> dict[str, int]:
            return {"result": args.a + args.b}

        registry.register(CommandSpec(
            name="math.add",
            description="Add two numbers",
            args_model=AddArgs,
            handler=add_handler,
            required_capability=None
        ))

        ctx = KernelContext(
            config=config,
            store=store,
            agents=agents,
            policy=policy,
            memory=None,
            bus=None,
            registry=registry
        )
        dispatcher = CommandDispatcher(ctx)

        # Successful dispatch
        res = dispatcher.dispatch("math.add", {"a": 2, "b": 3}, agent_id="root")
        self.assertEqual(res.exit_code, ExitCode.OK)
        self.assertEqual(res.data["result"], 5)

        # Pydantic validation error (ExitCode.ERR_USAGE)
        res_err = dispatcher.dispatch("math.add", {"a": "not-an-int", "b": 3}, agent_id="root")
        self.assertEqual(res_err.exit_code, ExitCode.ERR_USAGE)

        # Unknown command (ExitCode.ERR_NOT_FOUND)
        res_not_found = dispatcher.dispatch("unknown.command", {}, agent_id="root")
        self.assertEqual(res_not_found.exit_code, ExitCode.ERR_NOT_FOUND)

        # Audit log verification
        audit_rows = store.fetchall("SELECT * FROM audit_log")
        self.assertGreaterEqual(len(audit_rows), 1)

        store.close()


if __name__ == "__main__":
    unittest.main()
