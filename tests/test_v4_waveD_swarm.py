# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from click.testing import CliRunner

from aios.box.local_backend import LocalFallbackBackend
from aios.box.manager import BoxManager
from aios.brain.manager import BrainManager
from aios.cli.swarm_cmd import swarm_group
from aios.core.config import AIOSConfig
from aios.core.errors import (
    BudgetExceededError,
    ConflictError,
    PolicyDeniedError,
    UsageError,
)
from aios.delegation.engine import DelegationEngine
from aios.kernel.agents import AgentManager
from aios.kernel.auth import AuthManager
from aios.kernel.context import KernelContext
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.policy import AgentPolicy, PolicyEngine
from aios.kernel.registry import CommandRegistry
from aios.routing.budgets import BudgetManager
from aios.store.sqlite_store import SQLiteStore
from aios.swarm import (
    SwarmCoordinator,
    SwarmCreateArgs,
    SwarmIdArgs,
    SwarmListArgs,
    SwarmRunArgs,
    ensure_swarm_schema,
    register_swarm_commands,
)


class TestWaveDSwarmMode(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="aios_waveD_swarm_")
        self.home_dir = Path(self._tmp.name)
        self.config = AIOSConfig(home_dir=self.home_dir)
        self.store = SQLiteStore(self.config.db_path)
        self.agents = AgentManager(self.store)
        self.policy = PolicyEngine(self.store)
        self.auth = AuthManager(self.store)
        self.budgets = BudgetManager(self.store)
        self.registry = CommandRegistry()

        # Provision test agents
        self.agents.ensure_root()
        self.agents.register("lead", "Lead Agent")
        self.agents.register("worker1", "Worker 1")
        self.agents.register("worker2", "Worker 2")
        self.agents.register("outsider", "Outsider Agent")

        # Grant appropriate capabilities so delegation capability-subset checks work
        self.policy.set_policy(
            AgentPolicy(
                agent_id="lead",
                capabilities=["swarm.*", "brain.*", "box.*", "task.*", "runtime.execute"],
            )
        )
        self.policy.set_policy(
            AgentPolicy(
                agent_id="worker1",
                capabilities=["swarm.read", "brain.*", "box.*", "runtime.execute"],
            )
        )
        self.policy.set_policy(
            AgentPolicy(
                agent_id="worker2",
                capabilities=["swarm.read", "brain.*", "box.*", "runtime.execute"],
            )
        )
        self.policy.set_policy(
            AgentPolicy(
                agent_id="outsider",
                capabilities=["swarm.read", "brain.*", "box.*"],
            )
        )

        # Offline local backend for deterministic box provisioning
        local_backend = LocalFallbackBackend(self.home_dir)
        self.boxes = BoxManager(
            config=self.config,
            store=self.store,
            policy=self.policy,
            backends={"local": local_backend},
            default_backend="local",
        )
        self.brain = BrainManager(config=self.config, store=self.store)

        self.ctx = KernelContext(
            config=self.config,
            store=self.store,
            agents=self.agents,
            policy=self.policy,
            memory=None,
            bus=None,
            registry=self.registry,
            auth=self.auth,
            budgets=self.budgets,
            boxes=self.boxes,
            brain=self.brain,
        )
        self.delegation = DelegationEngine(
            ctx=self.ctx,
            store=self.store,
            agents=self.agents,
            auth=self.auth,
            policy=self.policy,
            budgets=self.budgets,
            runtime=None,
            harnesses=None,
        )
        self.ctx.delegation = self.delegation

        self.coordinator = SwarmCoordinator(
            store=self.store,
            brain=self.brain,
            boxes=self.boxes,
            delegation=self.delegation,
            policy=self.policy,
            agents=self.agents,
        )

    def tearDown(self) -> None:
        self.store.close()
        self._tmp.cleanup()

    # ------------------------------------------------------------------
    # 1. Schema idempotency
    # ------------------------------------------------------------------
    def test_ensure_swarm_schema_idempotent(self) -> None:
        with self.store.transaction(immediate=True) as conn:
            ensure_swarm_schema(conn)
            ensure_swarm_schema(conn)
        # Also works when passed SQLiteStore directly
        ensure_swarm_schema(self.store)

        swarm_cols = {
            r["name"]
            for r in self.store.fetchall("PRAGMA table_info(swarms)")
        }
        expected_swarm_cols = {
            "swarm_id",
            "name",
            "lead_agent_id",
            "member_agents_json",
            "brain_space",
            "box_mode",
            "box_ids_json",
            "budget_usd",
            "status",
            "created_by",
            "created_at",
            "updated_at",
        }
        self.assertTrue(expected_swarm_cols.issubset(swarm_cols))

        run_cols = {
            r["name"]
            for r in self.store.fetchall("PRAGMA table_info(swarm_runs)")
        }
        expected_run_cols = {
            "run_id",
            "swarm_id",
            "goal",
            "task_ids_json",
            "synthesis_node_id",
            "status",
            "started_at",
            "finished_at",
        }
        self.assertTrue(expected_run_cols.issubset(run_cols))

    # ------------------------------------------------------------------
    # 2. Swarm creation, shared Brain space ACLs, and box modes
    # ------------------------------------------------------------------
    def test_create_swarm_per_agent_and_brain_acl_isolation(self) -> None:
        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="Alpha Team",
            lead_agent_id="lead",
            member_agents=["worker1", "worker2"],
            box_mode="per_agent",
            budget_usd=5.0,
        )

        self.assertTrue(swarm["swarm_id"].startswith("swm_"))
        self.assertEqual(swarm["name"], "Alpha Team")
        self.assertEqual(swarm["lead_agent_id"], "lead")
        self.assertEqual(swarm["member_agents"], ["worker1", "worker2"])
        self.assertEqual(swarm["brain_space"], f"project-{swarm['swarm_id']}")
        self.assertEqual(swarm["box_mode"], "per_agent")
        self.assertEqual(swarm["budget_usd"], 5.0)
        self.assertEqual(swarm["status"], "active")
        self.assertEqual(swarm["created_by"], "root")

        # per_agent mode: 1 box per unique participant (lead + worker1 + worker2 = 3)
        self.assertEqual(len(swarm["box_ids"]), 3)
        box_agents = set()
        for bid in swarm["box_ids"]:
            box = self.boxes.inspect_box(bid, caller_agent="root")
            self.assertFalse(box["allow_lan"], "Swarm boxes must have allow_lan=False")
            box_agents.add(box["agent_id"])
        self.assertEqual(box_agents, {"lead", "worker1", "worker2"})

        # Brain ACLs: lead, worker1, worker2 can write & read; outsider is DENIED
        space = swarm["brain_space"]
        self.assertTrue(self.brain.can_access(space, "lead", required="write"))
        self.assertTrue(self.brain.can_access(space, "worker1", required="write"))
        self.assertTrue(self.brain.can_access(space, "worker2", required="write"))
        self.assertFalse(self.brain.can_access(space, "outsider", required="read"))
        self.assertFalse(self.brain.can_access(space, "outsider", required="write"))

        # Member writes note, another member reads it
        note = self.brain.write_note(
            title="Shared Plan",
            body="Step 1: gather specs.",
            space=space,
            agent_id="worker1",
        )
        read_back = self.brain.read_note(note["node_id"], agent_id="worker2")
        self.assertIn("gather specs", read_back["body"])

        # Outsider cannot read or write the swarm Brain space
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note(note["node_id"], agent_id="outsider")
        with self.assertRaises(PolicyDeniedError):
            self.brain.write_note(
                title="Intrusion",
                body="Should fail",
                space=space,
                agent_id="outsider",
            )

    def test_create_swarm_shared_box_mode(self) -> None:
        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="Shared Sandbox Swarm",
            lead_agent_id="lead",
            member_agents=["worker1", "worker2"],
            box_mode="shared",
            budget_usd=None,
        )
        self.assertEqual(swarm["box_mode"], "shared")
        self.assertEqual(len(swarm["box_ids"]), 1)
        box = self.boxes.inspect_box(swarm["box_ids"][0], caller_agent="root")
        self.assertFalse(box["allow_lan"])
        self.assertEqual(box["agent_id"], "lead")

    def test_create_swarm_non_root_cannot_spoof_lead(self) -> None:
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.create_swarm(
                caller_agent="outsider",
                name="Spoofed",
                lead_agent_id="lead",
                member_agents=["worker1"],
            )

    def test_create_swarm_invalid_box_mode(self) -> None:
        with self.assertRaises(UsageError):
            self.coordinator.create_swarm(
                caller_agent="root",
                name="Bad Mode",
                lead_agent_id="lead",
                member_agents=["worker1"],
                box_mode="invalid_mode",
            )

    # ------------------------------------------------------------------
    # 3. Tenant / membership scoping on list & inspect
    # ------------------------------------------------------------------
    def test_list_and_inspect_scoping(self) -> None:
        s1 = self.coordinator.create_swarm(
            caller_agent="lead",
            name="Swarm One",
            lead_agent_id="lead",
            member_agents=["worker1"],
            box_mode="shared",
        )
        s2 = self.coordinator.create_swarm(
            caller_agent="root",
            name="Swarm Two",
            lead_agent_id="worker2",
            member_agents=[],
            box_mode="shared",
        )

        # Root sees both
        root_list = self.coordinator.list_swarms("root")
        self.assertEqual({s["swarm_id"] for s in root_list}, {s1["swarm_id"], s2["swarm_id"]})

        # Lead & worker1 see only s1
        self.assertEqual([s["swarm_id"] for s in self.coordinator.list_swarms("lead")], [s1["swarm_id"]])
        self.assertEqual([s["swarm_id"] for s in self.coordinator.list_swarms("worker1")], [s1["swarm_id"]])

        # worker2 sees only s2
        self.assertEqual([s["swarm_id"] for s in self.coordinator.list_swarms("worker2")], [s2["swarm_id"]])

        # outsider sees none
        self.assertEqual(self.coordinator.list_swarms("outsider"), [])

        # Inspect succeeds for member, fails for outsider
        inspected = self.coordinator.inspect_swarm("worker1", s1["swarm_id"])
        self.assertEqual(inspected["swarm_id"], s1["swarm_id"])
        self.assertEqual(len(inspected["boxes"]), 1)
        self.assertGreaterEqual(len(inspected["brain_acl"]), 2)

        with self.assertRaises(PolicyDeniedError):
            self.coordinator.inspect_swarm("outsider", s1["swarm_id"])
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.inspect_swarm("worker2", s1["swarm_id"])

    # ------------------------------------------------------------------
    # 4. Delegated goal dispatch, Brain goal note, and budget cap
    # ------------------------------------------------------------------
    def test_dispatch_swarm_goal_and_budget_cap(self) -> None:
        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="Delivery Swarm",
            lead_agent_id="lead",
            member_agents=["worker1", "worker2"],
            box_mode="per_agent",
            budget_usd=4.0,
        )

        # Over-budget subtasks must be rejected before creating tasks
        with self.assertRaises(BudgetExceededError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="lead",
                swarm_id=swarm["swarm_id"],
                goal="Build feature X",
                subtasks=[
                    {"goal": "Backend", "assignee_agent": "worker1", "budget_usd": 2.5},
                    {"goal": "Frontend", "assignee_agent": "worker2", "budget_usd": 2.0},
                ],
            )

        # Assigning to an outsider must be rejected
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="lead",
                swarm_id=swarm["swarm_id"],
                goal="Build feature X",
                subtasks=[
                    {"goal": "Sneak", "assignee_agent": "outsider", "budget_usd": 1.0},
                ],
            )

        # Outsider cannot dispatch to swarm
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="outsider",
                swarm_id=swarm["swarm_id"],
                goal="Unauthorized goal",
                subtasks=[],
            )

        # Valid dispatch with unspecified subtask budgets splits cap evenly
        run = self.coordinator.dispatch_swarm_goal(
            caller_agent="lead",
            swarm_id=swarm["swarm_id"],
            goal="Ship v4.0 Swarm Mode",
            subtasks=[
                {"goal": "Implement coordinator", "assignee_agent": "worker1"},
                {"goal": "Write tests", "assignee_agent": "worker2"},
            ],
        )

        self.assertTrue(run["run_id"].startswith("srun_"))
        self.assertEqual(run["swarm_id"], swarm["swarm_id"])
        self.assertEqual(run["brain_space"], swarm["brain_space"])
        self.assertEqual(len(run["subtasks"]), 2)
        self.assertEqual(len(run["task_ids"]), 3)  # parent + 2 children
        self.assertEqual(run["parent_task"]["budget_usd"], 4.0)
        self.assertAlmostEqual(
            sum(c["budget_usd"] for c in run["subtasks"]),
            4.0,
            places=5,
        )

        # Goal note was written to project-<swarm_id> Brain space
        note = self.brain.read_note(run["synthesis_node_id"], agent_id="worker1")
        self.assertEqual(note["space"], swarm["brain_space"])
        self.assertIn("Ship v4.0 Swarm Mode", note["body"])
        self.assertIn("Implement coordinator", note["body"])

        # Outsider still denied reading goal note
        with self.assertRaises(PolicyDeniedError):
            self.brain.read_note(run["synthesis_node_id"], agent_id="outsider")

        # Run persisted in swarm_runs and visible in inspect_swarm
        inspected = self.coordinator.inspect_swarm("lead", swarm["swarm_id"])
        self.assertEqual(len(inspected["runs"]), 1)
        self.assertEqual(inspected["runs"][0]["run_id"], run["run_id"])
        self.assertEqual(inspected["runs"][0]["synthesis_node_id"], run["synthesis_node_id"])

    # ------------------------------------------------------------------
    # 5. Stop cleanup
    # ------------------------------------------------------------------
    def test_stop_swarm_stops_boxes_and_blocks_new_runs(self) -> None:
        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="Ephemeral Swarm",
            lead_agent_id="lead",
            member_agents=["worker1"],
            box_mode="per_agent",
            start_boxes=True,
        )
        # Verify boxes are running before stop
        for bid in swarm["box_ids"]:
            self.assertEqual(self.boxes.inspect_box(bid, caller_agent="root")["status"], "running")

        # Outsider cannot stop
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.stop_swarm("outsider", swarm["swarm_id"])

        stopped = self.coordinator.stop_swarm("lead", swarm["swarm_id"])
        self.assertEqual(stopped["status"], "stopped")
        self.assertEqual(set(stopped["stopped_box_ids"]), set(swarm["box_ids"]))

        for bid in swarm["box_ids"]:
            self.assertEqual(self.boxes.inspect_box(bid, caller_agent="root")["status"], "stopped")

        # Filter list_swarms by status
        self.assertEqual(len(self.coordinator.list_swarms("lead", status="stopped")), 1)
        self.assertEqual(len(self.coordinator.list_swarms("lead", status="active")), 0)

        # Dispatching to stopped swarm raises ConflictError
        with self.assertRaises(ConflictError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="lead",
                swarm_id=swarm["swarm_id"],
                goal="Late goal",
                subtasks=[],
            )

    # ------------------------------------------------------------------
    # 6. CommandRegistry & Dispatcher integration
    # ------------------------------------------------------------------
    def test_register_swarm_commands_and_dispatch(self) -> None:
        register_swarm_commands(self.registry, coordinator=self.coordinator)

        expected = {
            "swarm.create": ("swarm.write", False),
            "swarm.ls": ("swarm.read", True),
            "swarm.inspect": ("swarm.read", True),
            "swarm.run": ("swarm.write", False),
            "swarm.stop": ("swarm.write", False),
        }
        for cmd_name, (cap, read_only) in expected.items():
            spec = self.registry.get(cmd_name)
            self.assertIsNotNone(spec, f"Command {cmd_name} not registered")
            self.assertEqual(spec.required_capability, cap)
            self.assertEqual(spec.read_only, read_only)

        dispatcher = CommandDispatcher(self.ctx)

        # Lead creates swarm via dispatcher
        res_create = dispatcher.dispatch(
            "swarm.create",
            {
                "name": "Dispatched Swarm",
                "lead_agent_id": "lead",
                "member_agents": ["worker1"],
                "box_mode": "shared",
                "budget_usd": 3.0,
            },
            agent_id="lead",
        )
        self.assertTrue(res_create.ok, res_create.error)
        swarm_id = res_create.data["swarm_id"]

        # worker1 (only swarm.read) can ls & inspect, but NOT create/stop
        res_ls = dispatcher.dispatch("swarm.ls", {}, agent_id="worker1")
        self.assertTrue(res_ls.ok)
        self.assertEqual(res_ls.data["count"], 1)

        res_inspect = dispatcher.dispatch("swarm.inspect", {"swarm_id": swarm_id}, agent_id="worker1")
        self.assertTrue(res_inspect.ok)
        self.assertEqual(res_inspect.data["swarm_id"], swarm_id)

        res_denied = dispatcher.dispatch("swarm.stop", {"swarm_id": swarm_id}, agent_id="worker1")
        self.assertFalse(res_denied.ok)
        self.assertEqual(res_denied.error.code, "ERR_POLICY_DENIED")

        # Lead dispatches goal and stops swarm
        res_run = dispatcher.dispatch(
            "swarm.run",
            {
                "swarm_id": swarm_id,
                "goal": "Execute milestone",
                "subtasks": [{"goal": "Part A", "assignee_agent": "worker1", "budget_usd": 1.5}],
            },
            agent_id="lead",
        )
        self.assertTrue(res_run.ok, res_run.error)
        self.assertEqual(len(res_run.data["task_ids"]), 2)

        res_stop = dispatcher.dispatch("swarm.stop", {"swarm_id": swarm_id}, agent_id="lead")
        self.assertTrue(res_stop.ok, res_stop.error)
        self.assertEqual(res_stop.data["status"], "stopped")

    # ------------------------------------------------------------------
    # 7. CLI group registration & exact Pydantic payload alignment
    # ------------------------------------------------------------------
    def test_cli_swarm_group_commands_and_payload_fields(self) -> None:
        self.assertEqual(
            set(swarm_group.commands.keys()),
            {"create", "ls", "inspect", "run", "stop"},
        )

        runner = CliRunner()
        captured: list[tuple[str, dict]] = []

        def _fake_invoke(_ctx, command: str, args: dict):
            captured.append((command, args))

        with patch("aios.cli.swarm_cmd.invoke_command", side_effect=_fake_invoke):
            r1 = runner.invoke(
                swarm_group,
                [
                    "create",
                    "--name",
                    "CLI Swarm",
                    "--lead",
                    "lead",
                    "--member",
                    "worker1",
                    "--member",
                    "worker2",
                    "--box-mode",
                    "shared",
                    "--budget",
                    "7.5",
                ],
            )
            self.assertEqual(r1.exit_code, 0, r1.output)

            r2 = runner.invoke(swarm_group, ["ls", "--status", "active"])
            self.assertEqual(r2.exit_code, 0, r2.output)

            r3 = runner.invoke(swarm_group, ["inspect", "swm_abc123"])
            self.assertEqual(r3.exit_code, 0, r3.output)

            r4 = runner.invoke(
                swarm_group,
                [
                    "run",
                    "swm_abc123",
                    "Solve bug",
                    "--subtask",
                    "worker1:Reproduce issue",
                    "--subtask",
                    json.dumps({"goal": "Patch fix", "assignee_agent": "worker2", "budget_usd": 1.25}),
                ],
            )
            self.assertEqual(r4.exit_code, 0, r4.output)

            r5 = runner.invoke(swarm_group, ["stop", "swm_abc123"])
            self.assertEqual(r5.exit_code, 0, r5.output)

        # Validate every CLI payload against the exact Pydantic arg model
        self.assertEqual(len(captured), 5)

        cmd1, args1 = captured[0]
        self.assertEqual(cmd1, "swarm.create")
        parsed1 = SwarmCreateArgs.model_validate(args1)
        self.assertEqual(parsed1.name, "CLI Swarm")
        self.assertEqual(parsed1.lead_agent_id, "lead")
        self.assertEqual(parsed1.member_agents, ["worker1", "worker2"])
        self.assertEqual(parsed1.box_mode, "shared")
        self.assertEqual(parsed1.budget_usd, 7.5)

        cmd2, args2 = captured[1]
        self.assertEqual(cmd2, "swarm.ls")
        parsed2 = SwarmListArgs.model_validate(args2)
        self.assertEqual(parsed2.status, "active")

        cmd3, args3 = captured[2]
        self.assertEqual(cmd3, "swarm.inspect")
        parsed3 = SwarmIdArgs.model_validate(args3)
        self.assertEqual(parsed3.swarm_id, "swm_abc123")

        cmd4, args4 = captured[3]
        self.assertEqual(cmd4, "swarm.run")
        parsed4 = SwarmRunArgs.model_validate(args4)
        self.assertEqual(parsed4.swarm_id, "swm_abc123")
        self.assertEqual(parsed4.goal, "Solve bug")
        self.assertEqual(len(parsed4.subtasks), 2)
        self.assertEqual(parsed4.subtasks[0]["assignee_agent"], "worker1")
        self.assertEqual(parsed4.subtasks[1]["budget_usd"], 1.25)

        cmd5, args5 = captured[4]
        self.assertEqual(cmd5, "swarm.stop")
        parsed5 = SwarmIdArgs.model_validate(args5)
        self.assertEqual(parsed5.swarm_id, "swm_abc123")

    # ------------------------------------------------------------------
    # 8. Security audit regressions (#1, #2, #4, #10)
    # ------------------------------------------------------------------
    def test_reject_wildcard_and_invalid_agent_ids(self) -> None:
        for bad_id in ("*", "lead*", "../evil", "bad agent", ""):
            with self.assertRaises(UsageError, msg=f"lead_agent_id={bad_id!r} should fail"):
                self.coordinator.create_swarm(
                    caller_agent="root",
                    name="Bad Lead",
                    lead_agent_id=bad_id,
                    member_agents=["worker1"],
                    box_mode="shared",
                )
            with self.assertRaises(UsageError, msg=f"member_agents=[{bad_id!r}] should fail"):
                self.coordinator.create_swarm(
                    caller_agent="root",
                    name="Bad Member",
                    lead_agent_id="lead",
                    member_agents=["worker1", bad_id],
                    box_mode="shared",
                )

    def test_non_root_cannot_provision_boxes_for_other_agents(self) -> None:
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.create_swarm(
                caller_agent="lead",
                name="Cross-Agent Per-Agent Boxes",
                lead_agent_id="lead",
                member_agents=["worker1"],
                box_mode="per_agent",
            )
        # Non-root lead CAN create a shared box owned by itself
        shared_swarm = self.coordinator.create_swarm(
            caller_agent="lead",
            name="Lead Own Shared Box",
            lead_agent_id="lead",
            member_agents=["worker1"],
            box_mode="shared",
        )
        self.assertEqual(shared_swarm["box_mode"], "shared")
        self.assertEqual(len(shared_swarm["box_ids"]), 1)

    def test_members_cannot_dispatch_or_stop_swarm(self) -> None:
        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="Manager Scoped Swarm",
            lead_agent_id="lead",
            member_agents=["worker1", "worker2"],
            box_mode="per_agent",
        )
        # Member worker1 can inspect, but CANNOT dispatch goals or stop the swarm
        inspected = self.coordinator.inspect_swarm("worker1", swarm["swarm_id"])
        self.assertEqual(inspected["swarm_id"], swarm["swarm_id"])

        with self.assertRaises(PolicyDeniedError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="worker1",
                swarm_id=swarm["swarm_id"],
                goal="Unauthorized member run",
                subtasks=[],
            )
        with self.assertRaises(PolicyDeniedError):
            self.coordinator.stop_swarm("worker1", swarm["swarm_id"])

        # Lead CAN dispatch and stop
        run = self.coordinator.dispatch_swarm_goal(
            caller_agent="lead",
            swarm_id=swarm["swarm_id"],
            goal="Authorized lead run",
            subtasks=[{"goal": "Subtask 1", "assignee_agent": "worker1"}],
        )
        self.assertTrue(run["run_id"].startswith("srun_"))
        stopped = self.coordinator.stop_swarm("lead", swarm["swarm_id"])
        self.assertEqual(stopped["status"], "stopped")

    def test_create_swarm_rolls_back_brain_acls_on_box_failure(self) -> None:
        existing_spaces = {
            r["space"] for r in self.store.fetchall("SELECT DISTINCT space FROM brain_acl")
        }
        call_count = 0
        orig_create_box = self.boxes.create_box

        def _flaky_create_box(*args, **kwargs):
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise RuntimeError("Simulated box provisioning failure")
            return orig_create_box(*args, **kwargs)

        with patch.object(self.boxes, "create_box", side_effect=_flaky_create_box):
            with self.assertRaises(RuntimeError):
                self.coordinator.create_swarm(
                    caller_agent="root",
                    name="Rollback Swarm",
                    lead_agent_id="lead",
                    member_agents=["worker1", "worker2"],
                    box_mode="per_agent",
                )

        # No orphaned project-<swarm_id> Brain ACLs remain
        after_spaces = {
            r["space"] for r in self.store.fetchall("SELECT DISTINCT space FROM brain_acl")
        }
        self.assertEqual(after_spaces, existing_spaces)
        # No orphaned boxes remain
        self.assertEqual(self.boxes.list_boxes(caller_agent="root"), [])

    def test_budget_rejects_nan_and_inf_and_enforces_cumulative_cap(self) -> None:
        for bad_budget in (float("nan"), float("inf"), float("-inf"), -1.0):
            with self.assertRaises(UsageError):
                self.coordinator.create_swarm(
                    caller_agent="root",
                    name="Bad Budget Swarm",
                    lead_agent_id="lead",
                    member_agents=["worker1"],
                    box_mode="shared",
                    budget_usd=bad_budget,
                )

        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="Cumulative Cap Swarm",
            lead_agent_id="lead",
            member_agents=["worker1", "worker2"],
            box_mode="shared",
            budget_usd=4.0,
        )

        # Subtask NaN / Inf rejected
        for bad_sub_budget in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(UsageError):
                self.coordinator.dispatch_swarm_goal(
                    caller_agent="lead",
                    swarm_id=swarm["swarm_id"],
                    goal="Bad subtask budget",
                    subtasks=[{"goal": "Task", "assignee_agent": "worker1", "budget_usd": bad_sub_budget}],
                )

        # Run 1 allocates 2.5 of 4.0
        r1 = self.coordinator.dispatch_swarm_goal(
            caller_agent="lead",
            swarm_id=swarm["swarm_id"],
            goal="Milestone 1",
            subtasks=[
                {"goal": "Part 1", "assignee_agent": "worker1", "budget_usd": 1.5},
                {"goal": "Part 2", "assignee_agent": "worker2", "budget_usd": 1.0},
            ],
        )
        self.assertAlmostEqual(r1["budget_allocated_usd"], 2.5, places=6)

        # Run 2 requesting 2.0 exceeds cumulative cap (2.5 + 2.0 = 4.5 > 4.0)
        with self.assertRaises(BudgetExceededError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="lead",
                swarm_id=swarm["swarm_id"],
                goal="Milestone 2 Over Cap",
                subtasks=[
                    {"goal": "Part 3", "assignee_agent": "worker1", "budget_usd": 2.0},
                ],
            )

        # Run 2 requesting 1.5 fits exactly within remaining cap (2.5 + 1.5 = 4.0)
        r2 = self.coordinator.dispatch_swarm_goal(
            caller_agent="lead",
            swarm_id=swarm["swarm_id"],
            goal="Milestone 2 Within Cap",
            subtasks=[
                {"goal": "Part 3", "assignee_agent": "worker1", "budget_usd": 1.5},
            ],
        )
        self.assertAlmostEqual(r2["budget_allocated_usd"], 1.5, places=6)

        # Run 3 requesting even 0.01 fails because cap is exhausted
        with self.assertRaises(BudgetExceededError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="lead",
                swarm_id=swarm["swarm_id"],
                goal="Milestone 3 Exhausted",
                subtasks=[
                    {"goal": "Part 4", "assignee_agent": "worker1", "budget_usd": 0.01},
                ],
            )

    def test_dispatch_fails_when_caller_brain_write_acl_revoked(self) -> None:
        swarm = self.coordinator.create_swarm(
            caller_agent="root",
            name="ACL Revoke Swarm",
            lead_agent_id="lead",
            member_agents=["worker1"],
            box_mode="shared",
        )
        # Revoke lead's write ACL on project-<swarm_id>
        self.brain.set_acl(swarm["brain_space"], "lead", "read", caller="root")

        with self.assertRaises(PolicyDeniedError):
            self.coordinator.dispatch_swarm_goal(
                caller_agent="lead",
                swarm_id=swarm["swarm_id"],
                goal="Should not silently escalate to root",
                subtasks=[{"goal": "Task", "assignee_agent": "worker1"}],
            )


if __name__ == "__main__":
    unittest.main()
