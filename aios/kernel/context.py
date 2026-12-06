from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Callable, Optional

from aios.apps.manager import AppManager, register_app_commands
from aios.box.manager import BoxManager, register_box_commands
from aios.box.network import BoxEgressGuard
from aios.brain.embeddings import BrainEmbedder
from aios.brain.git_sync import BrainGitSync, register_brain_git_commands
from aios.brain.librarian import BrainLibrarian
from aios.brain.manager import BrainManager, register_commands as register_brain_commands
from aios.brain.mcp_server import BrainMCPServer
from aios.core.config import AIOSConfig
from aios.core.costs import register_cost_commands
from aios.kernel.agents import AgentManager
from aios.kernel.auth import AuthManager
from aios.kernel.dispatcher import CommandDispatcher, register_kernel_commands
from aios.kernel.jobs import JobManager, register_job_commands
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry
from aios.kernel.supervisor import AgentSupervisor, RateLimiter, register_supervisor_commands
from aios.kernel.tracing import TraceManager, register_tracing_commands
from aios.kernel.workflows import WorkflowEngine, register_workflow_commands
from aios.delegation.engine import DelegationEngine, register_delegation_commands
from aios.desktop.manager import VirtualDesktopManager, register_desktop_commands
from aios.harnesses.box_bridge import HarnessBoxBridge, register_harness_box_commands
from aios.harnesses.manager import HarnessManager, register_harness_commands
from aios.providers.service import ProviderManager, register_provider_commands
from aios.routing.budgets import BudgetManager
from aios.routing.router import ModelRouter, register_routing_commands
from aios.runtime.loop import AgentRuntime, register_runtime_commands
from aios.skills.manager import SkillManager, register_skill_commands
from aios.channels.manager import ChannelManager, register_channel_commands
from aios.channels.triggers import TriggerManager, register_trigger_commands
from aios.security import SecurityManager, register_security_commands
from aios.security.profiles import ApprovalInbox, ProfileManager, register_profile_commands
from aios.security.rbac import RBACManager, register_rbac_commands
from aios.store.sqlite_store import SQLiteStore
from aios.swarm.coordinator import SwarmCoordinator, register_swarm_commands
from aios.tools_os.service import OSToolsService, register_os_tool_commands


@dataclass
class KernelContext:
    """Shared kernel dependency container, with request-scoped agent and trace fields."""

    config: AIOSConfig
    store: SQLiteStore
    agents: AgentManager
    policy: PolicyEngine
    memory: Any
    bus: Any
    registry: CommandRegistry
    wallet: Any = None
    browser: Any = None
    plugins: Any = None
    auth: Any = None
    supervisor: Any = None
    rate_limiter: Any = None
    jobs: Any = None
    workflows: Any = None
    tracer: Any = None
    providers: Any = None
    budgets: Any = None
    router: Any = None
    runtime: Any = None
    harnesses: Any = None
    delegation: Any = None
    mcp_client: Any = None
    skills: Any = None
    os_tools: Any = None
    channels: Any = None
    triggers: Any = None
    security: Any = None
    boxes: Any = None
    brain: Any = None
    apps: Any = None
    profiles: Any = None
    approval_inbox: Any = None
    librarian: Any = None
    brain_mcp: Any = None
    egress_guard: Any = None
    harness_box: Any = None
    desktop: Any = None
    swarms: Any = None
    brain_git: Any = None
    eval_harness: Any = None
    rbac: Any = None
    agent_id: str = "root"
    trace_id: str = ""
    span_id: str = ""
    parent_span_id: Optional[str] = None

    def with_request(
        self,
        agent_id: str,
        trace_id: str,
        span_id: str = "",
        parent_span_id: Optional[str] = None,
    ) -> "KernelContext":
        copied = copy.copy(self)
        copied.agent_id = agent_id
        copied.trace_id = trace_id
        copied.span_id = span_id
        copied.parent_span_id = parent_span_id
        return copied

    def close(self) -> None:
        """Cleanly shut down kernel subsystems and release resources."""
        for attr, method_names in (
            ("supervisor", ("shutdown_all", "close")),
            ("harnesses", ("shutdown_all", "close")),
            ("mcp_client", ("shutdown_all", "close")),
            ("os_tools", ("shutdown_all", "close")),
            ("plugins", ("shutdown", "close")),
            ("desktop", ("shutdown_all", "close")),
        ):
            sub = getattr(self, attr, None)
            if sub is None:
                continue
            for mname in method_names:
                fn = getattr(sub, mname, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass
                    break

        boxes = getattr(self, "boxes", None)
        if boxes is not None:
            for mname in ("shutdown_all", "close"):
                fn = getattr(boxes, mname, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass
                    break
            else:
                # Stop any running boxes so no orphan containers/processes remain.
                try:
                    running = boxes.list_boxes(status="running", caller_agent="root")
                    for box in running:
                        bid = box.get("box_id")
                        if bid:
                            try:
                                boxes.stop_box(str(bid), caller_agent="root")
                            except Exception:
                                pass
                except Exception:
                    pass

        brain = getattr(self, "brain", None)
        if brain is not None:
            for mname in ("close", "shutdown"):
                fn = getattr(brain, mname, None)
                if callable(fn):
                    try:
                        fn()
                    except Exception:
                        pass
                    break

        browser = getattr(self, "browser", None)
        if browser is not None:
            close_fn = getattr(browser, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:
                    pass

        try:
            self.store.close()
        except Exception:
            pass


def _make_brain_embed_fn(
    router: Optional[ModelRouter],
    providers: Optional[ProviderManager],
) -> Callable[[list[str]], list[list[float]]]:
    """Create a provider-backed embedding callback for BrainEmbedder with graceful local fallback."""

    def _embed(texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        if router is not None:
            res = router.embed(
                agent_id="root",
                texts=texts,
                use_cache=True,
                fallback_local=False,
            )
            vecs = res.get("vectors")
            if isinstance(vecs, list) and len(vecs) == len(texts) and not res.get("fallback"):
                return vecs
            raise RuntimeError("No live embedding provider configured; falling back to local embedder")
        if providers is not None:
            res = providers.embed(
                texts=texts,
                use_cache=True,
                fallback_local=False,
            )
            vecs = res.get("vectors")
            if isinstance(vecs, list) and len(vecs) == len(texts) and not res.get("fallback"):
                return vecs
        raise RuntimeError("No live embedding provider configured; falling back to local embedder")

    return _embed


def _init_optional_memory(store: SQLiteStore, registry: CommandRegistry) -> Any:
    try:
        from aios.kernel import memory as memory_mod
    except ImportError:
        return None

    mem_cls = getattr(memory_mod, "MemoryStore", None) or getattr(
        memory_mod, "MemoryManager", None
    )
    instance = mem_cls(store) if mem_cls is not None else None
    reg_fn = getattr(memory_mod, "register_memory_commands", None)
    if callable(reg_fn):
        reg_fn(registry)
    return instance


def _init_optional_bus(store: SQLiteStore, registry: CommandRegistry) -> Any:
    try:
        from aios.kernel import bus as bus_mod
    except ImportError:
        return None

    bus_cls = getattr(bus_mod, "EventBus", None) or getattr(
        bus_mod, "BusManager", None
    )
    instance = bus_cls(store) if bus_cls is not None else None
    reg_fn = getattr(bus_mod, "register_bus_commands", None)
    if callable(reg_fn):
        reg_fn(registry)
    return instance


def _init_optional_wallet(
    config: AIOSConfig,
    store: SQLiteStore,
    policy: PolicyEngine,
    registry: CommandRegistry,
    bus: Any = None,
) -> Any:
    for mod_name in ("aios.wallet.manager", "aios.wallet.service", "aios.wallet"):
        try:
            mod = __import__(mod_name, fromlist=["*"])
        except ImportError:
            continue
        wallet_cls = getattr(mod, "WalletManager", None) or getattr(
            mod, "WalletService", None
        )
        instance = None
        if wallet_cls is not None:
            try:
                instance = wallet_cls(
                    vault_path=config.vault_path,
                    store=store,
                    policy=policy,
                    bus=bus,
                )
            except TypeError:
                try:
                    instance = wallet_cls(config=config, store=store, policy=policy, bus=bus)
                except TypeError:
                    try:
                        instance = wallet_cls(config=config, store=store, policy=policy)
                    except TypeError:
                        try:
                            instance = wallet_cls(store, policy)
                        except TypeError:
                            instance = wallet_cls(config)
        reg_fn = getattr(mod, "register_wallet_commands", None)
        if not callable(reg_fn):
            try:
                handlers_mod = __import__("aios.wallet.handlers", fromlist=["register_wallet_commands"])
                reg_fn = getattr(handlers_mod, "register_wallet_commands", None)
            except ImportError:
                reg_fn = None
        if callable(reg_fn):
            reg_fn(registry)
        if instance is not None or callable(reg_fn):
            return instance
    return None


def _init_optional_browser(
    config: AIOSConfig,
    policy: PolicyEngine,
    registry: CommandRegistry,
    enable_browser: bool,
) -> Any:
    for mod_name in ("aios.browser.manager", "aios.browser.service", "aios.browser"):
        try:
            mod = __import__(mod_name, fromlist=["*"])
        except ImportError:
            continue
        browser_cls = getattr(mod, "BrowserManager", None) or getattr(
            mod, "BrowserService", None
        )
        instance = None
        if enable_browser and browser_cls is not None:
            try:
                instance = browser_cls(config=config, policy=policy)
            except TypeError:
                instance = browser_cls(config)
        reg_fn = getattr(mod, "register_browser_commands", None)
        if callable(reg_fn):
            reg_fn(registry)
        if instance is not None or callable(reg_fn):
            return instance
    return None


def _init_optional_plugins(
    config: AIOSConfig,
    store: SQLiteStore,
    registry: CommandRegistry,
) -> Any:
    for mod_name in ("aios.plugins.manager", "aios.plugins.loader", "aios.plugins"):
        try:
            mod = __import__(mod_name, fromlist=["*"])
        except ImportError:
            continue
        plugin_cls = getattr(mod, "PluginManager", None)
        instance = None
        if plugin_cls is not None:
            try:
                instance = plugin_cls(config=config, store=store, registry=registry)
            except TypeError:
                try:
                    instance = plugin_cls(store, registry)
                except TypeError:
                    instance = plugin_cls(config)
        reg_fn = getattr(mod, "register_plugin_commands", None)
        if callable(reg_fn):
            reg_fn(registry)
        if instance is not None or callable(reg_fn):
            return instance
    return None


def build_kernel(
    config: AIOSConfig,
    enable_browser: bool = False,
) -> KernelContext:
    """Instantiate the AIOS kernel store, managers, registry, and available subsystems."""
    config.ensure_dirs()
    store = SQLiteStore(config.db_path)
    agents = AgentManager(store)
    agents.ensure_root()
    policy = PolicyEngine(store)
    auth = AuthManager(store)
    registry = CommandRegistry()

    register_kernel_commands(registry)
    register_supervisor_commands(registry)
    register_job_commands(registry)
    register_workflow_commands(registry)
    register_tracing_commands(registry)
    register_provider_commands(registry)
    register_routing_commands(registry)
    register_runtime_commands(registry)
    register_harness_commands(registry)
    register_delegation_commands(registry)
    from aios.mcp.client_manager import McpClientManager, register_mcp_client_commands

    register_mcp_client_commands(registry)
    register_skill_commands(registry)
    register_os_tool_commands(registry)
    register_channel_commands(registry)
    register_trigger_commands(registry)
    register_security_commands(registry)
    register_rbac_commands(registry)
    register_cost_commands(registry)
    register_box_commands(registry)
    register_brain_commands(registry)
    register_app_commands(registry)
    register_profile_commands(registry)
    register_desktop_commands(registry)
    memory = _init_optional_memory(store, registry)
    bus = _init_optional_bus(store, registry)
    wallet = _init_optional_wallet(config, store, policy, registry, bus=bus)
    browser = _init_optional_browser(config, policy, registry, enable_browser)
    plugins = _init_optional_plugins(config, store, registry)

    providers = ProviderManager(config, store, bus=bus)
    budgets = BudgetManager(store, bus=bus)
    router = ModelRouter(store, providers, budgets, bus=bus)

    rate_limiter = RateLimiter()
    tracer = TraceManager(store)
    supervisor = AgentSupervisor(
        store=store,
        config=config,
        bus=bus,
        agents=agents,
        auth=auth,
    )

    mcp_client = McpClientManager(
        config=config,
        store=store,
        registry=registry,
        policy=policy,
        bus=bus,
    )
    skills = SkillManager(config=config, store=store, bus=bus)
    os_tools = OSToolsService(config=config, store=store, policy=policy, bus=bus)
    security = SecurityManager(config=config, policy=policy, bus=bus)
    boxes = BoxManager(config=config, store=store, policy=policy, bus=bus)
    egress_guard = BoxEgressGuard(store)
    apps = AppManager(config=config, store=store, box_manager=boxes, policy=policy, bus=bus)
    profiles = ProfileManager(store=store, policy=policy, bus=bus)
    brain_embedder = BrainEmbedder(
        store=store,
        provider_embed_fn=_make_brain_embed_fn(router, providers),
    )
    brain = BrainManager(config=config, store=store, bus=bus, embedder=brain_embedder, policy=policy)
    brain_git = BrainGitSync(vault_root=brain.vault.active_root, home_dir=config.home_dir)
    register_brain_git_commands(registry, git_sync=brain_git)
    librarian = BrainLibrarian(brain)
    brain_mcp = BrainMCPServer(brain)
    harness_box = HarnessBoxBridge(boxes=boxes, brain=brain, store=store, bus=bus)
    register_harness_box_commands(registry, bridge=harness_box)
    desktop = VirtualDesktopManager(
        config=config,
        store=store,
        box_manager=boxes,
        policy=policy,
        bus=bus,
        taint_tracker=getattr(security, "taint", None),
    )
    from aios.security.eval_harness import AIOSEvalHarness, register_eval_commands

    eval_harness = AIOSEvalHarness()
    register_eval_commands(registry, harness=eval_harness)
    rbac = RBACManager(store=store, bus=bus)

    ctx = KernelContext(
        config=config,
        store=store,
        agents=agents,
        policy=policy,
        memory=memory,
        bus=bus,
        registry=registry,
        wallet=wallet,
        browser=browser,
        plugins=plugins,
        auth=auth,
        supervisor=supervisor,
        rate_limiter=rate_limiter,
        tracer=tracer,
        providers=providers,
        budgets=budgets,
        router=router,
        mcp_client=mcp_client,
        skills=skills,
        os_tools=os_tools,
        security=security,
        boxes=boxes,
        brain=brain,
        apps=apps,
        profiles=profiles,
        librarian=librarian,
        brain_mcp=brain_mcp,
        egress_guard=egress_guard,
        harness_box=harness_box,
        desktop=desktop,
        brain_git=brain_git,
        eval_harness=eval_harness,
        rbac=rbac,
        agent_id=config.default_agent,
        trace_id="",
        span_id="",
        parent_span_id=None,
    )
    boxes.bind_context(ctx)
    dispatcher = CommandDispatcher(ctx)
    ctx.jobs = JobManager(ctx, dispatcher)
    ctx.workflows = WorkflowEngine(ctx, dispatcher)
    ctx.runtime = AgentRuntime(ctx, dispatcher, router, bus=bus)
    ctx.harnesses = HarnessManager(
        config=config,
        store=store,
        agents=agents,
        auth=auth,
        policy=policy,
        supervisor=supervisor,
        bus=bus,
    )
    ctx.delegation = DelegationEngine(
        ctx=ctx,
        store=store,
        agents=agents,
        auth=auth,
        policy=policy,
        budgets=budgets,
        runtime=ctx.runtime,
        harnesses=ctx.harnesses,
        bus=bus,
    )
    swarms = SwarmCoordinator(
        store=store,
        brain=brain,
        boxes=boxes,
        delegation=ctx.delegation,
        policy=policy,
        bus=bus,
        agents=agents,
    )
    ctx.swarms = swarms
    register_swarm_commands(registry, coordinator=swarms)
    ctx.approval_inbox = ApprovalInbox(
        store=store,
        delegation=ctx.delegation,
        wallet=wallet,
        bus=bus,
        policy=policy,
    )
    ctx.channels = ChannelManager(
        ctx=ctx,
        config=config,
        store=store,
        bus=bus,
    )
    ctx.triggers = TriggerManager(
        ctx=ctx,
        store=store,
        bus=bus,
    )
    if bus is not None:
        ctx.triggers.attach_bus(bus)
    return ctx
