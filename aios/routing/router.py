from __future__ import annotations

import json
from typing import Any, Iterator, Optional, Sequence

from pydantic import BaseModel, ConfigDict, Field

from aios.core.errors import ProviderError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.providers.models import ChatMessage, ChatResponse, StreamChunk
from aios.providers.service import ProviderManager
from aios.routing.budgets import BudgetManager
from aios.store.sqlite_store import SQLiteStore


ROUTING_TIERS: tuple[str, ...] = ("planner", "coder", "fast", "vision", "embed")


class ModelRouter:
    """Routes LLM chat and embedding requests across providers/models with tiers, local-only policy, budgets, and fallback."""

    def __init__(
        self,
        store: SQLiteStore,
        providers: ProviderManager,
        budgets: BudgetManager,
        bus: Any = None,
    ) -> None:
        self.store = store
        self.providers = providers
        self.budgets = budgets
        self.bus = bus

    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    @staticmethod
    def _row_to_profile(row: Any, *, inherited_from: Optional[str] = None, agent_id_override: Optional[str] = None) -> dict[str, Any]:
        try:
            tiers = json.loads(row["tiers_json"]) if row["tiers_json"] else {}
            if not isinstance(tiers, dict):
                tiers = {}
        except ValueError:
            tiers = {}
        try:
            fallback = json.loads(row["fallback_json"]) if row["fallback_json"] else []
            if not isinstance(fallback, list):
                fallback = []
        except ValueError:
            fallback = []
        out: dict[str, Any] = {
            "agent_id": agent_id_override or str(row["agent_id"]),
            "default_model": row["default_model"],
            "tiers": tiers,
            "fallback": [str(x) for x in fallback if str(x).strip()],
            "local_only": bool(row["local_only"]),
            "updated_at": str(row["updated_at"]),
        }
        if inherited_from is not None:
            out["inherited_from"] = inherited_from
        return out

    def set_profile(
        self,
        agent_id: str,
        default_model: Optional[str] = None,
        tiers: Optional[dict[str, str]] = None,
        fallback: Optional[list[str]] = None,
        local_only: Optional[bool] = None,
    ) -> dict[str, Any]:
        aid = (agent_id or "").strip()
        if not aid:
            raise UsageError("agent_id must be a non-empty string.")

        existing_row = self.store.fetchone(
            "SELECT * FROM agent_model_profiles WHERE agent_id = ?",
            (aid,),
        )
        if existing_row is not None:
            existing = self._row_to_profile(existing_row)
            eff_default = default_model if default_model is not None else existing["default_model"]
            eff_tiers = dict(existing["tiers"])
            if tiers is not None:
                for k, v in tiers.items():
                    if v is None or str(v).strip() == "":
                        eff_tiers.pop(str(k), None)
                    else:
                        eff_tiers[str(k).strip().lower()] = str(v).strip()
            eff_fallback = (
                [str(x).strip() for x in fallback if str(x).strip()]
                if fallback is not None
                else list(existing["fallback"])
            )
            eff_local_only = bool(local_only) if local_only is not None else bool(existing["local_only"])
        else:
            eff_default = default_model.strip() if isinstance(default_model, str) and default_model.strip() else None
            eff_tiers = {}
            if tiers is not None:
                for k, v in tiers.items():
                    if v is not None and str(v).strip():
                        eff_tiers[str(k).strip().lower()] = str(v).strip()
            eff_fallback = [str(x).strip() for x in (fallback or []) if str(x).strip()]
            eff_local_only = bool(local_only) if local_only is not None else False

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_model_profiles (
                    agent_id, default_model, tiers_json, fallback_json, local_only, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    default_model = excluded.default_model,
                    tiers_json = excluded.tiers_json,
                    fallback_json = excluded.fallback_json,
                    local_only = excluded.local_only,
                    updated_at = excluded.updated_at
                """,
                (
                    aid,
                    eff_default,
                    json.dumps(eff_tiers, separators=(",", ":")),
                    json.dumps(eff_fallback, separators=(",", ":")),
                    1 if eff_local_only else 0,
                    now,
                ),
            )
        return self.get_profile(aid)

    def get_profile(self, agent_id: str) -> dict[str, Any]:
        aid = (agent_id or "root").strip() or "root"
        row = self.store.fetchone(
            "SELECT * FROM agent_model_profiles WHERE agent_id = ?",
            (aid,),
        )
        if row is not None:
            return self._row_to_profile(row)

        if aid != "root":
            root_row = self.store.fetchone(
                "SELECT * FROM agent_model_profiles WHERE agent_id = ?",
                ("root",),
            )
            if root_row is not None:
                return self._row_to_profile(root_row, inherited_from="root", agent_id_override=aid)

        return {
            "agent_id": aid,
            "default_model": None,
            "tiers": {},
            "fallback": [],
            "local_only": False,
            "updated_at": None,
        }

    def list_profiles(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall(
            "SELECT * FROM agent_model_profiles ORDER BY agent_id ASC"
        )
        return [self._row_to_profile(r) for r in rows]

    def _enabled_providers_map(self) -> dict[str, dict[str, Any]]:
        all_providers = self.providers.list_providers()
        return {p["provider_id"]: p for p in all_providers if p.get("enabled")}

    def _catalog_model_caps(self, provider_id: str, model_id: str) -> Optional[dict[str, bool]]:
        try:
            row = self.store.fetchone(
                """
                SELECT tools_supported, vision_supported, supports_embeddings, modalities_json
                FROM models
                WHERE provider_id = ? AND model_id = ?
                """,
                (provider_id, model_id),
            )
        except Exception:
            row = self.store.fetchone(
                """
                SELECT tools_supported, vision_supported, modalities_json
                FROM models
                WHERE provider_id = ? AND model_id = ?
                """,
                (provider_id, model_id),
            )
        if row is None:
            return None
        try:
            modalities = json.loads(row["modalities_json"]) if row["modalities_json"] else []
        except ValueError:
            modalities = []
        try:
            supports_embeddings = bool(row["supports_embeddings"]) or ("embeddings" in modalities)
        except (KeyError, IndexError):
            supports_embeddings = "embeddings" in modalities
        return {
            "tools_supported": bool(row["tools_supported"]),
            "vision_supported": bool(row["vision_supported"]),
            "supports_embeddings": supports_embeddings,
        }

    def _expand_spec(
        self,
        spec: str,
        enabled_providers: dict[str, dict[str, Any]],
    ) -> list[tuple[str, str]]:
        cleaned = (spec or "").strip()
        if not cleaned:
            return []

        if ":" in cleaned:
            pid, mid = cleaned.split(":", 1)
            pid = pid.strip().lower()
            mid = mid.strip()
            if pid in enabled_providers and mid:
                return [(pid, mid)]
            return []

        # Bare model_id: search catalog across enabled providers
        rows = self.store.fetchall(
            """
            SELECT provider_id, model_id
            FROM models
            WHERE model_id = ?
            ORDER BY provider_id ASC
            """,
            (cleaned,),
        )
        matches: list[tuple[str, str]] = []
        for row in rows:
            pid = str(row["provider_id"])
            if pid in enabled_providers:
                matches.append((pid, str(row["model_id"])))
        if matches:
            return matches

        # If not in catalog, try each enabled provider with the bare model_id
        return [(pid, cleaned) for pid in sorted(enabled_providers.keys())]

    def resolve_candidates(
        self,
        agent_id: str,
        model_spec: Optional[str] = None,
        tier: Optional[str] = None,
        require_tools: bool = False,
        require_vision: bool = False,
        require_embeddings: bool = False,
        local_only: Optional[bool] = None,
        provider_id: Optional[str] = None,
    ) -> list[tuple[str, str]]:
        profile = self.get_profile(agent_id)
        eff_local_only = bool(profile.get("local_only", False)) or bool(local_only)
        norm_tier = tier.strip().lower() if isinstance(tier, str) and tier.strip() else None
        if norm_tier == "local":
            eff_local_only = True
        eff_require_embeddings = bool(require_embeddings) or (norm_tier == "embed")

        enabled_providers = self._enabled_providers_map()
        if provider_id and provider_id.strip():
            norm_pid = provider_id.strip().lower()
            if norm_pid not in enabled_providers:
                return []
            enabled_providers = {norm_pid: enabled_providers[norm_pid]}
        if not enabled_providers:
            return []

        raw_specs: list[str] = []
        if model_spec and model_spec.strip():
            raw_specs.append(model_spec.strip())
        if norm_tier:
            tier_model = (profile.get("tiers") or {}).get(norm_tier)
            if tier_model:
                raw_specs.append(str(tier_model).strip())
        if not eff_require_embeddings:
            if profile.get("default_model"):
                raw_specs.append(str(profile["default_model"]).strip())
            for fb in profile.get("fallback") or []:
                if str(fb).strip():
                    raw_specs.append(str(fb).strip())

        # If no specs were configured or requested, discover from local model catalog
        if not raw_specs:
            catalog_models = self.providers.list_models(
                tools_only=require_tools and not eff_require_embeddings,
                vision_only=require_vision and not eff_require_embeddings,
                local_only=eff_local_only,
                embeddings_only=eff_require_embeddings,
            )
            for m in catalog_models:
                pid = str(m["provider_id"])
                if pid in enabled_providers:
                    raw_specs.append(f"{pid}:{m['model_id']}")

        candidates: list[tuple[str, str]] = []
        seen: set[tuple[str, str]] = set()
        for spec in raw_specs:
            for pid, mid in self._expand_spec(spec, enabled_providers):
                pair = (pid, mid)
                if pair in seen:
                    continue
                prov = enabled_providers.get(pid)
                if prov is None:
                    continue
                prov_meta = prov.get("meta") if isinstance(prov.get("meta"), dict) else {}
                is_local = bool(prov_meta["local"]) if "local" in prov_meta else bool(prov.get("local"))
                if eff_local_only and not is_local:
                    continue
                caps = self._catalog_model_caps(pid, mid)
                if caps is not None:
                    if require_tools and not caps["tools_supported"]:
                        continue
                    if require_vision and not caps["vision_supported"]:
                        continue
                    if eff_require_embeddings and not caps["supports_embeddings"]:
                        continue
                seen.add(pair)
                candidates.append(pair)

        return candidates

    def chat(
        self,
        agent_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        model_spec: Optional[str] = None,
        tier: Optional[str] = None,
        tools: Optional[list[dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        stream: bool = False,
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
        run_budget_usd: Optional[float] = None,
        current_run_usd: float = 0.0,
        require_vision: bool = False,
        tool_choice: Optional[Any] = None,
        local_only: Optional[bool] = None,
    ) -> ChatResponse | Iterator[StreamChunk]:
        candidates = self.resolve_candidates(
            agent_id=agent_id,
            model_spec=model_spec,
            tier=tier,
            require_tools=bool(tools),
            require_vision=require_vision,
            local_only=local_only,
        )
        if not candidates:
            raise ProviderError(
                "No eligible LLM provider/model candidates available for this request.",
                retryable=False,
                details={
                    "agent_id": agent_id,
                    "model_spec": model_spec,
                    "tier": tier,
                    "local_only": local_only,
                },
            )

        # Pre-check global/agent/task/run budgets before dispatching to any provider
        self.budgets.check_budget(
            agent_id=agent_id,
            provider_id=None,
            task_id=task_id,
            run_budget_usd=run_budget_usd,
            current_run_usd=current_run_usd,
        )

        last_err: Optional[ProviderError] = None
        for idx, (pid, mid) in enumerate(candidates):
            # Check provider-specific budget as well
            self.budgets.check_budget(
                agent_id=agent_id,
                provider_id=pid,
                task_id=task_id,
                run_budget_usd=run_budget_usd,
                current_run_usd=current_run_usd,
            )
            try:
                if stream:
                    raw_iter = self.providers.chat(
                        provider_id=pid,
                        model_id=mid,
                        messages=messages,
                        tools=tools,
                        tool_choice=tool_choice,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        stream=True,
                        agent_id=agent_id,
                        run_id=run_id,
                        task_id=task_id,
                    )
                    assert not isinstance(raw_iter, ChatResponse)
                    it = iter(raw_iter)
                    try:
                        first_chunk = next(it)
                    except StopIteration:
                        return iter(())

                    def _chained(
                        first: StreamChunk,
                        rest: Iterator[StreamChunk],
                    ) -> Iterator[StreamChunk]:
                        yield first
                        yield from rest

                    return _chained(first_chunk, it)

                return self.providers.chat(
                    provider_id=pid,
                    model_id=mid,
                    messages=messages,
                    tools=tools,
                    tool_choice=tool_choice,
                    temperature=temperature,
                    max_tokens=max_tokens,
                    stream=False,
                    agent_id=agent_id,
                    run_id=run_id,
                    task_id=task_id,
                )
            except ProviderError as exc:
                last_err = exc
                if idx + 1 < len(candidates):
                    next_pid, next_mid = candidates[idx + 1]
                    self._emit_event(
                        "llm.fallback",
                        agent_id,
                        {
                            "agent_id": agent_id,
                            "from_provider": pid,
                            "from_model": mid,
                            "to_provider": next_pid,
                            "to_model": next_mid,
                            "error": exc.message,
                            "run_id": run_id,
                            "task_id": task_id,
                        },
                    )
                    continue
                raise

        assert last_err is not None
        raise last_err

    def embed(
        self,
        agent_id: str,
        texts: Sequence[str],
        model_spec: Optional[str] = None,
        *,
        provider_id: Optional[str] = None,
        local_only: Optional[bool] = None,
        use_cache: bool = True,
        fallback_local: bool = True,
        local_dim: int = 256,
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
        run_budget_usd: Optional[float] = None,
        current_run_usd: float = 0.0,
    ) -> dict[str, Any]:
        """Route an embedding request using the first-class 'embed' tier with budget checks and fallback."""
        candidates = self.resolve_candidates(
            agent_id=agent_id,
            model_spec=model_spec,
            tier="embed",
            require_embeddings=True,
            local_only=local_only,
            provider_id=provider_id,
        )
        if not candidates:
            if fallback_local:
                return self.providers.embed_local_fallback(
                    texts=texts,
                    use_cache=use_cache,
                    local_dim=local_dim,
                    agent_id=agent_id,
                    run_id=run_id,
                    task_id=task_id,
                )
            raise ProviderError(
                "No eligible embedding provider/model candidates available for this request.",
                retryable=False,
                details={
                    "agent_id": agent_id,
                    "model_spec": model_spec,
                    "provider_id": provider_id,
                    "tier": "embed",
                    "local_only": local_only,
                },
            )

        self.budgets.check_budget(
            agent_id=agent_id,
            provider_id=None,
            task_id=task_id,
            run_budget_usd=run_budget_usd,
            current_run_usd=current_run_usd,
        )

        last_err: Optional[ProviderError] = None
        for idx, (pid, mid) in enumerate(candidates):
            self.budgets.check_budget(
                agent_id=agent_id,
                provider_id=pid,
                task_id=task_id,
                run_budget_usd=run_budget_usd,
                current_run_usd=current_run_usd,
            )
            try:
                return self.providers.embed(
                    texts=texts,
                    provider_id=pid,
                    model_id=mid,
                    use_cache=use_cache,
                    fallback_local=False,
                    local_dim=local_dim,
                    agent_id=agent_id,
                    run_id=run_id,
                    task_id=task_id,
                )
            except ProviderError as exc:
                last_err = exc
                if idx + 1 < len(candidates):
                    next_pid, next_mid = candidates[idx + 1]
                    self._emit_event(
                        "llm.fallback",
                        agent_id,
                        {
                            "agent_id": agent_id,
                            "tier": "embed",
                            "from_provider": pid,
                            "from_model": mid,
                            "to_provider": next_pid,
                            "to_model": next_mid,
                            "error": exc.message,
                            "run_id": run_id,
                            "task_id": task_id,
                        },
                    )
                    continue
                if fallback_local:
                    return self.providers.embed_local_fallback(
                        texts=texts,
                        use_cache=use_cache,
                        local_dim=local_dim,
                        agent_id=agent_id,
                        run_id=run_id,
                        task_id=task_id,
                    )
                raise

        assert last_err is not None
        raise last_err


# ---------------------------------------------------------------------------
# Kernel command specs & handlers
# ---------------------------------------------------------------------------


class RouteSetArgs(BaseModel):
    agent_id: str = "root"
    model: Optional[str] = None
    default_model: Optional[str] = None
    tier: Optional[str] = None
    tiers: Optional[dict[str, str]] = None
    fallbacks: Optional[list[str]] = None
    fallback: Optional[list[str]] = None
    local_only: Optional[bool] = None


class RouteShowArgs(BaseModel):
    agent_id: Optional[str] = None


class BudgetSetArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    agent_id: Optional[str] = None
    is_global: bool = Field(default=False, alias="global")
    limit_usd: Optional[float] = None
    period: str = "monthly"
    scope_type: Optional[str] = None
    scope_id: Optional[str] = None
    provider_id: Optional[str] = None
    task_id: Optional[str] = None
    max_usd_day: Optional[float] = None
    max_usd_total: Optional[float] = None
    max_tokens_day: Optional[int] = None
    max_tokens_total: Optional[int] = None
    hard_stop: bool = True


class BudgetShowArgs(BaseModel):
    agent_id: Optional[str] = None
    scope_type: Optional[str] = None
    scope_id: Optional[str] = None


class BudgetResetArgs(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    agent_id: Optional[str] = None
    is_global: bool = Field(default=False, alias="global")
    scope_type: Optional[str] = None
    scope_id: Optional[str] = None


def _resolve_budgets(ctx: Any) -> BudgetManager:
    mgr = getattr(ctx, "budgets", None)
    if mgr is not None:
        return mgr
    mgr = BudgetManager(ctx.store, bus=getattr(ctx, "bus", None))
    try:
        ctx.budgets = mgr
    except Exception:
        pass
    return mgr


def _resolve_router(ctx: Any) -> ModelRouter:
    rtr = getattr(ctx, "router", None)
    if rtr is not None:
        return rtr
    providers = getattr(ctx, "providers", None)
    if providers is None:
        providers = ProviderManager(ctx.config, ctx.store, bus=getattr(ctx, "bus", None))
        try:
            ctx.providers = providers
        except Exception:
            pass
    budgets = _resolve_budgets(ctx)
    rtr = ModelRouter(ctx.store, providers, budgets, bus=getattr(ctx, "bus", None))
    try:
        ctx.router = rtr
    except Exception:
        pass
    return rtr


def _handle_route_set(ctx: Any, args: RouteSetArgs) -> dict[str, Any]:
    router = _resolve_router(ctx)
    eff_default = args.default_model
    eff_tiers: Optional[dict[str, str]] = dict(args.tiers) if args.tiers is not None else None

    if args.tier and args.model:
        eff_tiers = eff_tiers or {}
        eff_tiers[args.tier] = args.model
    elif args.model and eff_default is None:
        eff_default = args.model

    eff_fallback = args.fallback if args.fallback is not None else args.fallbacks
    return router.set_profile(
        agent_id=args.agent_id,
        default_model=eff_default,
        tiers=eff_tiers,
        fallback=eff_fallback,
        local_only=args.local_only,
    )


def _handle_route_show(ctx: Any, args: RouteShowArgs) -> dict[str, Any]:
    router = _resolve_router(ctx)
    if args.agent_id:
        return router.get_profile(args.agent_id)
    return {
        "profiles": router.list_profiles(),
        "root": router.get_profile("root"),
    }


def _handle_budget_set(ctx: Any, args: BudgetSetArgs) -> dict[str, Any]:
    budgets = _resolve_budgets(ctx)
    if args.scope_type:
        stype = args.scope_type
        sid = args.scope_id or ("*" if stype == "global" else "")
    elif args.is_global:
        stype, sid = "global", "*"
    elif args.agent_id:
        stype, sid = "agent", args.agent_id
    elif args.provider_id:
        stype, sid = "provider", args.provider_id
    elif args.task_id:
        stype, sid = "task", args.task_id
    else:
        stype, sid = "global", "*"

    max_usd_day = args.max_usd_day
    max_usd_total = args.max_usd_total
    if args.limit_usd is not None:
        period = (args.period or "monthly").strip().lower()
        if period in ("day", "daily") and max_usd_day is None:
            max_usd_day = args.limit_usd
        elif max_usd_total is None:
            max_usd_total = args.limit_usd

    return budgets.set_budget(
        scope_type=stype,
        scope_id=sid,
        max_usd_day=max_usd_day,
        max_usd_total=max_usd_total,
        max_tokens_day=args.max_tokens_day,
        max_tokens_total=args.max_tokens_total,
        hard_stop=args.hard_stop,
    )


def _handle_budget_show(ctx: Any, args: BudgetShowArgs) -> dict[str, Any]:
    budgets = _resolve_budgets(ctx)
    if args.agent_id and not args.scope_type:
        items = budgets.list_budgets(scope_type="agent", scope_id=args.agent_id)
    else:
        items = budgets.list_budgets(scope_type=args.scope_type, scope_id=args.scope_id)
    return {"budgets": items}


def _handle_budget_reset(ctx: Any, args: BudgetResetArgs) -> dict[str, Any]:
    budgets = _resolve_budgets(ctx)
    if args.scope_type:
        stype = args.scope_type
        sid = args.scope_id or ("*" if stype == "global" else "")
    elif args.agent_id:
        stype, sid = "agent", args.agent_id
    else:
        stype, sid = "global", "*"
    return budgets.reset_budget(stype, sid)


def register_routing_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="route.set",
            description="Configure model routing profile, tiers, fallback chain, and local-only policy for an agent.",
            args_model=RouteSetArgs,
            required_capability="provider.write",
            handler=_handle_route_set,
        ),
        CommandSpec(
            name="route.show",
            description="Show model routing profile for an agent or list all configured profiles.",
            args_model=RouteShowArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_route_show,
        ),
        CommandSpec(
            name="budget.set",
            description="Configure USD or token spending limits for global, agent, provider, or task scope.",
            args_model=BudgetSetArgs,
            required_capability="provider.write",
            handler=_handle_budget_set,
        ),
        CommandSpec(
            name="budget.show",
            description="Show configured spending budgets and current usage.",
            args_model=BudgetShowArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_budget_show,
        ),
        CommandSpec(
            name="budget.reset",
            description="Remove/reset a configured spending budget.",
            args_model=BudgetResetArgs,
            required_capability="provider.write",
            handler=_handle_budget_reset,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
