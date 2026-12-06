from __future__ import annotations

import asyncio
import fnmatch
import json
import threading
import uuid
from typing import Any, AsyncIterator, Optional

from pydantic import BaseModel, Field

from aios.core.errors import InternalError, UsageError
from aios.core.models import KernelEvent, utc_now_iso
from aios.store.sqlite_store import SQLiteStore


class _EventSubscription:
    """Supports both `async for ev in bus.subscribe(...)` and `async with bus.subscribe(...) as sub:`."""

    def __init__(self, bus: "EventBus", topic: str, max_queue_size: int = 1000) -> None:
        self._bus = bus
        self._topic = topic
        self._max_queue_size = max_queue_size
        self._sub_id = uuid.uuid4().hex
        self._queue: Optional[asyncio.Queue[KernelEvent]] = None
        self._registered = False
        self._closed = False
        self._try_register()

    def _try_register(self) -> None:
        if self._registered or self._closed:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._queue = asyncio.Queue(maxsize=self._max_queue_size)
        self._bus._register_subscriber(self._sub_id, self._topic, self._queue, loop)
        self._registered = True

    async def __aenter__(self) -> "_EventSubscription":
        self._try_register()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()

    def __aiter__(self) -> "_EventSubscription":
        self._try_register()
        return self

    async def __anext__(self) -> KernelEvent:
        if self._closed:
            raise StopAsyncIteration
        self._try_register()
        if self._queue is None:
            raise StopAsyncIteration
        return await self._queue.get()

    async def aclose(self) -> None:
        if not self._closed:
            self._closed = True
            self._bus._unregister_subscriber(self._sub_id)

    def __del__(self) -> None:
        if self._registered and not self._closed:
            self._bus._unregister_subscriber(self._sub_id)


class EventBus:
    """SQLite-backed kernel event bus with wildcard history queries and live asyncio subscriptions."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store
        self._sub_lock = threading.Lock()
        self._subscribers: dict[
            str, tuple[str, asyncio.Queue[KernelEvent], asyncio.AbstractEventLoop]
        ] = {}

    def _register_subscriber(
        self,
        sub_id: str,
        topic: str,
        queue: asyncio.Queue[KernelEvent],
        loop: asyncio.AbstractEventLoop,
    ) -> None:
        with self._sub_lock:
            self._subscribers[sub_id] = (topic, queue, loop)

    def _unregister_subscriber(self, sub_id: str) -> None:
        with self._sub_lock:
            self._subscribers.pop(sub_id, None)

    @staticmethod
    def _enqueue_event(queue: asyncio.Queue[KernelEvent], event: KernelEvent) -> None:
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    def publish(
        self,
        topic: str,
        payload: Optional[dict[str, Any]] = None,
        agent_id: str = "root",
    ) -> KernelEvent:
        if not topic:
            raise UsageError("Event topic must be a non-empty string.")

        payload_dict = dict(payload) if payload is not None else {}
        try:
            payload_json = json.dumps(payload_dict)
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Event payload must be JSON-serializable: {exc}") from exc

        timestamp = utc_now_iso()
        with self.store.transaction(immediate=True):
            cursor = self.store.execute(
                """
                INSERT INTO events (topic, agent_id, payload_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (topic, agent_id, payload_json, timestamp),
            )
            event_id = cursor.lastrowid

        event = KernelEvent(
            id=event_id,
            topic=topic,
            agent_id=agent_id,
            payload=payload_dict,
            timestamp=timestamp,
        )

        with self._sub_lock:
            subscribers = list(self._subscribers.values())

        try:
            running_loop: Optional[asyncio.AbstractEventLoop] = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        for sub_topic, queue, loop in subscribers:
            if not fnmatch.fnmatchcase(topic, sub_topic):
                continue
            if running_loop is loop:
                self._enqueue_event(queue, event)
            else:
                try:
                    if not loop.is_closed():
                        loop.call_soon_threadsafe(self._enqueue_event, queue, event)
                except RuntimeError:
                    pass

        return event

    def history(
        self,
        topic: Optional[str] = None,
        since_id: Optional[int] = None,
        limit: int = 50,
    ) -> list[KernelEvent]:
        if limit < 0:
            raise UsageError("limit must be non-negative.")

        conditions: list[str] = []
        params: list[Any] = []

        if since_id is not None:
            conditions.append("id > ?")
            params.append(since_id)

        has_wildcard = False
        if topic is not None and topic != "*":
            if any(ch in topic for ch in ("*", "?", "[")):
                has_wildcard = True
                literal_prefix = []
                for ch in topic:
                    if ch in ("*", "?", "["):
                        break
                    literal_prefix.append(ch)
                if literal_prefix:
                    prefix_str = (
                        "".join(literal_prefix)
                        .replace("\\", "\\\\")
                        .replace("%", "\\%")
                        .replace("_", "\\_")
                    )
                    conditions.append("topic LIKE ? ESCAPE '\\'")
                    params.append(f"{prefix_str}%")
            else:
                conditions.append("topic = ?")
                params.append(topic)

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        order_dir = "ASC" if since_id is not None else "DESC"
        sql = f"""
            SELECT id, topic, agent_id, payload_json, created_at
            FROM events
            {where_clause}
            ORDER BY id {order_dir}
        """
        if not has_wildcard:
            sql += "\nLIMIT ?"
            params.append(limit)

        rows = self.store.fetchall(sql, params)
        events: list[KernelEvent] = []
        for row in rows:
            if has_wildcard and topic is not None:
                if not fnmatch.fnmatchcase(row["topic"], topic):
                    continue
            events.append(
                KernelEvent(
                    id=row["id"],
                    topic=row["topic"],
                    agent_id=row["agent_id"],
                    payload=json.loads(row["payload_json"]),
                    timestamp=row["created_at"],
                )
            )
            if len(events) >= limit:
                break

        if since_id is None:
            events.reverse()
        return events

    def subscribe(self, topic: str = "*") -> AsyncIterator[KernelEvent]:
        if not topic:
            raise UsageError("Subscription topic pattern must be non-empty.")
        return _EventSubscription(self, topic)


class BusPublishArgs(BaseModel):
    topic: str = Field(..., description="Event topic")
    payload: dict[str, Any] = Field(default_factory=dict, description="Event JSON payload")
    agent_id: Optional[str] = Field(None, description="Publishing agent ID")


class BusHistoryArgs(BaseModel):
    topic: Optional[str] = Field(None, description="Topic or wildcard pattern (e.g. wallet.*)")
    since_id: Optional[int] = Field(None, description="Return events with id > since_id")
    limit: int = Field(50, ge=0, description="Maximum events to return")


def _resolve_event_bus(ctx: Any) -> EventBus:
    for attr in ("bus", "event_bus"):
        bus = getattr(ctx, attr, None)
        if bus is not None:
            return bus
    store = getattr(ctx, "store", None)
    if store is not None:
        return EventBus(store)
    raise InternalError("EventBus is not available in command context.")


def _coerce_args(args: Any, model: type[BaseModel]) -> Any:
    if isinstance(args, model):
        return args
    if isinstance(args, dict):
        return model(**args)
    if isinstance(args, BaseModel):
        return model(**args.model_dump())
    return args


def _build_command_spec(
    spec_cls: type[Any],
    *,
    name: str,
    description: str,
    args_model: type[BaseModel],
    handler: Any,
    required_capability: str,
) -> Any:
    fields = getattr(spec_cls, "model_fields", {})
    if "required_capability" in fields or "args_model" in fields:
        kwargs: dict[str, Any] = {
            "name": name,
            "description": description,
            "args_model": args_model,
            "handler": handler,
            "required_capability": required_capability,
            "requires_daemon": False,
            "tool_name": "aios_" + name.replace(".", "_").replace("-", "_"),
        }
        return spec_cls(**{k: v for k, v in kwargs.items() if k in fields})
    return spec_cls(
        name=name,
        capability=required_capability,
        handler=handler,
        description=description,
    )


def _check_topic_acl(ctx: Any, topic: str) -> None:
    policy = getattr(ctx, "policy", None)
    check_fn = getattr(policy, "check_bus_topic", None)
    if callable(check_fn):
        caller_agent = getattr(ctx, "agent_id", "root")
        check_fn(caller_agent, topic)


def _resolve_effective_agent_id(ctx: Any, requested_agent_id: Optional[str]) -> str:
    caller_agent = getattr(ctx, "agent_id", "root")
    if requested_agent_id is None or requested_agent_id == caller_agent:
        return caller_agent
    if caller_agent != "root":
        from aios.core.errors import PolicyDeniedError

        raise PolicyDeniedError(
            f"Agent '{caller_agent}' cannot forge agent_id='{requested_agent_id}'",
            details={"caller_agent": caller_agent, "requested_agent_id": requested_agent_id},
        )
    return requested_agent_id


def register_bus_commands(registry: Any) -> None:
    from aios.kernel.registry import CommandSpec

    def handle_publish(ctx: Any, args: BusPublishArgs) -> dict[str, Any]:
        parsed: BusPublishArgs = _coerce_args(args, BusPublishArgs)
        _check_topic_acl(ctx, parsed.topic)
        agent_id = _resolve_effective_agent_id(ctx, parsed.agent_id)
        bus = _resolve_event_bus(ctx)
        event = bus.publish(topic=parsed.topic, payload=parsed.payload, agent_id=agent_id)
        return event.model_dump()

    def handle_history(ctx: Any, args: BusHistoryArgs) -> list[dict[str, Any]]:
        parsed: BusHistoryArgs = _coerce_args(args, BusHistoryArgs)
        if parsed.topic is not None and not any(ch in parsed.topic for ch in ("*", "?", "[")):
            _check_topic_acl(ctx, parsed.topic)
        bus = _resolve_event_bus(ctx)
        events = bus.history(topic=parsed.topic, since_id=parsed.since_id, limit=parsed.limit)
        policy = getattr(ctx, "policy", None)
        check_fn = getattr(policy, "check_bus_topic", None)
        caller_agent = getattr(ctx, "agent_id", "root")
        if callable(check_fn) and caller_agent != "root":
            filtered: list[dict[str, Any]] = []
            for event in events:
                try:
                    check_fn(caller_agent, event.topic)
                    filtered.append(event.model_dump())
                except Exception:
                    continue
            return filtered
        return [event.model_dump() for event in events]

    specs = [
        ("bus.publish", "Publish an event to the kernel event bus", BusPublishArgs, handle_publish, "bus.publish", False),
        ("bus.history", "Query historical kernel events", BusHistoryArgs, handle_history, "bus.read", True),
    ]
    for name, description, args_model, handler, cap, read_only in specs:
        spec = _build_command_spec(
            CommandSpec,
            name=name,
            description=description,
            args_model=args_model,
            handler=handler,
            required_capability=cap,
        )
        if hasattr(spec, "read_only"):
            spec.read_only = read_only
        registry.register(spec)
