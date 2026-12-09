from __future__ import annotations

import json
import re
import threading
from typing import Any, Optional, TYPE_CHECKING

from pydantic import BaseModel

from aios.core.errors import (
    ApprovalRequiredError,
    BudgetExceededError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.kernel.dispatcher import _redact_sensitive
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.providers.models import ChatResponse

if TYPE_CHECKING:
    from aios.kernel.context import KernelContext
    from aios.kernel.dispatcher import CommandDispatcher
    from aios.routing.router import ModelRouter

_DEFAULT_SYSTEM_PROMPT = (
    "You are an autonomous AIOS agent. Use the provided AIOS kernel tools to inspect state, "
    "perform actions, and accomplish the user's goal accurately and safely. "
    "When you have completed the goal, respond directly with a clear, concise final answer."
)
_OPENAI_TOOL_NAME_RE = re.compile(r"[^a-zA-Z0-9_-]")
_MAX_CONTEXT_MESSAGES = 24
_MAX_PERSISTED_BRAIN_MESSAGES = 40
_MAX_TOOLS_DEFAULT = 64


def _bound_persisted_messages(
    messages: list[dict[str, Any]],
    max_messages: int = _MAX_PERSISTED_BRAIN_MESSAGES,
) -> list[dict[str, Any]]:
    """Bound persisted message tail when Brain lossless event capture is active."""
    if len(messages) <= max_messages:
        return list(messages)

    head_end = 0
    while head_end < len(messages) and str(messages[head_end].get("role") or "") == "system":
        head_end += 1

    head = list(messages[:head_end])
    conv = list(messages[head_end:])
    tail_budget = max(1, max_messages - len(head))
    if len(conv) <= tail_budget:
        return head + conv

    tail = conv[-tail_budget:]
    while len(tail) > 1 and str(tail[0].get("role") or "") == "tool":
        tail.pop(0)
    return head + tail


def sanitize_tool_name(command_name: str) -> str:
    """Map dotted AIOS command names (e.g. 'browser.open') to OpenAI-safe tool names ('browser__open')."""
    replaced = command_name.replace(".", "__")
    return _OPENAI_TOOL_NAME_RE.sub("_", replaced)


def unsanitize_tool_name(tool_name: str) -> str:
    """Map OpenAI-safe tool names ('browser__open') back to dotted AIOS command names ('browser.open')."""
    return tool_name.replace("__", ".")


def compact_messages(
    messages: list[dict[str, Any]],
    max_messages: int = _MAX_CONTEXT_MESSAGES,
) -> list[dict[str, Any]]:
    """Trim/summarize oldest tool outputs while keeping system prompt, initial goal, and recent turns."""
    if len(messages) <= max_messages:
        return messages

    # Preserve leading system messages + first user goal message
    head_end = 0
    while head_end < len(messages) and messages[head_end].get("role") == "system":
        head_end += 1
    if head_end < len(messages) and messages[head_end].get("role") == "user":
        head_end += 1

    head = list(messages[:head_end])
    rest = list(messages[head_end:])

    # Keep the most recent turns intact
    tail_budget = max(8, max_messages - len(head) - 1)
    if len(rest) <= tail_budget:
        return head + rest

    middle = rest[:-tail_budget]
    tail = rest[-tail_budget:]

    # Avoid starting tail on an orphaned tool message
    while tail and tail[0].get("role") == "tool" and middle:
        tail.insert(0, middle.pop())

    summary_parts: list[str] = []
    for m in middle:
        role = str(m.get("role", ""))
        if role == "tool":
            tname = m.get("name") or m.get("tool_call_id") or "tool"
            content = str(m.get("content") or "")
            snippet = content[:160].replace("\n", " ")
            if len(content) > 160:
                snippet += "..."
            summary_parts.append(f"[tool:{tname}] {snippet}")
        elif role == "assistant":
            tcs = m.get("tool_calls") or []
            if tcs:
                names = [
                    str((tc.get("function") or {}).get("name") or tc.get("name") or "")
                    for tc in tcs
                    if isinstance(tc, dict)
                ]
                summary_parts.append(f"[assistant called {', '.join(n for n in names if n)}]")
            elif m.get("content"):
                content = str(m.get("content"))[:160].replace("\n", " ")
                summary_parts.append(f"[assistant] {content}")
        elif role == "user" and m.get("content"):
            content = str(m.get("content"))[:160].replace("\n", " ")
            summary_parts.append(f"[user] {content}")

    summary_msg = {
        "role": "system",
        "content": "Compacted earlier conversation history:\n" + "\n".join(summary_parts[-12:]),
    }
    return head + [summary_msg] + tail


class AgentRuntime:
    """Native autonomous ReAct tool-calling agent runtime backed by SQLite persistence."""

    def __init__(
        self,
        ctx: KernelContext,
        dispatcher: CommandDispatcher,
        router: ModelRouter,
        bus: Any = None,
    ) -> None:
        self.ctx = ctx
        self.dispatcher = dispatcher
        self.router = router
        self.bus = bus if bus is not None else getattr(ctx, "bus", None)
        self._cancel_lock = threading.Lock()
        self._cancelled_runs: set[str] = set()
        self._brain_assembler: Any = None
        self._brain_assembler_ref: Any = None

    def _get_context_assembler(self) -> Any:
        brain = getattr(self.ctx, "brain", None)
        if brain is None:
            return None
        if self._brain_assembler is None or self._brain_assembler_ref is not brain:
            from aios.brain.context_assembler import BrainContextAssembler

            self._brain_assembler = BrainContextAssembler(brain)
            self._brain_assembler_ref = brain
        return self._brain_assembler

    def _capture_brain_turn(
        self,
        *,
        agent_id: str,
        run_id: str,
        role: str,
        content: Any,
        tool_name: Optional[str] = None,
        meta: Optional[dict[str, Any]] = None,
    ) -> None:
        assembler = self._get_context_assembler()
        if assembler is None:
            return
        try:
            assembler.capture_turn(
                agent_id=agent_id,
                run_id=run_id,
                role=role,
                content=content,
                tool_name=tool_name,
                meta=meta,
            )
        except Exception:
            pass

    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def _is_cancelled(self, run_id: str) -> bool:
        with self._cancel_lock:
            if run_id in self._cancelled_runs:
                return True
        row = self.ctx.store.fetchone(
            "SELECT status FROM agent_runs WHERE run_id = ?",
            (run_id,),
        )
        return bool(row is not None and str(row["status"]) == "cancelled")

    def build_tools(
        self,
        agent_id: str,
        tool_prefixes: Optional[list[str]] = None,
        max_tools: int = _MAX_TOOLS_DEFAULT,
    ) -> tuple[list[dict[str, Any]], dict[str, str]]:
        """Build OpenAI-format tool definitions filtered by policy and optional prefixes."""
        tools: list[dict[str, Any]] = []
        name_map: dict[str, str] = {}
        used_names: set[str] = set()

        norm_prefixes = [p.strip() for p in (tool_prefixes or []) if p and p.strip()]
        for spec in self.ctx.registry.list_specs():
            if spec.name.startswith("runtime."):
                continue
            if norm_prefixes and not any(spec.name.startswith(p) for p in norm_prefixes):
                continue
            if not self.ctx.policy.has_capability(agent_id, spec.required_capability):
                continue

            base_name = sanitize_tool_name(spec.name)[:64]
            safe_name = base_name
            if safe_name in used_names:
                suffix_idx = 2
                while True:
                    suffix = f"_{suffix_idx}"
                    candidate = f"{base_name[: 64 - len(suffix)]}{suffix}"
                    if candidate not in used_names:
                        safe_name = candidate
                        break
                    suffix_idx += 1
            used_names.add(safe_name)

            name_map[safe_name] = spec.name
            name_map[spec.name] = spec.name
            name_map.setdefault(spec.tool_name, spec.name)

            tools.append(
                {
                    "type": "function",
                    "function": {
                        "name": safe_name,
                        "description": spec.description,
                        "parameters": spec.args_model.model_json_schema(),
                    },
                }
            )
            if max_tools > 0 and len(tools) >= max_tools:
                break

        return tools, name_map

    def _resolve_command_name(self, raw_tool_name: str, name_map: dict[str, str]) -> str:
        if raw_tool_name in name_map:
            return name_map[raw_tool_name]
        if self.ctx.registry.get(raw_tool_name) is not None:
            return raw_tool_name
        dotted = unsanitize_tool_name(raw_tool_name)
        if self.ctx.registry.get(dotted) is not None:
            return dotted
        by_tool = self.ctx.registry.get_by_tool_name(raw_tool_name)
        if by_tool is not None:
            return by_tool.name
        return dotted

    def _record_step(
        self,
        *,
        run_id: str,
        step_index: int,
        kind: str,
        content: dict[str, Any],
        tokens_in: int = 0,
        tokens_out: int = 0,
        cost_usd: float = 0.0,
        latency_ms: float = 0.0,
    ) -> None:
        now = utc_now_iso()
        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_run_steps (
                    run_id, step_index, kind, content_json,
                    tokens_in, tokens_out, cost_usd, latency_ms, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    int(step_index),
                    kind,
                    json.dumps(content, default=str, separators=(",", ":")),
                    int(tokens_in),
                    int(tokens_out),
                    float(cost_usd),
                    float(latency_ms),
                    now,
                ),
            )

    def _update_run(
        self,
        run_id: str,
        *,
        status: Optional[str] = None,
        step_count: Optional[int] = None,
        max_steps: Optional[int] = None,
        tokens_in: Optional[int] = None,
        tokens_out: Optional[int] = None,
        cost_usd: Optional[float] = None,
        final_answer: Optional[str] = None,
        error_text: Optional[str] = None,
        state: Optional[dict[str, Any]] = None,
        model_spec: Optional[str] = None,
        tier: Optional[str] = None,
        budget_usd: Optional[float] = None,
    ) -> None:
        fields: list[str] = ["updated_at = ?"]
        params: list[Any] = [utc_now_iso()]

        if status is not None:
            fields.append("status = ?")
            params.append(status)
        if step_count is not None:
            fields.append("step_count = ?")
            params.append(int(step_count))
        if max_steps is not None:
            fields.append("max_steps = ?")
            params.append(int(max_steps))
        if tokens_in is not None:
            fields.append("tokens_in = ?")
            params.append(int(tokens_in))
        if tokens_out is not None:
            fields.append("tokens_out = ?")
            params.append(int(tokens_out))
        if cost_usd is not None:
            fields.append("cost_usd = ?")
            params.append(float(cost_usd))
        if final_answer is not None:
            fields.append("final_answer = ?")
            params.append(final_answer)
        if error_text is not None:
            fields.append("error_text = ?")
            params.append(error_text)
        if state is not None:
            fields.append("state_json = ?")
            params.append(json.dumps(state, default=str, separators=(",", ":")))
        if model_spec is not None:
            fields.append("model_spec = ?")
            params.append(model_spec)
        if tier is not None:
            fields.append("tier = ?")
            params.append(tier)
        if budget_usd is not None:
            fields.append("budget_usd = ?")
            params.append(float(budget_usd))

        params.append(run_id)
        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                f"UPDATE agent_runs SET {', '.join(fields)} WHERE run_id = ?",
                tuple(params),
            )

    def _row_to_run_dict(self, row: Any, steps: Optional[list[dict[str, Any]]] = None) -> dict[str, Any]:
        out: dict[str, Any] = {
            "run_id": str(row["run_id"]),
            "agent_id": str(row["agent_id"]),
            "goal": str(row["goal"]),
            "model_spec": row["model_spec"],
            "tier": row["tier"],
            "status": str(row["status"]),
            "step_count": int(row["step_count"]),
            "max_steps": int(row["max_steps"]),
            "tokens_in": int(row["tokens_in"]),
            "tokens_out": int(row["tokens_out"]),
            "cost_usd": round(float(row["cost_usd"]), 8),
            "budget_usd": float(row["budget_usd"]) if row["budget_usd"] is not None else None,
            "final_answer": row["final_answer"],
            "error_text": row["error_text"],
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }
        if steps is not None:
            out["steps"] = steps
        return out

    def _extract_recalled_notes(
        self,
        assembled: dict[str, Any],
        recalled_notes: list[dict[str, str]],
        seen_ids: set[str],
        limit: int = 12,
    ) -> None:
        if len(recalled_notes) >= limit or not isinstance(assembled, dict):
            return

        candidates: list[dict[str, Any]] = []
        for key in ("pinned_notes", "relevant_notes", "notes_used"):
            items = assembled.get(key)
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict):
                        candidates.append(item)

        missing_kind_ids: list[str] = []
        staged: list[dict[str, str]] = []
        for item in candidates:
            if len(recalled_notes) + len(staged) >= limit:
                break
            nid = str(item.get("node_id") or "").strip()
            if not nid or nid in seen_ids:
                continue
            seen_ids.add(nid)
            kind = str(item.get("kind") or "").strip()
            if not kind:
                missing_kind_ids.append(nid)
            staged.append(
                {
                    "node_id": nid,
                    "title": str(item.get("title") or nid),
                    "space": str(item.get("space") or ""),
                    "kind": kind,
                }
            )

        kind_map: dict[str, str] = {}
        if missing_kind_ids:
            try:
                marks = ",".join("?" for _ in missing_kind_ids)
                rows = self.ctx.store.fetchall(
                    f"SELECT node_id, kind FROM brain_nodes WHERE node_id IN ({marks})",
                    tuple(missing_kind_ids),
                )
                for r in rows:
                    kind_map[str(r["node_id"])] = str(r["kind"] or "note")
            except Exception:
                pass

        for entry in staged:
            if not entry["kind"]:
                entry["kind"] = kind_map.get(entry["node_id"], "note")
            recalled_notes.append(entry)

    def _execute_loop(
        self,
        *,
        run_id: str,
        agent_id: str,
        messages: list[dict[str, Any]],
        model_spec: Optional[str],
        tier: Optional[str],
        budget_usd: Optional[float],
        max_steps: int,
        tool_prefixes: Optional[list[str]],
        step_count: int,
        tokens_in: int,
        tokens_out: int,
        cost_usd: float,
    ) -> dict[str, Any]:
        tools, name_map = self.build_tools(agent_id=agent_id, tool_prefixes=tool_prefixes)
        recalled_notes: list[dict[str, str]] = []
        recalled_seen: set[str] = set()

        def _snapshot() -> dict[str, Any]:
            persisted_msgs = (
                _bound_persisted_messages(messages)
                if self._get_context_assembler() is not None
                else messages
            )
            return {
                "messages": persisted_msgs,
                "tool_prefixes": tool_prefixes,
            }

        def _finish() -> dict[str, Any]:
            res = self.get_run(run_id, include_steps=True)
            res["recalled_notes"] = list(recalled_notes)
            return res

        while step_count < max_steps:
            if self._is_cancelled(run_id):
                self._update_run(
                    run_id,
                    status="cancelled",
                    step_count=step_count,
                    tokens_in=tokens_in,
                    tokens_out=tokens_out,
                    cost_usd=cost_usd,
                    state=_snapshot(),
                )
                self._emit_event("runtime.run.cancelled", agent_id, {"run_id": run_id, "step_count": step_count})
                return _finish()

            assembler = self._get_context_assembler()
            if assembler is not None:
                goal_text = ""
                for m in messages:
                    if str(m.get("role") or "") == "user" and m.get("content"):
                        goal_text = str(m["content"])
                        break
                assembled = assembler.assemble_context(
                    agent_id=agent_id,
                    goal=goal_text,
                    recent_messages=messages,
                    max_tokens=6000,
                    run_id=run_id,
                )
                self._extract_recalled_notes(assembled, recalled_notes, recalled_seen, limit=12)
                prompt_messages = assembled["messages"]
            else:
                if len(messages) > _MAX_CONTEXT_MESSAGES:
                    messages = compact_messages(messages, max_messages=_MAX_CONTEXT_MESSAGES)
                prompt_messages = messages

            try:
                raw_resp = self.router.chat(
                    agent_id=agent_id,
                    messages=prompt_messages,
                    model_spec=model_spec,
                    tier=tier,
                    tools=tools if tools else None,
                    stream=False,
                    run_id=run_id,
                    run_budget_usd=budget_usd,
                    current_run_usd=cost_usd,
                )
                assert isinstance(raw_resp, ChatResponse)
                resp = raw_resp
            except BudgetExceededError as exc:
                self._update_run(
                    run_id,
                    status="budget_exceeded",
                    step_count=step_count,
                    tokens_in=tokens_in,
                    tokens_out=tokens_out,
                    cost_usd=cost_usd,
                    error_text=exc.message,
                    state=_snapshot(),
                )
                self._emit_event(
                    "runtime.run.failed",
                    agent_id,
                    {"run_id": run_id, "status": "budget_exceeded", "error": exc.message},
                )
                return _finish()
            except Exception as exc:
                err_msg = getattr(exc, "message", None) or str(exc) or exc.__class__.__name__
                self._update_run(
                    run_id,
                    status="failed",
                    step_count=step_count,
                    tokens_in=tokens_in,
                    tokens_out=tokens_out,
                    cost_usd=cost_usd,
                    error_text=err_msg,
                    state=_snapshot(),
                )
                self._emit_event(
                    "runtime.run.failed",
                    agent_id,
                    {"run_id": run_id, "status": "failed", "error": err_msg},
                )
                return _finish()

            step_count += 1
            tokens_in += resp.usage.tokens_in
            tokens_out += resp.usage.tokens_out
            cost_usd += resp.usage.cost_usd

            security = getattr(self.ctx, "security", None)
            if security is not None:
                security.record_spend(agent_id=agent_id, cost_usd=resp.usage.cost_usd, run_id=run_id)

            redacted_tool_calls = [
                {
                    "id": tc.id,
                    "name": tc.name,
                    "arguments": _redact_sensitive(tc.arguments),
                }
                for tc in resp.tool_calls
            ]
            self._record_step(
                run_id=run_id,
                step_index=step_count,
                kind="llm",
                content={
                    "provider_id": resp.provider_id,
                    "model_id": resp.model_id,
                    "content": resp.content,
                    "tool_calls": redacted_tool_calls,
                    "finish_reason": resp.finish_reason,
                },
                tokens_in=resp.usage.tokens_in,
                tokens_out=resp.usage.tokens_out,
                cost_usd=resp.usage.cost_usd,
                latency_ms=resp.latency_ms,
            )

            assistant_msg: dict[str, Any] = {
                "role": "assistant",
                "content": resp.content or "",
            }
            if resp.tool_calls:
                assistant_msg["tool_calls"] = [tc.to_openai_dict() for tc in resp.tool_calls]
            messages.append(assistant_msg)
            self._capture_brain_turn(
                agent_id=agent_id,
                run_id=run_id,
                role="assistant",
                content=resp.content or "",
                meta={
                    "step_index": step_count,
                    "provider_id": resp.provider_id,
                    "model_id": resp.model_id,
                    "tool_calls": redacted_tool_calls,
                    "finish_reason": resp.finish_reason,
                },
            )

            if resp.tool_calls:
                for tc in resp.tool_calls:
                    cmd_name = self._resolve_command_name(tc.name, name_map)
                    redacted_args = _redact_sensitive(tc.arguments)
                    self._emit_event(
                        "runtime.tool_call",
                        agent_id,
                        {
                            "run_id": run_id,
                            "step_index": step_count,
                            "tool_call_id": tc.id,
                            "tool_name": tc.name,
                            "command": cmd_name,
                            "arguments": redacted_args,
                        },
                    )
                    call_args = tc.arguments if isinstance(tc.arguments, dict) else {}
                    if cmd_name.startswith("runtime."):
                        tool_result_payload: dict[str, Any] = {
                            "ok": False,
                            "command": cmd_name,
                            "error": {
                                "code": "ERR_POLICY_DENIED",
                                "message": "Recursive runtime.* tool calls are not allowed.",
                            },
                        }
                        tool_ok = False
                        tool_latency = 0.0
                    else:
                        blocked_exc: Optional[Exception] = None
                        if security is not None:
                            try:
                                security.record_tool_call(
                                    agent_id=agent_id,
                                    command=cmd_name,
                                    args=call_args,
                                    run_id=run_id,
                                )
                                security.check_sink(
                                    agent_id=agent_id,
                                    command=cmd_name,
                                    args=call_args,
                                    run_id=run_id,
                                )
                            except (ApprovalRequiredError, PolicyDeniedError) as exc:
                                blocked_exc = exc

                        if blocked_exc is not None:
                            tool_result_payload = {
                                "ok": False,
                                "command": cmd_name,
                                "exit_code": int(getattr(blocked_exc, "exit_code", 5)),
                                "error": {
                                    "code": getattr(blocked_exc, "code", "ERR_APPROVAL_REQUIRED"),
                                    "message": getattr(blocked_exc, "message", str(blocked_exc)),
                                    "details": getattr(blocked_exc, "details", {}),
                                    "retryable": False,
                                },
                            }
                            tool_ok = False
                            tool_latency = 0.0
                        else:
                            cmd_res = self.dispatcher.dispatch(
                                cmd_name,
                                call_args,
                                agent_id=agent_id,
                                via="runtime",
                            )
                            tool_result_payload = cmd_res.model_dump(mode="json")
                            tool_ok = bool(cmd_res.ok)
                            tool_latency = float(cmd_res.duration_ms)
                            if security is not None:
                                taint_info = security.record_tool_output(
                                    agent_id=agent_id,
                                    command=cmd_name,
                                    result=cmd_res,
                                    run_id=run_id,
                                )
                                if taint_info.get("warnings"):
                                    meta_obj = tool_result_payload.get("meta")
                                    if not isinstance(meta_obj, dict):
                                        meta_obj = {}
                                        tool_result_payload["meta"] = meta_obj
                                    meta_obj["taint_warnings"] = taint_info["warnings"]

                    tool_content_str = json.dumps(tool_result_payload, default=str)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.name,
                            "content": tool_content_str,
                        }
                    )
                    self._capture_brain_turn(
                        agent_id=agent_id,
                        run_id=run_id,
                        role="tool",
                        content=tool_content_str,
                        tool_name=cmd_name,
                        meta={
                            "step_index": step_count,
                            "tool_call_id": tc.id,
                            "tool_name": tc.name,
                            "arguments": redacted_args,
                            "ok": tool_ok,
                        },
                    )
                    self._record_step(
                        run_id=run_id,
                        step_index=step_count,
                        kind="tool",
                        content={
                            "tool_call_id": tc.id,
                            "tool_name": tc.name,
                            "command": cmd_name,
                            "arguments": redacted_args,
                            "ok": tool_ok,
                            "result": tool_result_payload,
                        },
                        latency_ms=tool_latency,
                    )
                    self._emit_event(
                        "runtime.tool_result",
                        agent_id,
                        {
                            "run_id": run_id,
                            "step_index": step_count,
                            "tool_call_id": tc.id,
                            "tool_name": tc.name,
                            "command": cmd_name,
                            "ok": tool_ok,
                            "duration_ms": round(tool_latency, 2),
                        },
                    )

                self._update_run(
                    run_id,
                    status="running",
                    step_count=step_count,
                    tokens_in=tokens_in,
                    tokens_out=tokens_out,
                    cost_usd=cost_usd,
                    state=_snapshot(),
                )
                continue

            # No tool calls -> final answer produced
            final_answer = resp.content or ""
            self._update_run(
                run_id,
                status="completed",
                step_count=step_count,
                tokens_in=tokens_in,
                tokens_out=tokens_out,
                cost_usd=cost_usd,
                final_answer=final_answer,
                state=_snapshot(),
            )
            self._emit_event(
                "runtime.run.completed",
                agent_id,
                {
                    "run_id": run_id,
                    "step_count": step_count,
                    "tokens_in": tokens_in,
                    "tokens_out": tokens_out,
                    "cost_usd": round(cost_usd, 8),
                },
            )
            return _finish()

        # Max steps reached
        self._update_run(
            run_id,
            status="max_steps",
            step_count=step_count,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            cost_usd=cost_usd,
            state=_snapshot(),
        )
        self._emit_event(
            "runtime.run.max_steps",
            agent_id,
            {"run_id": run_id, "step_count": step_count, "max_steps": max_steps},
        )
        return _finish()

    def run(
        self,
        goal: str,
        agent_id: str = "root",
        model: Optional[str] = None,
        tier: Optional[str] = None,
        budget_usd: Optional[float] = None,
        max_steps: int = 15,
        system_prompt: Optional[str] = None,
        tool_prefixes: Optional[list[str]] = None,
        skills: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        goal_text = (goal or "").strip()
        if not goal_text:
            raise UsageError("goal must be a non-empty string.")
        eff_agent = (agent_id or "root").strip() or "root"
        eff_max_steps = max(1, int(max_steps or 15))

        eff_system_prompt = system_prompt or _DEFAULT_SYSTEM_PROMPT
        if skills:
            skills_mgr = getattr(self.ctx, "skills", None)
            if skills_mgr is None:
                raise UsageError("Skills manager is not available in this kernel context.")
            rendered_skills = skills_mgr.render_for_agent(eff_agent, skills)
            if rendered_skills:
                eff_system_prompt = f"{rendered_skills}\n\n{eff_system_prompt}"

        run_id = new_id("run")
        now = utc_now_iso()
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": eff_system_prompt},
            {"role": "user", "content": goal_text},
        ]
        state_obj: dict[str, Any] = {"messages": messages, "tool_prefixes": tool_prefixes}
        if skills:
            state_obj["skills"] = list(skills)

        with self.ctx.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_runs (
                    run_id, agent_id, goal, model_spec, tier, status,
                    step_count, max_steps, tokens_in, tokens_out, cost_usd,
                    budget_usd, final_answer, error_text, state_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    eff_agent,
                    goal_text,
                    model,
                    tier,
                    "running",
                    0,
                    eff_max_steps,
                    0,
                    0,
                    0.0,
                    float(budget_usd) if budget_usd is not None else None,
                    None,
                    None,
                    json.dumps(state_obj, default=str, separators=(",", ":")),
                    now,
                    now,
                ),
            )

        self._emit_event(
            "runtime.run.started",
            eff_agent,
            {"run_id": run_id, "goal": goal_text, "model": model, "tier": tier, "max_steps": eff_max_steps},
        )
        self._capture_brain_turn(
            agent_id=eff_agent,
            run_id=run_id,
            role="user",
            content=goal_text,
            meta={"kind": "goal"},
        )
        return self._execute_loop(
            run_id=run_id,
            agent_id=eff_agent,
            messages=messages,
            model_spec=model,
            tier=tier,
            budget_usd=budget_usd,
            max_steps=eff_max_steps,
            tool_prefixes=tool_prefixes,
            step_count=0,
            tokens_in=0,
            tokens_out=0,
            cost_usd=0.0,
        )

    def chat(
        self,
        message: str,
        run_id: Optional[str] = None,
        agent_id: str = "root",
        model: Optional[str] = None,
        tier: Optional[str] = None,
        budget_usd: Optional[float] = None,
        max_steps: int = 15,
        system_prompt: Optional[str] = None,
    ) -> dict[str, Any]:
        msg_text = (message or "").strip()
        if not msg_text:
            raise UsageError("message must be a non-empty string.")
        if not run_id:
            return self.run(
                goal=msg_text,
                agent_id=agent_id,
                model=model,
                tier=tier,
                budget_usd=budget_usd,
                max_steps=max_steps,
                system_prompt=system_prompt,
            )

        row = self.ctx.store.fetchone(
            "SELECT * FROM agent_runs WHERE run_id = ?",
            (run_id,),
        )
        if row is None:
            raise NotFoundError(f"Run '{run_id}' not found.", details={"run_id": run_id})

        try:
            state = json.loads(row["state_json"]) if row["state_json"] else {}
        except ValueError:
            state = {}
        messages = list(state.get("messages") or [])
        if not messages:
            messages.append({"role": "system", "content": system_prompt or _DEFAULT_SYSTEM_PROMPT})
        messages.append({"role": "user", "content": msg_text})

        with self._cancel_lock:
            self._cancelled_runs.discard(run_id)

        eff_agent = str(row["agent_id"])
        eff_model = model if model is not None else row["model_spec"]
        eff_tier = tier if tier is not None else row["tier"]
        eff_budget = budget_usd if budget_usd is not None else (
            float(row["budget_usd"]) if row["budget_usd"] is not None else None
        )
        step_count = int(row["step_count"])
        new_max_steps = step_count + max(1, int(max_steps or 15))
        tool_prefixes = state.get("tool_prefixes")

        persisted_chat_msgs = (
            _bound_persisted_messages(messages)
            if self._get_context_assembler() is not None
            else messages
        )
        self._update_run(
            run_id,
            status="running",
            max_steps=new_max_steps,
            model_spec=eff_model,
            tier=eff_tier,
            budget_usd=eff_budget,
            state={"messages": persisted_chat_msgs, "tool_prefixes": tool_prefixes},
        )
        self._capture_brain_turn(
            agent_id=eff_agent,
            run_id=run_id,
            role="user",
            content=msg_text,
            meta={"kind": "chat"},
        )
        return self._execute_loop(
            run_id=run_id,
            agent_id=eff_agent,
            messages=messages,
            model_spec=eff_model,
            tier=eff_tier,
            budget_usd=eff_budget,
            max_steps=new_max_steps,
            tool_prefixes=tool_prefixes,
            step_count=step_count,
            tokens_in=int(row["tokens_in"]),
            tokens_out=int(row["tokens_out"]),
            cost_usd=float(row["cost_usd"]),
        )

    def list_runs(
        self,
        agent_id: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        lim = max(1, min(int(limit or 50), 500))
        params.append(lim)
        rows = self.ctx.store.fetchall(
            f"SELECT * FROM agent_runs {where_sql} ORDER BY created_at DESC LIMIT ?",
            tuple(params),
        )
        return [self._row_to_run_dict(r) for r in rows]

    def get_run(self, run_id: str, include_steps: bool = True) -> dict[str, Any]:
        row = self.ctx.store.fetchone(
            "SELECT * FROM agent_runs WHERE run_id = ?",
            (run_id,),
        )
        if row is None:
            raise NotFoundError(f"Run '{run_id}' not found.", details={"run_id": run_id})

        steps: Optional[list[dict[str, Any]]] = None
        if include_steps:
            step_rows = self.ctx.store.fetchall(
                "SELECT * FROM agent_run_steps WHERE run_id = ? ORDER BY id ASC",
                (run_id,),
            )
            steps = []
            for s in step_rows:
                try:
                    content = json.loads(s["content_json"]) if s["content_json"] else {}
                except ValueError:
                    content = {"raw": s["content_json"]}
                steps.append(
                    {
                        "id": int(s["id"]),
                        "run_id": str(s["run_id"]),
                        "step_index": int(s["step_index"]),
                        "kind": str(s["kind"]),
                        "content": content,
                        "tokens_in": int(s["tokens_in"]),
                        "tokens_out": int(s["tokens_out"]),
                        "cost_usd": round(float(s["cost_usd"]), 8),
                        "latency_ms": round(float(s["latency_ms"]), 2),
                        "created_at": str(s["created_at"]),
                    }
                )
        return self._row_to_run_dict(row, steps=steps)

    def resume_run(
        self,
        run_id: str,
        extra_steps: int = 10,
        message: Optional[str] = None,
    ) -> dict[str, Any]:
        row = self.ctx.store.fetchone(
            "SELECT * FROM agent_runs WHERE run_id = ?",
            (run_id,),
        )
        if row is None:
            raise NotFoundError(f"Run '{run_id}' not found.", details={"run_id": run_id})

        try:
            state = json.loads(row["state_json"]) if row["state_json"] else {}
        except ValueError:
            state = {}
        messages = list(state.get("messages") or [])
        if not messages:
            messages = [
                {"role": "system", "content": _DEFAULT_SYSTEM_PROMPT},
                {"role": "user", "content": str(row["goal"])},
            ]
        if message and message.strip():
            messages.append({"role": "user", "content": message.strip()})

        with self._cancel_lock:
            self._cancelled_runs.discard(run_id)

        step_count = int(row["step_count"])
        new_max_steps = step_count + max(1, int(extra_steps or 10))
        tool_prefixes = state.get("tool_prefixes")

        persisted_resume_msgs = (
            _bound_persisted_messages(messages)
            if self._get_context_assembler() is not None
            else messages
        )
        self._update_run(
            run_id,
            status="running",
            max_steps=new_max_steps,
            state={"messages": persisted_resume_msgs, "tool_prefixes": tool_prefixes},
        )
        if message and message.strip():
            self._capture_brain_turn(
                agent_id=str(row["agent_id"]),
                run_id=run_id,
                role="user",
                content=message.strip(),
                meta={"kind": "resume"},
            )
        return self._execute_loop(
            run_id=run_id,
            agent_id=str(row["agent_id"]),
            messages=messages,
            model_spec=row["model_spec"],
            tier=row["tier"],
            budget_usd=float(row["budget_usd"]) if row["budget_usd"] is not None else None,
            max_steps=new_max_steps,
            tool_prefixes=tool_prefixes,
            step_count=step_count,
            tokens_in=int(row["tokens_in"]),
            tokens_out=int(row["tokens_out"]),
            cost_usd=float(row["cost_usd"]),
        )

    def cancel_run(self, run_id: str) -> dict[str, Any]:
        row = self.ctx.store.fetchone(
            "SELECT run_id, agent_id FROM agent_runs WHERE run_id = ?",
            (run_id,),
        )
        if row is None:
            raise NotFoundError(f"Run '{run_id}' not found.", details={"run_id": run_id})

        with self._cancel_lock:
            self._cancelled_runs.add(run_id)
        self._update_run(run_id, status="cancelled")
        self._emit_event("runtime.run.cancelled", str(row["agent_id"]), {"run_id": run_id})
        return {"run_id": run_id, "status": "cancelled", "cancelled": True}


# ---------------------------------------------------------------------------
# Kernel command specs & handlers
# ---------------------------------------------------------------------------


class RuntimeRunArgs(BaseModel):
    goal: str
    agent_id: Optional[str] = None
    model: Optional[str] = None
    tier: Optional[str] = None
    budget_usd: Optional[float] = None
    max_steps: Optional[int] = None
    system: Optional[str] = None
    system_prompt: Optional[str] = None
    tool_prefixes: Optional[list[str]] = None
    skills: Optional[list[str]] = None


class RuntimeChatArgs(BaseModel):
    message: str
    run_id: Optional[str] = None
    agent_id: Optional[str] = None
    model: Optional[str] = None
    tier: Optional[str] = None
    budget_usd: Optional[float] = None
    max_steps: Optional[int] = None
    system: Optional[str] = None
    system_prompt: Optional[str] = None


class RuntimeRunsListArgs(BaseModel):
    agent_id: Optional[str] = None
    status: Optional[str] = None
    limit: int = 50


class RuntimeRunShowArgs(BaseModel):
    run_id: str
    include_steps: bool = True


class RuntimeRunResumeArgs(BaseModel):
    run_id: str
    extra_steps: int = 10
    message: Optional[str] = None


class RuntimeRunCancelArgs(BaseModel):
    run_id: str


def _resolve_runtime(ctx: Any) -> AgentRuntime:
    rt = getattr(ctx, "runtime", None)
    if rt is not None:
        return rt
    from aios.kernel.dispatcher import CommandDispatcher
    from aios.routing.router import _resolve_router

    router = _resolve_router(ctx)
    dispatcher = CommandDispatcher(ctx)
    rt = AgentRuntime(ctx, dispatcher, router, bus=getattr(ctx, "bus", None))
    try:
        ctx.runtime = rt
    except Exception:
        pass
    return rt


def _caller_agent_id(ctx: Any) -> str:
    return str(getattr(ctx, "agent_id", "root") or "root").strip() or "root"


def _assert_run_owner(rt: AgentRuntime, caller: str, run_id: str) -> None:
    if caller == "root":
        return
    row = rt.ctx.store.fetchone(
        "SELECT agent_id FROM agent_runs WHERE run_id = ?",
        (run_id,),
    )
    if row is not None and str(row["agent_id"]) != caller:
        raise PolicyDeniedError(
            f"Agent '{caller}' cannot access run '{run_id}' owned by another agent.",
            details={"agent_id": caller, "run_id": run_id},
        )


def _handle_runtime_run(ctx: Any, args: RuntimeRunArgs) -> dict[str, Any]:
    rt = _resolve_runtime(ctx)
    caller = _caller_agent_id(ctx)
    if caller != "root" and args.agent_id is not None and args.agent_id.strip() and args.agent_id.strip() != caller:
        raise PolicyDeniedError(
            f"Agent '{caller}' cannot start a run as '{args.agent_id}'.",
            details={"caller": caller, "requested_agent_id": args.agent_id},
        )
    eff_agent = (args.agent_id or caller) if caller == "root" else caller
    eff_system = args.system_prompt if args.system_prompt is not None else args.system
    return rt.run(
        goal=args.goal,
        agent_id=eff_agent,
        model=args.model,
        tier=args.tier,
        budget_usd=args.budget_usd,
        max_steps=args.max_steps if args.max_steps is not None else 15,
        system_prompt=eff_system,
        tool_prefixes=args.tool_prefixes,
        skills=args.skills,
    )


def _handle_runtime_chat(ctx: Any, args: RuntimeChatArgs) -> dict[str, Any]:
    rt = _resolve_runtime(ctx)
    caller = _caller_agent_id(ctx)
    if caller != "root" and args.agent_id is not None and args.agent_id.strip() and args.agent_id.strip() != caller:
        raise PolicyDeniedError(
            f"Agent '{caller}' cannot chat as '{args.agent_id}'.",
            details={"caller": caller, "requested_agent_id": args.agent_id},
        )
    if args.run_id:
        _assert_run_owner(rt, caller, args.run_id)
    eff_agent = (args.agent_id or caller) if caller == "root" else caller
    eff_system = args.system_prompt if args.system_prompt is not None else args.system
    return rt.chat(
        message=args.message,
        run_id=args.run_id,
        agent_id=eff_agent,
        model=args.model,
        tier=args.tier,
        budget_usd=args.budget_usd,
        max_steps=args.max_steps if args.max_steps is not None else 15,
        system_prompt=eff_system,
    )


def _handle_runtime_runs_list(ctx: Any, args: RuntimeRunsListArgs) -> dict[str, Any]:
    rt = _resolve_runtime(ctx)
    caller = _caller_agent_id(ctx)
    if caller != "root":
        if args.agent_id is not None and args.agent_id.strip() and args.agent_id.strip() != caller:
            raise PolicyDeniedError(
                f"Agent '{caller}' cannot list runs for '{args.agent_id}'.",
                details={"caller": caller, "requested_agent_id": args.agent_id},
            )
        eff_agent: Optional[str] = caller
    else:
        eff_agent = args.agent_id
    runs = rt.list_runs(agent_id=eff_agent, status=args.status, limit=args.limit)
    return {"runs": runs}


def _handle_runtime_runs_show(ctx: Any, args: RuntimeRunShowArgs) -> dict[str, Any]:
    rt = _resolve_runtime(ctx)
    caller = _caller_agent_id(ctx)
    _assert_run_owner(rt, caller, args.run_id)
    return rt.get_run(args.run_id, include_steps=args.include_steps)


def _handle_runtime_runs_resume(ctx: Any, args: RuntimeRunResumeArgs) -> dict[str, Any]:
    rt = _resolve_runtime(ctx)
    caller = _caller_agent_id(ctx)
    _assert_run_owner(rt, caller, args.run_id)
    return rt.resume_run(args.run_id, extra_steps=args.extra_steps, message=args.message)


def _handle_runtime_runs_cancel(ctx: Any, args: RuntimeRunCancelArgs) -> dict[str, Any]:
    rt = _resolve_runtime(ctx)
    caller = _caller_agent_id(ctx)
    _assert_run_owner(rt, caller, args.run_id)
    return rt.cancel_run(args.run_id)


def register_runtime_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="runtime.run",
            description="Run an autonomous ReAct agentic goal using AIOS kernel tools.",
            args_model=RuntimeRunArgs,
            required_capability="runtime.execute",
            handler=_handle_runtime_run,
        ),
        CommandSpec(
            name="runtime.chat",
            description="Send a conversational message to start or continue an agent run.",
            args_model=RuntimeChatArgs,
            required_capability="runtime.execute",
            handler=_handle_runtime_chat,
        ),
        CommandSpec(
            name="runtime.runs.list",
            description="List autonomous agent runs with optional status or agent filter.",
            args_model=RuntimeRunsListArgs,
            required_capability="runtime.read",
            read_only=True,
            handler=_handle_runtime_runs_list,
        ),
        CommandSpec(
            name="runtime.runs.show",
            description="Show detailed status and step history for a specific agent run.",
            args_model=RuntimeRunShowArgs,
            required_capability="runtime.read",
            read_only=True,
            handler=_handle_runtime_runs_show,
        ),
        CommandSpec(
            name="runtime.runs.resume",
            description="Resume a paused, max-stepped, or failed agent run from its saved snapshot.",
            args_model=RuntimeRunResumeArgs,
            required_capability="runtime.execute",
            handler=_handle_runtime_runs_resume,
        ),
        CommandSpec(
            name="runtime.runs.cancel",
            description="Cancel an active or pending agent run.",
            args_model=RuntimeRunCancelArgs,
            required_capability="runtime.execute",
            handler=_handle_runtime_runs_cancel,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
