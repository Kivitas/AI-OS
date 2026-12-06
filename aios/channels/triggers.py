from __future__ import annotations

import fnmatch
import hashlib
import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.core.errors import (
    ConflictError,
    InternalError,
    NotFoundError,
    PolicyDeniedError,
    ProviderError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.store.sqlite_store import SQLiteStore

SUPPORTED_TRIGGER_KINDS: tuple[str, ...] = (
    "bus_event",
    "webhook",
    "cron",
    "file_watch",
)

_KIND_ALIASES: dict[str, str] = {
    "event": "bus_event",
    "bus": "bus_event",
    "file": "file_watch",
}


def _normalize_trigger_kind(kind: str) -> str:
    norm = (kind or "").strip().lower()
    norm = _KIND_ALIASES.get(norm, norm)
    if norm not in SUPPORTED_TRIGGER_KINDS:
        raise UsageError(
            f"Unsupported trigger kind '{kind}'. Expected one of: {', '.join(SUPPORTED_TRIGGER_KINDS)}.",
            details={"kind": kind, "supported": list(SUPPORTED_TRIGGER_KINDS)},
        )
    return norm


def _parse_condition(kind: str, raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
        if kind == "bus_event":
            return {"topic": text}
        if kind == "cron":
            return {"schedule": text}
        if kind == "file_watch":
            return {"path": text}
        if kind == "webhook":
            return {"event": text}
    raise UsageError(
        "Trigger condition must be a JSON object or non-empty string.",
        details={"kind": kind},
    )


def _parse_action(raw: Any) -> dict[str, Any]:
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str):
        text = raw.strip()
        if not text:
            return {}
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
        return {"command": text, "args": {}}
    raise UsageError("Trigger action must be a JSON object or command string.")


def _match_filter(expected: dict[str, Any], payload: dict[str, Any]) -> bool:
    for key, exp_val in expected.items():
        if key not in payload:
            return False
        actual = payload[key]
        if isinstance(exp_val, str) and isinstance(actual, str):
            if any(ch in exp_val for ch in ("*", "?", "[")):
                if not fnmatch.fnmatchcase(actual, exp_val):
                    return False
            elif actual != exp_val:
                return False
        elif actual != exp_val:
            return False
    return True


def _parse_iso_epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    raw = str(ts).strip()
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _cron_field_matches(field_expr: str, value: int, min_val: int, max_val: int) -> bool:
    text = (field_expr or "").strip()
    if not text or text == "*":
        return True
    for part in text.split(","):
        part = part.strip()
        if not part:
            continue
        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            try:
                step = int(step_str)
            except ValueError:
                return False
            if step <= 0:
                return False
        else:
            base = part

        if base == "*":
            if (value - min_val) % step == 0:
                return True
        elif "-" in base:
            lo_s, hi_s = base.split("-", 1)
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError:
                return False
            if lo <= value <= hi and (value - lo) % step == 0:
                return True
        else:
            try:
                exact = int(base)
            except ValueError:
                return False
            if exact == value:
                return True
    return False


def _cron_matches(expr: str, dt: datetime) -> bool:
    parts = (expr or "").strip().split()
    if len(parts) != 5:
        return False
    minute_s, hour_s, dom_s, month_s, dow_s = parts
    # Cron weekday: 0=Sunday..6=Saturday (Python weekday: 0=Monday..6=Sunday)
    cron_dow = (dt.weekday() + 1) % 7
    dow_ok = _cron_field_matches(dow_s, cron_dow, 0, 7) or (
        cron_dow == 0 and _cron_field_matches(dow_s, 7, 0, 7)
    )
    return (
        _cron_field_matches(minute_s, dt.minute, 0, 59)
        and _cron_field_matches(hour_s, dt.hour, 0, 23)
        and _cron_field_matches(dom_s, dt.day, 1, 31)
        and _cron_field_matches(month_s, dt.month, 1, 12)
        and dow_ok
    )


class TriggerManager:
    """Manages persistent event, webhook, cron, and workspace-confined file_watch triggers."""

    def __init__(
        self,
        ctx: Any,
        store: SQLiteStore,
        bus: Any = None,
    ) -> None:
        self.ctx = ctx
        self.store = store
        self.bus = bus if bus is not None else getattr(ctx, "bus", None)
        self._eval_local = threading.local()
        self._max_eval_depth: int = 2
        self._file_watch_lock = threading.Lock()
        self._file_watch_state: dict[str, Any] = {}

    def attach_bus(self, bus: Any = None) -> None:
        """Hook bus.publish so bus_event triggers evaluate automatically with loop protection."""
        target_bus = bus if bus is not None else self.bus
        if target_bus is None:
            return
        orig_publish = getattr(target_bus, "publish", None)
        if not callable(orig_publish) or getattr(orig_publish, "_aios_trigger_hooked", False):
            return

        def _hooked_publish(
            topic: str,
            payload: Optional[dict[str, Any]] = None,
            agent_id: str = "root",
        ) -> Any:
            event = orig_publish(topic=topic, payload=payload, agent_id=agent_id)
            clean_topic = str(topic or "").strip()
            if clean_topic and not clean_topic.startswith("trigger."):
                if not (isinstance(payload, dict) and payload.get("via") == "trigger"):
                    depth = int(getattr(self._eval_local, "depth", 0))
                    if depth < self._max_eval_depth:
                        try:
                            self.evaluate_event(
                                topic=clean_topic,
                                payload=event.payload if hasattr(event, "payload") else (payload or {}),
                                kinds=("bus_event",),
                            )
                        except Exception:
                            pass
            return event

        setattr(_hooked_publish, "_aios_trigger_hooked", True)
        setattr(target_bus, "publish", _hooked_publish)

    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def _fetch_row(self, trigger_id: str) -> Any:
        row = self.store.fetchone(
            "SELECT * FROM triggers WHERE trigger_id = ?",
            (trigger_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Trigger '{trigger_id}' not found.",
                details={"trigger_id": trigger_id},
            )
        return row

    @staticmethod
    def _assert_access(row: Any, caller_agent: str) -> None:
        if caller_agent == "root":
            return
        if str(row["agent_id"]) != caller_agent and str(row["created_by"]) != caller_agent:
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' is not authorized to access trigger '{row['trigger_id']}'.",
                details={"caller_agent": caller_agent, "trigger_id": str(row["trigger_id"])},
            )

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        return {
            "trigger_id": str(row["trigger_id"]),
            "name": str(row["name"]),
            "kind": str(row["kind"]),
            "agent_id": str(row["agent_id"]),
            "condition": json.loads(row["condition_json"]) if row["condition_json"] else {},
            "action": json.loads(row["action_json"]) if row["action_json"] else {},
            "enabled": bool(row["enabled"]),
            "fire_count": int(row["fire_count"] or 0),
            "last_fired_at": row["last_fired_at"],
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _confine_watch_path(self, raw_path: str, agent_id: str, task_id: Optional[str] = None) -> Path:
        os_tools = getattr(self.ctx, "os_tools", None)
        if os_tools is not None and hasattr(os_tools, "workspaces"):
            ws = os_tools.workspaces.get(agent_id, task_id=task_id)
            ws_root = getattr(ws, "root_dir", None)
            if ws_root is not None:
                return safe_resolve_within(Path(ws_root), Path(raw_path))
            return ws.resolve(raw_path)
        config = getattr(self.ctx, "config", None)
        base_root = (
            (Path(config.home_dir).resolve() / "workspaces" / agent_id)
            if config is not None
            else (Path.cwd().resolve() / "workspaces" / agent_id)
        )
        base_root.mkdir(parents=True, exist_ok=True)
        return safe_resolve_within(base_root, Path(raw_path))

    @staticmethod
    def _snapshot_watch_target(resolved: Path) -> tuple[bool, int, int, str]:
        if not resolved.exists():
            return (False, 0, 0, "")
        try:
            st = resolved.stat()
            if resolved.is_dir():
                entries = sorted(
                    (p.name, p.stat().st_mtime_ns, p.stat().st_size)
                    for p in resolved.iterdir()
                    if p.exists()
                )
                digest = hashlib.sha256(json.dumps(entries).encode("utf-8")).hexdigest()
                return (True, int(st.st_mtime_ns), len(entries), digest)
            return (True, int(st.st_mtime_ns), int(st.st_size), "")
        except OSError:
            return (False, 0, 0, "")

    def _validate_condition(
        self,
        kind: str,
        condition: dict[str, Any],
        agent_id: str,
    ) -> dict[str, Any]:
        clean = dict(condition)
        if kind == "file_watch":
            raw_path = str(
                clean.get("path")
                or clean.get("watch_path")
                or clean.get("file")
                or clean.get("dir")
                or ""
            ).strip()
            if not raw_path:
                raise UsageError("file_watch trigger requires a 'path' in condition.")
            task_id = str(clean["task_id"]).strip() if clean.get("task_id") else None
            resolved = self._confine_watch_path(raw_path, agent_id=agent_id, task_id=task_id)
            clean["path"] = raw_path
            clean["resolved_path"] = str(resolved)
        elif kind == "bus_event":
            topic = str(clean.get("topic") or "*").strip() or "*"
            clean["topic"] = topic
        elif kind == "cron":
            if not (clean.get("schedule") or clean.get("cron") or clean.get("interval_s")):
                clean["schedule"] = "* * * * *"
        return clean

    def add_trigger(
        self,
        *,
        kind: str,
        name: Optional[str] = None,
        agent_id: Optional[str] = None,
        condition: Any = None,
        action: Any = None,
        enabled: bool = True,
        created_by: str = "root",
        trigger_id: Optional[str] = None,
    ) -> dict[str, Any]:
        norm_kind = _normalize_trigger_kind(kind)
        eff_creator = (created_by or "root").strip() or "root"
        eff_agent = (agent_id or eff_creator).strip() or eff_creator
        if eff_creator != "root" and eff_agent != eff_creator:
            raise PolicyDeniedError(
                f"Agent '{eff_creator}' cannot create a trigger for another agent '{eff_agent}'.",
                details={"created_by": eff_creator, "agent_id": eff_agent},
            )

        clean_id = (trigger_id or "").strip()
        eff_id = clean_id or new_id("trg")
        clean_name = (name or clean_id or eff_id).strip()
        if not clean_name:
            raise UsageError("Trigger name must not be empty.")

        existing = self.store.fetchone(
            "SELECT 1 FROM triggers WHERE trigger_id = ?",
            (eff_id,),
        )
        if existing is not None:
            raise ConflictError(
                f"Trigger '{eff_id}' already exists.",
                details={"trigger_id": eff_id},
            )

        cond_dict = self._validate_condition(
            norm_kind,
            _parse_condition(norm_kind, condition),
            agent_id=eff_agent,
        )
        action_dict = _parse_action(action)
        now = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO triggers (
                    trigger_id, name, kind, agent_id, condition_json, action_json,
                    enabled, fire_count, last_fired_at, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eff_id,
                    clean_name,
                    norm_kind,
                    eff_agent,
                    json.dumps(cond_dict, separators=(",", ":"), default=str),
                    json.dumps(action_dict, separators=(",", ":"), default=str),
                    1 if enabled else 0,
                    0,
                    None,
                    eff_creator,
                    now,
                    now,
                ),
            )

        if norm_kind == "file_watch" and cond_dict.get("resolved_path"):
            with self._file_watch_lock:
                self._file_watch_state[eff_id] = self._snapshot_watch_target(Path(cond_dict["resolved_path"]))

        self._emit_event(
            "trigger.created",
            eff_creator,
            {
                "trigger_id": eff_id,
                "name": clean_name,
                "kind": norm_kind,
                "agent_id": eff_agent,
            },
        )
        return self.get_trigger(eff_id, caller_agent=eff_creator)

    def get_trigger(self, trigger_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(trigger_id)
        self._assert_access(row, caller_agent)
        return self._row_to_dict(row)

    def list_triggers(
        self,
        *,
        agent_id: Optional[str] = None,
        kind: Optional[str] = None,
        enabled_only: bool = False,
        caller_agent: str = "root",
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []

        if caller_agent != "root":
            clauses.append("(agent_id = ? OR created_by = ?)")
            params.extend([caller_agent, caller_agent])
        elif agent_id is not None and agent_id.strip():
            clauses.append("agent_id = ?")
            params.append(agent_id.strip())

        if kind is not None and kind.strip():
            clauses.append("kind = ?")
            params.append(_normalize_trigger_kind(kind))

        if enabled_only:
            clauses.append("enabled = 1")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.fetchall(
            f"SELECT * FROM triggers {where_sql} ORDER BY created_at DESC, trigger_id DESC",
            tuple(params),
        )
        return [self._row_to_dict(r) for r in rows]

    def enable_trigger(self, trigger_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(trigger_id)
        self._assert_access(row, caller_agent)
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE triggers SET enabled = 1, updated_at = ? WHERE trigger_id = ?",
                (utc_now_iso(), trigger_id),
            )
        self._emit_event("trigger.enabled", caller_agent, {"trigger_id": trigger_id})
        return self.get_trigger(trigger_id, caller_agent=caller_agent)

    def disable_trigger(self, trigger_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(trigger_id)
        self._assert_access(row, caller_agent)
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE triggers SET enabled = 0, updated_at = ? WHERE trigger_id = ?",
                (utc_now_iso(), trigger_id),
            )
        self._emit_event("trigger.disabled", caller_agent, {"trigger_id": trigger_id})
        return self.get_trigger(trigger_id, caller_agent=caller_agent)

    def remove_trigger(self, trigger_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(trigger_id)
        self._assert_access(row, caller_agent)
        with self.store.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM triggers WHERE trigger_id = ?", (trigger_id,))
        with self._file_watch_lock:
            self._file_watch_state.pop(trigger_id, None)
        self._emit_event("trigger.removed", caller_agent, {"trigger_id": trigger_id})
        return {"removed": True, "trigger_id": trigger_id}

    def _resolve_action_dispatch(
        self,
        action: dict[str, Any],
        trigger_name: str,
        target_agent: str,
        event_payload: Optional[dict[str, Any]],
    ) -> tuple[str, dict[str, Any]]:
        if not action:
            raise UsageError("Trigger has no action configured.")

        action_type = str(
            action.get("command")
            or action.get("type")
            or action.get("kind")
            or ""
        ).strip()
        if not action_type:
            raise UsageError(
                "Trigger action must specify 'command' or 'type' (e.g. 'task.create', 'runtime.run', or a registered command)."
            )

        raw_args = action.get("args")
        if isinstance(raw_args, dict):
            args: dict[str, Any] = dict(raw_args)
        else:
            args = {
                k: v
                for k, v in action.items()
                if k not in ("command", "type", "kind", "args")
            }

        if action_type == "task.create":
            if "goal" not in args or not str(args.get("goal") or "").strip():
                suffix = f": {json.dumps(event_payload, default=str)[:200]}" if event_payload else ""
                args["goal"] = f"Triggered by {trigger_name}{suffix}"
            args.setdefault("assignee_agent", target_agent)
        elif action_type == "runtime.run":
            if "goal" not in args or not str(args.get("goal") or "").strip():
                suffix = f": {json.dumps(event_payload, default=str)[:200]}" if event_payload else ""
                args["goal"] = f"Triggered by {trigger_name}{suffix}"

        return action_type, args

    def _dispatch_action(
        self,
        command: str,
        args: dict[str, Any],
        target_agent: str,
    ) -> dict[str, Any]:
        from aios.kernel.dispatcher import CommandDispatcher

        dispatcher = CommandDispatcher(self.ctx)
        res = dispatcher.dispatch(
            command,
            args,
            agent_id=target_agent,
            via="trigger",
        )
        if not res.ok:
            err_code = res.error.code if res.error else "ERR_INTERNAL"
            err_msg = res.error.message if res.error else f"Trigger action '{command}' failed."
            err_details = dict(res.error.details) if (res.error and res.error.details) else {}
            if err_code == "ERR_POLICY_DENIED":
                raise PolicyDeniedError(err_msg, details=err_details)
            if err_code == "ERR_NOT_FOUND":
                raise NotFoundError(err_msg, details=err_details)
            if err_code == "ERR_USAGE":
                raise UsageError(err_msg, details=err_details)
            if err_code == "ERR_CONFLICT":
                raise ConflictError(err_msg, details=err_details)
            if err_code == "ERR_PROVIDER":
                raise ProviderError(err_msg, details=err_details)
            raise InternalError(err_msg, details={"error_code": err_code, **err_details})
        return res.model_dump(mode="json")

    def fire_trigger(
        self,
        trigger_id: str,
        event_payload: Optional[dict[str, Any]] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(trigger_id)
        self._assert_access(row, caller_agent)
        if not bool(row["enabled"]):
            raise PolicyDeniedError(
                f"Trigger '{trigger_id}' is disabled.",
                details={"trigger_id": trigger_id},
            )

        target_agent = str(row["agent_id"])
        trigger_name = str(row["name"])
        action = json.loads(row["action_json"]) if row["action_json"] else {}

        command, args = self._resolve_action_dispatch(
            action=action,
            trigger_name=trigger_name,
            target_agent=target_agent,
            event_payload=event_payload,
        )
        action_result = self._dispatch_action(command, args, target_agent=target_agent)

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                UPDATE triggers
                SET fire_count = fire_count + 1, last_fired_at = ?, updated_at = ?
                WHERE trigger_id = ?
                """,
                (now, now, trigger_id),
            )
            updated_row = conn.execute(
                "SELECT fire_count, last_fired_at FROM triggers WHERE trigger_id = ?",
                (trigger_id,),
            ).fetchone()

        new_count = int(updated_row["fire_count"]) if updated_row is not None else int(row["fire_count"]) + 1
        self._emit_event(
            "trigger.fired",
            target_agent,
            {
                "trigger_id": trigger_id,
                "name": trigger_name,
                "kind": str(row["kind"]),
                "command": command,
                "fire_count": new_count,
                "ok": bool(action_result.get("ok", True)),
            },
        )
        return {
            "trigger_id": trigger_id,
            "name": trigger_name,
            "kind": str(row["kind"]),
            "agent_id": target_agent,
            "command": command,
            "fired": True,
            "fire_count": new_count,
            "last_fired_at": now,
            "action_result": action_result,
        }

    def evaluate_event(
        self,
        topic: str,
        payload: Optional[dict[str, Any]] = None,
        *,
        kinds: Optional[tuple[str, ...]] = None,
    ) -> list[dict[str, Any]]:
        clean_topic = (topic or "").strip()
        if not clean_topic or clean_topic.startswith("trigger."):
            return []

        event_data = dict(payload or {})
        if event_data.get("via") == "trigger":
            return []

        depth = int(getattr(self._eval_local, "depth", 0))
        if depth >= self._max_eval_depth:
            return []

        allowed_kinds = tuple(kinds) if kinds is not None else ("bus_event", "webhook")
        placeholders = ",".join("?" for _ in allowed_kinds)
        rows = self.store.fetchall(
            f"SELECT * FROM triggers WHERE enabled = 1 AND kind IN ({placeholders}) ORDER BY created_at ASC",
            allowed_kinds,
        )
        fired: list[dict[str, Any]] = []
        self._eval_local.depth = depth + 1
        try:
            for row in rows:
                kind = str(row["kind"])
                cond = json.loads(row["condition_json"]) if row["condition_json"] else {}

                if kind == "bus_event":
                    pattern = str(cond.get("topic") or "*").strip() or "*"
                    if not fnmatch.fnmatchcase(clean_topic, pattern):
                        continue
                elif kind == "webhook":
                    cond_topic = str(cond.get("topic") or cond.get("event") or "").strip()
                    cond_channel = str(cond.get("channel_id") or "").strip()
                    if cond_topic and not fnmatch.fnmatchcase(clean_topic, cond_topic):
                        continue
                    if cond_channel and str(event_data.get("channel_id") or "") != cond_channel:
                        continue
                    if not cond_topic and not cond_channel and not clean_topic.startswith(("webhook", "channel.")):
                        continue

                match_dict = cond.get("match")
                if isinstance(match_dict, dict) and match_dict:
                    if not _match_filter(match_dict, event_data):
                        continue

                try:
                    res = self.fire_trigger(
                        trigger_id=str(row["trigger_id"]),
                        event_payload={"topic": clean_topic, "payload": event_data},
                        caller_agent="root",
                    )
                    fired.append(res)
                except Exception as exc:
                    fired.append(
                        {
                            "trigger_id": str(row["trigger_id"]),
                            "name": str(row["name"]),
                            "kind": kind,
                            "fired": False,
                            "error": str(exc),
                        }
                    )
        finally:
            self._eval_local.depth = depth
        return fired

    def poll_cron_triggers(self, now: Optional[float] = None) -> list[dict[str, Any]]:
        """Evaluate enabled cron triggers and fire any that are due."""
        now_ts = time.time() if now is None else float(now)
        now_dt = datetime.fromtimestamp(now_ts, tz=timezone.utc)
        now_minute_key = now_dt.strftime("%Y-%m-%dT%H:%M")

        rows = self.store.fetchall(
            "SELECT * FROM triggers WHERE enabled = 1 AND kind = 'cron' ORDER BY created_at ASC",
        )
        results: list[dict[str, Any]] = []
        for row in rows:
            trigger_id = str(row["trigger_id"])
            cond = json.loads(row["condition_json"]) if row["condition_json"] else {}
            last_fired_at = row["last_fired_at"]
            last_epoch = _parse_iso_epoch(last_fired_at)

            due = False
            interval_raw = cond.get("interval_s")
            if interval_raw is not None:
                try:
                    interval_s = float(interval_raw)
                except (TypeError, ValueError):
                    interval_s = 0.0
                if interval_s > 0:
                    due = last_epoch is None or (now_ts - last_epoch) >= interval_s
            else:
                schedule = str(cond.get("schedule") or cond.get("cron") or "").strip()
                if schedule and _cron_matches(schedule, now_dt):
                    if last_epoch is None:
                        due = True
                    else:
                        last_minute_key = datetime.fromtimestamp(last_epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M")
                        due = last_minute_key != now_minute_key

            if not due:
                continue

            try:
                res = self.fire_trigger(
                    trigger_id=trigger_id,
                    event_payload={"kind": "cron", "scheduled_at": now_dt.isoformat()},
                    caller_agent="root",
                )
                results.append(res)
            except Exception as exc:
                results.append(
                    {
                        "trigger_id": trigger_id,
                        "name": str(row["name"]),
                        "kind": "cron",
                        "fired": False,
                        "error": str(exc),
                    }
                )
        return results

    def poll_file_watch_triggers(self) -> list[dict[str, Any]]:
        """Poll enabled file_watch triggers, re-verifying workspace confinement on every poll."""
        rows = self.store.fetchall(
            "SELECT * FROM triggers WHERE enabled = 1 AND kind = 'file_watch' ORDER BY created_at ASC",
        )
        results: list[dict[str, Any]] = []
        for row in rows:
            trigger_id = str(row["trigger_id"])
            agent_id = str(row["agent_id"])
            cond = json.loads(row["condition_json"]) if row["condition_json"] else {}
            raw_path = str(
                cond.get("path")
                or cond.get("watch_path")
                or cond.get("file")
                or cond.get("dir")
                or ""
            ).strip()
            if not raw_path:
                continue
            task_id = str(cond["task_id"]).strip() if cond.get("task_id") else None

            # Re-verify workspace confinement on EVERY poll to prevent symlink swaps.
            try:
                resolved = self._confine_watch_path(raw_path, agent_id=agent_id, task_id=task_id)
            except PolicyDeniedError as exc:
                results.append(
                    {
                        "trigger_id": trigger_id,
                        "name": str(row["name"]),
                        "kind": "file_watch",
                        "fired": False,
                        "error": exc.message,
                    }
                )
                continue

            cur_state = self._snapshot_watch_target(resolved)
            with self._file_watch_lock:
                prev_state = self._file_watch_state.get(trigger_id)
                self._file_watch_state[trigger_id] = cur_state

            if prev_state is None:
                continue
            if cur_state == prev_state:
                continue

            try:
                res = self.fire_trigger(
                    trigger_id=trigger_id,
                    event_payload={
                        "kind": "file_watch",
                        "path": raw_path,
                        "resolved_path": str(resolved),
                        "exists": cur_state[0],
                    },
                    caller_agent="root",
                )
                results.append(res)
            except Exception as exc:
                results.append(
                    {
                        "trigger_id": trigger_id,
                        "name": str(row["name"]),
                        "kind": "file_watch",
                        "fired": False,
                        "error": str(exc),
                    }
                )
        return results

    def poll_due_triggers(self, now: Optional[float] = None) -> list[dict[str, Any]]:
        """Poll both cron and file_watch triggers."""
        out: list[dict[str, Any]] = []
        out.extend(self.poll_cron_triggers(now=now))
        out.extend(self.poll_file_watch_triggers())
        return out


# ---------------------------------------------------------------------------
# Command Registry Integration
# ---------------------------------------------------------------------------


class TriggerAddArgs(BaseModel):
    trigger_id: Optional[str] = Field(default=None, description="Optional explicit trigger ID.")
    name: Optional[str] = Field(default=None, description="Human-readable trigger name.")
    kind: str = Field(..., min_length=1, description="Trigger kind: bus_event, webhook, cron, file_watch.")
    agent_id: Optional[str] = Field(default=None, description="Agent ID that executes the trigger action.")
    condition: Any = Field(default_factory=dict, description="Trigger condition dict or JSON/string spec.")
    action: Any = Field(default_factory=dict, description="Action dict or JSON/command spec.")
    enabled: bool = Field(default=True, description="Whether trigger starts enabled.")


class TriggerListArgs(BaseModel):
    agent_id: Optional[str] = Field(default=None, description="Filter by agent ID.")
    kind: Optional[str] = Field(default=None, description="Filter by trigger kind.")
    enabled_only: bool = Field(default=False, description="Only return enabled triggers.")


class TriggerFireArgs(BaseModel):
    trigger_id: str = Field(..., min_length=1, description="Trigger ID to fire.")
    event_payload: Optional[dict[str, Any]] = Field(default=None, description="Optional event payload.")


class TriggerIdArgs(BaseModel):
    trigger_id: str = Field(..., min_length=1, description="Trigger ID.")


def _require_triggers(ctx: Any) -> TriggerManager:
    mgr = getattr(ctx, "triggers", None)
    if mgr is None:
        raise UsageError("TriggerManager is not initialized.")
    return mgr


def register_trigger_commands(registry: CommandRegistry) -> None:
    def _handle_add(ctx: Any, args: TriggerAddArgs) -> dict[str, Any]:
        return _require_triggers(ctx).add_trigger(
            trigger_id=args.trigger_id,
            name=args.name,
            kind=args.kind,
            agent_id=args.agent_id,
            condition=args.condition,
            action=args.action,
            enabled=args.enabled,
            created_by=ctx.agent_id,
        )

    def _handle_list(ctx: Any, args: TriggerListArgs) -> list[dict[str, Any]]:
        return _require_triggers(ctx).list_triggers(
            agent_id=args.agent_id,
            kind=args.kind,
            enabled_only=args.enabled_only,
            caller_agent=ctx.agent_id,
        )

    def _handle_fire(ctx: Any, args: TriggerFireArgs) -> dict[str, Any]:
        return _require_triggers(ctx).fire_trigger(
            trigger_id=args.trigger_id,
            event_payload=args.event_payload,
            caller_agent=ctx.agent_id,
        )

    def _handle_enable(ctx: Any, args: TriggerIdArgs) -> dict[str, Any]:
        return _require_triggers(ctx).enable_trigger(
            trigger_id=args.trigger_id,
            caller_agent=ctx.agent_id,
        )

    def _handle_disable(ctx: Any, args: TriggerIdArgs) -> dict[str, Any]:
        return _require_triggers(ctx).disable_trigger(
            trigger_id=args.trigger_id,
            caller_agent=ctx.agent_id,
        )

    def _handle_rm(ctx: Any, args: TriggerIdArgs) -> dict[str, Any]:
        return _require_triggers(ctx).remove_trigger(
            trigger_id=args.trigger_id,
            caller_agent=ctx.agent_id,
        )

    specs = [
        CommandSpec(
            name="trigger.add",
            description="Create a persistent event, webhook, cron, or workspace-confined file_watch trigger.",
            args_model=TriggerAddArgs,
            handler=_handle_add,
            required_capability="trigger.admin",
            read_only=False,
        ),
        CommandSpec(
            name="trigger.list",
            description="List configured triggers.",
            args_model=TriggerListArgs,
            handler=_handle_list,
            required_capability="trigger.read",
            read_only=True,
        ),
        CommandSpec(
            name="trigger.fire",
            description="Manually fire a trigger and execute its configured action.",
            args_model=TriggerFireArgs,
            handler=_handle_fire,
            required_capability="trigger.write",
            read_only=False,
        ),
        CommandSpec(
            name="trigger.enable",
            description="Enable a trigger.",
            args_model=TriggerIdArgs,
            handler=_handle_enable,
            required_capability="trigger.admin",
            read_only=False,
        ),
        CommandSpec(
            name="trigger.disable",
            description="Disable a trigger.",
            args_model=TriggerIdArgs,
            handler=_handle_disable,
            required_capability="trigger.admin",
            read_only=False,
        ),
        CommandSpec(
            name="trigger.rm",
            description="Remove a trigger.",
            args_model=TriggerIdArgs,
            handler=_handle_rm,
            required_capability="trigger.admin",
            read_only=False,
        ),
    ]
    for spec in specs:
        registry.register(spec)
