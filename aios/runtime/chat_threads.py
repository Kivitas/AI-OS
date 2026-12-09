# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Persistent SQLite-backed chat thread and message storage for AIOS."""

from __future__ import annotations

import json
import sqlite3
from typing import Any, Optional, Union

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.store.sqlite_store import SQLiteStore

_CHAT_THREADS_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS chat_threads (
    thread_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    title TEXT NOT NULL,
    model_spec TEXT,
    box_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chat_messages (
    message_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES chat_threads(thread_id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    model TEXT,
    tier TEXT,
    cost_usd REAL,
    run_id TEXT,
    tool_calls_json TEXT NOT NULL DEFAULT '[]',
    recalled_notes_json TEXT NOT NULL DEFAULT '[]',
    attachments_json TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_chat_threads_agent_updated
    ON chat_threads(agent_id, updated_at);

CREATE INDEX IF NOT EXISTS idx_chat_messages_thread_created
    ON chat_messages(thread_id, created_at);
"""

_VALID_MESSAGE_ROLES: frozenset[str] = frozenset({"user", "assistant", "error", "system", "tool"})
_MAX_TITLE_CHARS = 256


def ensure_chat_threads_schema(conn: Union[sqlite3.Connection, SQLiteStore]) -> None:
    """Idempotently create ``chat_threads`` and ``chat_messages`` tables and indexes.

    Accepts either a raw :class:`sqlite3.Connection` (including inside an active
    ``SQLiteStore.transaction()`` block) or a :class:`SQLiteStore` instance.
    """
    if isinstance(conn, SQLiteStore):
        with conn.transaction(immediate=True) as raw_conn:
            ensure_chat_threads_schema(raw_conn)
        return

    for stmt in _CHAT_THREADS_SCHEMA_SQL.split(";"):
        sql = stmt.strip()
        if sql:
            conn.execute(sql)


def _normalize_caller(caller_agent: Optional[str]) -> str:
    return (caller_agent or "root").strip() or "root"


def _parse_json_list(raw: Any) -> list[Any]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, list) else []
    except (TypeError, ValueError):
        return []


def _serialize_json_list(value: Optional[list[Any]], field_name: str) -> str:
    if value is None:
        return "[]"
    if not isinstance(value, list):
        raise UsageError(f"{field_name} must be a list.", details={"field": field_name})
    try:
        return json.dumps(value, default=str, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise UsageError(f"{field_name} must be JSON-serializable: {exc}") from exc


def _row_to_thread_dict(
    row: sqlite3.Row,
    messages: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "thread_id": str(row["thread_id"]),
        "agent_id": str(row["agent_id"]),
        "title": str(row["title"]),
        "model_spec": row["model_spec"],
        "box_id": row["box_id"],
        "created_at": str(row["created_at"]),
        "updated_at": str(row["updated_at"]),
    }
    if messages is not None:
        out["messages"] = messages
    return out


def _row_to_message_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "message_id": str(row["message_id"]),
        "thread_id": str(row["thread_id"]),
        "role": str(row["role"]),
        "content": str(row["content"]),
        "model": row["model"],
        "tier": row["tier"],
        "cost_usd": float(row["cost_usd"]) if row["cost_usd"] is not None else None,
        "run_id": row["run_id"],
        "tool_calls": _parse_json_list(row["tool_calls_json"]),
        "recalled_notes": _parse_json_list(row["recalled_notes_json"]),
        "attachments": _parse_json_list(row["attachments_json"]),
        "created_at": str(row["created_at"]),
    }


class ChatThreadStore:
    """Tenant-isolated persistent store for chat threads and messages."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store
        with self.store.transaction(immediate=True) as conn:
            ensure_chat_threads_schema(conn)

    @staticmethod
    def _assert_owner(row: sqlite3.Row, caller_agent: str) -> None:
        caller = _normalize_caller(caller_agent)
        if caller == "root":
            return
        owner = str(row["agent_id"])
        if owner != caller:
            raise PolicyDeniedError(
                f"Agent '{caller}' is not permitted to access chat thread '{row['thread_id']}'.",
                details={
                    "caller": caller,
                    "thread_id": str(row["thread_id"]),
                    "owner_agent_id": owner,
                },
            )

    def _fetch_thread_row(
        self,
        thread_id: str,
        conn: Optional[sqlite3.Connection] = None,
    ) -> sqlite3.Row:
        clean_id = (thread_id or "").strip()
        if not clean_id:
            raise NotFoundError("Chat thread not found.", details={"thread_id": thread_id})
        if conn is not None:
            row = conn.execute(
                "SELECT * FROM chat_threads WHERE thread_id = ?",
                (clean_id,),
            ).fetchone()
        else:
            row = self.store.fetchone(
                "SELECT * FROM chat_threads WHERE thread_id = ?",
                (clean_id,),
            )
        if row is None:
            raise NotFoundError(
                f"Chat thread '{clean_id}' not found.",
                details={"thread_id": clean_id},
            )
        return row

    def create_thread(
        self,
        agent_id: Optional[str] = None,
        title: Optional[str] = None,
        model_spec: Optional[str] = None,
        box_id: Optional[str] = None,
        thread_id: Optional[str] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        caller = _normalize_caller(caller_agent)
        target_agent = (agent_id or caller).strip() or caller
        if caller != "root" and target_agent != caller:
            raise PolicyDeniedError(
                f"Agent '{caller}' cannot create a chat thread for '{target_agent}'.",
                details={"caller": caller, "agent_id": target_agent},
            )

        clean_tid = (thread_id or "").strip() or new_id("thr")
        raw_title = (title or "").strip()
        clean_title = (raw_title[:_MAX_TITLE_CHARS] if raw_title else "New chat")
        clean_model = model_spec.strip() if isinstance(model_spec, str) and model_spec.strip() else None
        clean_box = box_id.strip() if isinstance(box_id, str) and box_id.strip() else None
        now = utc_now_iso()

        try:
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO chat_threads (
                        thread_id, agent_id, title, model_spec, box_id, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (clean_tid, target_agent, clean_title, clean_model, clean_box, now, now),
                )
                row = self._fetch_thread_row(clean_tid, conn=conn)
                return _row_to_thread_dict(row)
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Chat thread '{clean_tid}' already exists.",
                details={"thread_id": clean_tid},
            ) from exc

    def list_threads(
        self,
        agent_id: Optional[str] = None,
        limit: int = 50,
        caller_agent: str = "root",
    ) -> list[dict[str, Any]]:
        caller = _normalize_caller(caller_agent)
        if caller != "root":
            if agent_id is not None and agent_id.strip() and agent_id.strip() != caller:
                raise PolicyDeniedError(
                    f"Agent '{caller}' cannot list chat threads for '{agent_id}'.",
                    details={"caller": caller, "requested_agent_id": agent_id},
                )
            eff_agent: Optional[str] = caller
        else:
            eff_agent = agent_id.strip() if isinstance(agent_id, str) and agent_id.strip() else None

        lim = max(1, min(int(limit or 50), 500))
        if eff_agent is not None:
            rows = self.store.fetchall(
                """
                SELECT * FROM chat_threads
                WHERE agent_id = ?
                ORDER BY updated_at DESC, created_at DESC, rowid DESC
                LIMIT ?
                """,
                (eff_agent, lim),
            )
        else:
            rows = self.store.fetchall(
                """
                SELECT * FROM chat_threads
                ORDER BY updated_at DESC, created_at DESC, rowid DESC
                LIMIT ?
                """,
                (lim,),
            )
        return [_row_to_thread_dict(r) for r in rows]

    def get_thread(
        self,
        thread_id: str,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_thread_row(thread_id)
        self._assert_owner(row, caller_agent)
        msg_rows = self.store.fetchall(
            """
            SELECT * FROM chat_messages
            WHERE thread_id = ?
            ORDER BY created_at ASC, rowid ASC
            """,
            (str(row["thread_id"]),),
        )
        messages = [_row_to_message_dict(m) for m in msg_rows]
        return _row_to_thread_dict(row, messages=messages)

    def rename_thread(
        self,
        thread_id: str,
        title: str,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        clean_title = (title or "").strip()[:_MAX_TITLE_CHARS]
        if not clean_title:
            raise UsageError("title must be a non-empty string.")

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = self._fetch_thread_row(thread_id, conn=conn)
            self._assert_owner(row, caller_agent)
            conn.execute(
                "UPDATE chat_threads SET title = ?, updated_at = ? WHERE thread_id = ?",
                (clean_title, now, str(row["thread_id"])),
            )
            updated = self._fetch_thread_row(str(row["thread_id"]), conn=conn)
            return _row_to_thread_dict(updated)

    def delete_thread(
        self,
        thread_id: str,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        with self.store.transaction(immediate=True) as conn:
            row = self._fetch_thread_row(thread_id, conn=conn)
            self._assert_owner(row, caller_agent)
            tid = str(row["thread_id"])
            conn.execute("DELETE FROM chat_threads WHERE thread_id = ?", (tid,))
        return {"deleted": True, "thread_id": tid}

    def append_message(
        self,
        thread_id: str,
        role: str,
        content: str,
        *,
        model: Optional[str] = None,
        tier: Optional[str] = None,
        cost_usd: Optional[float] = None,
        run_id: Optional[str] = None,
        tool_calls: Optional[list[Any]] = None,
        recalled_notes: Optional[list[Any]] = None,
        attachments: Optional[list[Any]] = None,
        message_id: Optional[str] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        clean_role = (role or "").strip().lower()
        if clean_role not in _VALID_MESSAGE_ROLES:
            raise UsageError(
                f"Invalid message role '{role}'. Expected one of: {', '.join(sorted(_VALID_MESSAGE_ROLES))}.",
                details={"role": role},
            )
        if content is None or not isinstance(content, str):
            raise UsageError("content must be a string.")

        tool_calls_json = _serialize_json_list(tool_calls, "tool_calls")
        recalled_notes_json = _serialize_json_list(recalled_notes, "recalled_notes")
        attachments_json = _serialize_json_list(attachments, "attachments")

        eff_cost: Optional[float] = None
        if cost_usd is not None:
            try:
                eff_cost = float(cost_usd)
            except (TypeError, ValueError) as exc:
                raise UsageError("cost_usd must be a numeric value.") from exc

        clean_mid = (message_id or "").strip() or new_id("msg")
        clean_model = model.strip() if isinstance(model, str) and model.strip() else None
        clean_tier = tier.strip() if isinstance(tier, str) and tier.strip() else None
        clean_run_id = run_id.strip() if isinstance(run_id, str) and run_id.strip() else None
        now = utc_now_iso()

        try:
            with self.store.transaction(immediate=True) as conn:
                row = self._fetch_thread_row(thread_id, conn=conn)
                self._assert_owner(row, caller_agent)
                tid = str(row["thread_id"])
                conn.execute(
                    """
                    INSERT INTO chat_messages (
                        message_id, thread_id, role, content, model, tier, cost_usd,
                        run_id, tool_calls_json, recalled_notes_json, attachments_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        clean_mid,
                        tid,
                        clean_role,
                        content,
                        clean_model,
                        clean_tier,
                        eff_cost,
                        clean_run_id,
                        tool_calls_json,
                        recalled_notes_json,
                        attachments_json,
                        now,
                    ),
                )
                conn.execute(
                    "UPDATE chat_threads SET updated_at = ? WHERE thread_id = ?",
                    (now, tid),
                )
                msg_row = conn.execute(
                    "SELECT * FROM chat_messages WHERE message_id = ?",
                    (clean_mid,),
                ).fetchone()
                assert msg_row is not None
                return _row_to_message_dict(msg_row)
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Chat message '{clean_mid}' already exists.",
                details={"message_id": clean_mid},
            ) from exc
