from __future__ import annotations

import json
import sqlite3
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.store.sqlite_store import SQLiteStore

AgentStatus = Literal["active", "paused", "terminated"]
VALID_AGENT_STATUSES: frozenset[str] = frozenset({"active", "paused", "terminated"})


class AgentRecord(BaseModel):
    agent_id: str
    name: str
    role: str
    status: AgentStatus = "active"
    metadata: dict[str, Any] = Field(default_factory=dict)
    created_at: str
    updated_at: str
    last_heartbeat: Optional[str] = None


def _row_to_agent(row: sqlite3.Row) -> AgentRecord:
    raw_meta = row["metadata_json"]
    metadata: dict[str, Any] = json.loads(raw_meta) if raw_meta else {}
    return AgentRecord(
        agent_id=row["agent_id"],
        name=row["name"],
        role=row["role"],
        status=row["status"],
        metadata=metadata,
        created_at=row["created_at"],
        updated_at=row["updated_at"],
        last_heartbeat=row["last_heartbeat"],
    )


class AgentManager:
    """Manages agent lifecycle records backed by SQLiteStore."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def ensure_root(self) -> AgentRecord:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO agents (
                    agent_id, name, role, status, metadata_json, created_at, updated_at, last_heartbeat
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("root", "Root Operator", "system", "active", "{}", now, now, now),
            )
            row = conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?",
                ("root",),
            ).fetchone()
        assert row is not None
        return _row_to_agent(row)

    def register(
        self,
        agent_id: str,
        name: str,
        role: str = "agent",
        metadata: Optional[dict[str, Any]] = None,
        parent_agent_id: Optional[str] = None,
    ) -> AgentRecord:
        clean_id = agent_id.strip()
        if not clean_id:
            raise UsageError("agent_id must not be empty")
        if not name.strip():
            raise UsageError("name must not be empty")

        now = utc_now_iso()
        merged_meta = dict(metadata or {})
        if parent_agent_id is not None and "parent_agent_id" not in merged_meta:
            merged_meta["parent_agent_id"] = parent_agent_id
        meta_json = json.dumps(merged_meta)

        try:
            with self.store.transaction(immediate=True) as conn:
                existing = conn.execute(
                    "SELECT 1 FROM agents WHERE agent_id = ?",
                    (clean_id,),
                ).fetchone()
                if existing is not None:
                    raise ConflictError(
                        f"Agent '{clean_id}' already exists",
                        details={"agent_id": clean_id},
                    )
                conn.execute(
                    """
                    INSERT INTO agents (
                        agent_id, name, role, status, metadata_json, created_at, updated_at, last_heartbeat
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (clean_id, name.strip(), role.strip() or "agent", "active", meta_json, now, now, None),
                )
                row = conn.execute(
                    "SELECT * FROM agents WHERE agent_id = ?",
                    (clean_id,),
                ).fetchone()
        except sqlite3.IntegrityError as exc:
            raise ConflictError(
                f"Agent '{clean_id}' already exists",
                details={"agent_id": clean_id},
            ) from exc

        assert row is not None
        return _row_to_agent(row)

    def get(self, agent_id: str) -> AgentRecord:
        row = self.store.fetchone(
            "SELECT * FROM agents WHERE agent_id = ?",
            (agent_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Agent '{agent_id}' not found",
                details={"agent_id": agent_id},
            )
        return _row_to_agent(row)

    def list_agents(self, status: Optional[str] = None) -> list[AgentRecord]:
        if status is not None:
            if status not in VALID_AGENT_STATUSES:
                raise UsageError(
                    f"Invalid agent status '{status}'. Expected one of: {sorted(VALID_AGENT_STATUSES)}",
                    details={"status": status},
                )
            rows = self.store.fetchall(
                "SELECT * FROM agents WHERE status = ? ORDER BY created_at ASC, agent_id ASC",
                (status,),
            )
        else:
            rows = self.store.fetchall(
                "SELECT * FROM agents ORDER BY created_at ASC, agent_id ASC",
            )
        return [_row_to_agent(row) for row in rows]

    def heartbeat(
        self,
        agent_id: str,
        metadata: Optional[dict[str, Any]] = None,
    ) -> AgentRecord:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    f"Agent '{agent_id}' not found",
                    details={"agent_id": agent_id},
                )
            merged_meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
            if metadata:
                merged_meta.update(metadata)
            conn.execute(
                """
                UPDATE agents
                SET metadata_json = ?, updated_at = ?, last_heartbeat = ?
                WHERE agent_id = ?
                """,
                (json.dumps(merged_meta), now, now, agent_id),
            )
            updated = conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
        assert updated is not None
        return _row_to_agent(updated)

    def set_status(self, agent_id: str, status: str) -> AgentRecord:
        if status not in VALID_AGENT_STATUSES:
            raise UsageError(
                f"Invalid agent status '{status}'. Expected one of: {sorted(VALID_AGENT_STATUSES)}",
                details={"status": status},
            )
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            row = conn.execute(
                "SELECT 1 FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(
                    f"Agent '{agent_id}' not found",
                    details={"agent_id": agent_id},
                )
            conn.execute(
                "UPDATE agents SET status = ?, updated_at = ? WHERE agent_id = ?",
                (status, now, agent_id),
            )
            updated = conn.execute(
                "SELECT * FROM agents WHERE agent_id = ?",
                (agent_id,),
            ).fetchone()
        assert updated is not None
        return _row_to_agent(updated)

    def delete(self, agent_id: str) -> bool:
        if agent_id == "root":
            raise PolicyDeniedError(
                "Cannot delete the root agent",
                details={"agent_id": agent_id},
            )
        with self.store.transaction(immediate=True) as conn:
            cur = conn.execute(
                "DELETE FROM agents WHERE agent_id = ?",
                (agent_id,),
            )
            return cur.rowcount > 0
