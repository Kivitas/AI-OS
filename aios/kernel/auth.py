from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Optional

from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.store.sqlite_store import SQLiteStore


def _hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _parse_iso_ts(value: str) -> float:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class AuthManager:
    """Issues, verifies, lists, and revokes cryptographic per-agent bearer tokens."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def issue_token(
        self,
        agent_id: str,
        ttl_seconds: Optional[float] = None,
        scopes: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        clean_agent_id = agent_id.strip()
        if not clean_agent_id:
            raise UsageError("agent_id must not be empty")

        if ttl_seconds is not None and ttl_seconds <= 0:
            raise UsageError("ttl_seconds must be positive")

        agent_row = self.store.fetchone(
            "SELECT agent_id, status FROM agents WHERE agent_id = ?",
            (clean_agent_id,),
        )
        if agent_row is None:
            raise NotFoundError(
                f"Agent '{clean_agent_id}' not found",
                details={"agent_id": clean_agent_id},
            )
        if agent_row["status"] != "active":
            raise PolicyDeniedError(
                f"Cannot issue token for '{agent_row['status']}' agent '{clean_agent_id}'",
                details={"agent_id": clean_agent_id, "status": agent_row["status"]},
            )

        token_id = new_id("tok")
        secret_hex = secrets.token_hex(32)
        raw_token = f"aios_ag_{token_id}.{secret_hex}"
        token_hash = _hash_token(raw_token)
        eff_scopes = list(scopes) if scopes else ["*"]
        scopes_json = json.dumps(eff_scopes)

        now = time.time()
        created_at = utc_now_iso()
        expires_at: Optional[str] = None
        if ttl_seconds is not None:
            expires_at = datetime.fromtimestamp(
                now + float(ttl_seconds), tz=timezone.utc
            ).isoformat()

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO agent_tokens (
                    token_id, agent_id, token_hash, scopes_json, expires_at, revoked_at, created_at
                ) VALUES (?, ?, ?, ?, ?, NULL, ?)
                """,
                (token_id, clean_agent_id, token_hash, scopes_json, expires_at, created_at),
            )

        return {
            "token_id": token_id,
            "token": raw_token,
            "agent_id": clean_agent_id,
            "scopes": eff_scopes,
            "expires_at": expires_at,
            "created_at": created_at,
        }

    def verify_token(self, raw_token: str) -> dict[str, Any]:
        if not raw_token or not raw_token.startswith("aios_ag_") or "." not in raw_token:
            raise PolicyDeniedError("Invalid agent token format")

        prefix, _ = raw_token.split(".", 1)
        token_id = prefix[len("aios_ag_") :]
        if not token_id:
            raise PolicyDeniedError("Invalid agent token ID")

        row = self.store.fetchone(
            """
            SELECT token_id, agent_id, token_hash, scopes_json, expires_at, revoked_at, created_at
            FROM agent_tokens
            WHERE token_id = ?
            """,
            (token_id,),
        )
        if row is None:
            raise PolicyDeniedError("Unknown agent token", details={"token_id": token_id})

        expected_hash = row["token_hash"]
        actual_hash = _hash_token(raw_token)
        if not hmac.compare_digest(expected_hash, actual_hash):
            raise PolicyDeniedError("Invalid agent token secret", details={"token_id": token_id})

        if row["revoked_at"] is not None:
            raise PolicyDeniedError(
                "Agent token has been revoked",
                details={"token_id": token_id, "revoked_at": row["revoked_at"]},
            )

        expires_at = row["expires_at"]
        if expires_at is not None:
            if time.time() >= _parse_iso_ts(expires_at):
                raise PolicyDeniedError(
                    "Agent token has expired",
                    details={"token_id": token_id, "expires_at": expires_at},
                )

        scopes = json.loads(row["scopes_json"]) if row["scopes_json"] else ["*"]
        return {
            "token_id": row["token_id"],
            "agent_id": row["agent_id"],
            "scopes": scopes,
            "expires_at": expires_at,
            "created_at": row["created_at"],
        }

    def revoke_token(self, token_id: str) -> bool:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            cur = conn.execute(
                """
                UPDATE agent_tokens
                SET revoked_at = COALESCE(revoked_at, ?)
                WHERE token_id = ?
                """,
                (now, token_id),
            )
            return cur.rowcount > 0

    def list_tokens(self, agent_id: Optional[str] = None) -> list[dict[str, Any]]:
        if agent_id is not None:
            rows = self.store.fetchall(
                """
                SELECT token_id, agent_id, scopes_json, expires_at, revoked_at, created_at
                FROM agent_tokens
                WHERE agent_id = ?
                ORDER BY created_at DESC, token_id DESC
                """,
                (agent_id,),
            )
        else:
            rows = self.store.fetchall(
                """
                SELECT token_id, agent_id, scopes_json, expires_at, revoked_at, created_at
                FROM agent_tokens
                ORDER BY created_at DESC, token_id DESC
                """
            )
        return [
            {
                "token_id": row["token_id"],
                "agent_id": row["agent_id"],
                "scopes": json.loads(row["scopes_json"]) if row["scopes_json"] else ["*"],
                "expires_at": row["expires_at"],
                "revoked_at": row["revoked_at"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]
